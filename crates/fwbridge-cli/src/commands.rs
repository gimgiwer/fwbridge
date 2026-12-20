use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use fwbridge_core::firmware::analyze_package;
use fwbridge_core::host::probe_host;
use fwbridge_core::model::{CompatibilityReport, FirmwareArtifact, HostProbe, PackageReport};
use fwbridge_core::package::{
    CapsuleHeaderMode, PackageOptions, prepare_firmware_bin, write_bytes_atomic, write_fwupd_cab,
};
use fwbridge_core::unpack::{MAX_TOTAL_BYTES, sanitize_entry_path};
use fwbridge_core::verify::evaluate_compatibility;
use miette::{Context, IntoDiagnostic, bail};
use serde::Serialize;
use uuid::Uuid;

use crate::cli::{CompressArg, ConvertArgs};
use crate::output::{
    print_compatibility, print_convert_summary, print_host_probe, print_package_report,
};

fn read_input_bounded(path: &Path) -> miette::Result<Vec<u8>> {
    let file = File::open(path)
        .into_diagnostic()
        .with_context(|| format!("failed to open {}", path.display()))?;
    let cap = (MAX_TOTAL_BYTES as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .into_diagnostic()
        .with_context(|| format!("failed to read {}", path.display()))?;
    if buf.len() > MAX_TOTAL_BYTES {
        bail!(
            "input {} exceeds maximum supported size ({MAX_TOTAL_BYTES} bytes)",
            path.display()
        );
    }
    Ok(buf)
}

pub(crate) fn select_candidate<'a>(
    candidates: &'a [FirmwareArtifact],
    requested: Option<&str>,
    host: Option<&HostProbe>,
) -> miette::Result<&'a FirmwareArtifact> {
    if let Some(name) = requested {
        return unique_candidate(
            candidates
                .iter()
                .filter(|candidate| candidate.path.ends_with(name)),
            "requested candidate not found",
            "requested candidate is ambiguous",
        );
    }
    if let Some(h) = host {
        let mut matches = candidates.iter().filter(|candidate| {
            candidate
                .esrt_guid
                .is_some_and(|g| h.esrt_devices.iter().any(|d| d.guids.contains(&g)))
        });
        if let Some(candidate) = matches.next() {
            if matches.next().is_some() {
                bail!("multiple candidates match the host ESRT device; pass --candidate");
            }
            return Ok(candidate);
        }
    }
    unique_candidate(
        candidates.iter(),
        "no firmware payload candidates found",
        "multiple firmware candidates found; pass --candidate",
    )
}

fn unique_candidate<'a>(
    mut matches: impl Iterator<Item = &'a FirmwareArtifact>,
    missing: &str,
    ambiguous: &str,
) -> miette::Result<&'a FirmwareArtifact> {
    let Some(candidate) = matches.next() else {
        bail!("{missing}");
    };
    if matches.next().is_some() {
        bail!("{ambiguous}");
    }
    Ok(candidate)
}

pub(crate) fn cmd_probe(json: bool) -> miette::Result<()> {
    let host = probe_host();
    if json {
        let out = serde_json::to_string_pretty(&host).into_diagnostic()?;
        println!("{out}");
        return Ok(());
    }
    print_host_probe(&host);
    Ok(())
}

#[derive(Debug, Serialize)]
struct InspectJson<'a> {
    package: &'a PackageReport,
    host: Option<&'a HostProbe>,
    compatibility: Option<&'a CompatibilityReport>,
}

pub(crate) fn cmd_inspect(input: &Path, json: bool, no_host: bool) -> miette::Result<()> {
    let raw = read_input_bounded(input)?;
    let input_str = input.display().to_string();
    let (report, _files) = analyze_package(&input_str, &raw).into_diagnostic()?;

    let host = (!no_host).then(probe_host);
    let compat = host.as_ref().and_then(|host| {
        let artifact = select_candidate(&report.candidates, None, Some(host)).ok()?;
        Some(evaluate_compatibility(&report, artifact, host))
    });

    if json {
        let payload = InspectJson {
            package: &report,
            host: host.as_ref(),
            compatibility: compat.as_ref(),
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).into_diagnostic()?
        );
        return Ok(());
    }

    print_package_report(&report);
    if let Some(c) = &compat {
        println!();
        print_compatibility(c);
    } else if host.is_some() && report.candidates.len() > 1 {
        println!("Host compatibility unavailable: multiple firmware candidates");
    }
    Ok(())
}

pub(crate) fn cmd_convert(args: &ConvertArgs) -> miette::Result<()> {
    let raw = read_input_bounded(&args.input)?;
    let input_str = args.input.display().to_string();
    let (report, files) = analyze_package(&input_str, &raw).into_diagnostic()?;

    let host = (!args.no_host).then(probe_host);
    let artifact = select_candidate(&report.candidates, args.candidate.as_deref(), host.as_ref())?;
    let Some(file_entry) = files.iter().find(|f| f.path == artifact.path) else {
        bail!(
            "internal error: candidate {} missing from unpacked files",
            artifact.path
        );
    };

    // Host lookup and anti-rollback must use the overridden GUID.
    let mut effective_artifact = artifact.clone();
    effective_artifact.esrt_guid = args.guid.or(artifact.esrt_guid);

    let compat = host
        .as_ref()
        .map(|h| evaluate_compatibility(&report, &effective_artifact, h));

    if let Some(c) = &compat
        && conversion_is_blocked(c, args.force)
    {
        for err in &c.blocking_errors {
            eprintln!("error: {err}");
        }
        if c.force_override_allowed() {
            bail!("compatibility check failed (pass --force to override)");
        }
        bail!("compatibility check failed; anti-rollback errors cannot be overridden");
    }

    let esrt_guid = effective_artifact
        .esrt_guid
        .ok_or_else(|| miette::miette!("missing ESRT GUID; specify --guid <UUID>"))?;
    let opts = build_convert_options(
        args,
        &effective_artifact,
        esrt_guid,
        host.as_ref(),
        compat.as_ref(),
    )?;

    if let Some(parent) = args.output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).into_diagnostic()?;
    }
    write_fwupd_cab(&args.output, &file_entry.data, &opts).into_diagnostic()?;

    emit_standalone_capsule(args, &effective_artifact, &file_entry.data, &opts)?;
    print_convert_summary(
        args,
        &effective_artifact,
        file_entry.data.len(),
        &opts,
        compat.as_ref(),
    );
    Ok(())
}

pub(crate) fn conversion_is_blocked(compat: &CompatibilityReport, force: bool) -> bool {
    !compat.blocking_errors.is_empty() && (!force || !compat.force_override_allowed())
}

pub(crate) fn build_convert_options(
    args: &ConvertArgs,
    artifact: &FirmwareArtifact,
    esrt_guid: Uuid,
    host: Option<&HostProbe>,
    compat: Option<&CompatibilityReport>,
) -> miette::Result<PackageOptions> {
    let device = compat.and_then(|c| c.matched_device.as_ref());
    let version_format = args
        .version_format
        .as_deref()
        .or_else(|| device.and_then(|d| d.version_format.as_deref()))
        .unwrap_or("number");
    let vendor_name = args
        .vendor
        .as_deref()
        .or_else(|| host.and_then(|h| h.dmi.sys_vendor.as_deref()))
        .unwrap_or("OEM");
    let capsule_flags = match &args.capsule_flags {
        Some(raw_flags) => parse_u32_arg(raw_flags)?,
        None => device.and_then(|d| d.capsule_flags).unwrap_or(0x0001_0000),
    };

    let mut opts = PackageOptions::from_artifact(
        artifact,
        esrt_guid,
        version_format,
        vendor_name,
        capsule_flags,
    );
    if let Some(v) = &args.fw_version {
        validate_version_string(version_format, v)?;
        opts.version_string.clone_from(v);
    }
    opts.header_mode = args
        .capsule_header
        .map_or(CapsuleHeaderMode::None, Into::into);
    opts.compress_mszip = matches!(args.compress, CompressArg::Mszip);
    Ok(opts)
}

fn validate_version_string(format: &str, version: &str) -> miette::Result<()> {
    let valid = match format {
        "number" => dotted_decimal_version(version, None),
        "quad" => dotted_decimal_version(version, Some(4)),
        "triplet" => dotted_decimal_version(version, Some(3)),
        "pair" => dotted_decimal_version(version, Some(2)),
        "hex" => version
            .strip_prefix("0x")
            .or_else(|| version.strip_prefix("0X"))
            .is_some_and(|digits| {
                !digits.is_empty() && digits.chars().all(|c| c.is_ascii_hexdigit())
            }),
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        bail!("version '{version}' is invalid for format '{format}'")
    }
}

fn dotted_decimal_version(version: &str, expected_parts: Option<usize>) -> bool {
    let parts: Vec<&str> = version.split('.').collect();
    expected_parts.is_none_or(|expected| parts.len() == expected)
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

fn emit_standalone_capsule(
    args: &ConvertArgs,
    artifact: &FirmwareArtifact,
    payload: &[u8],
    opts: &PackageOptions,
) -> miette::Result<()> {
    let Some(cap_path) = &args.emit_capsule else {
        return Ok(());
    };
    let cap_mode = match args.capsule_header {
        Some(explicit) => explicit.into(),
        // Avoid double-wrapping blobs that already begin with an EFI_CAPSULE_HEADER.
        None if artifact.capsule.is_some() => CapsuleHeaderMode::None,
        None => CapsuleHeaderMode::Bytes4096,
    };
    let cap_bytes = prepare_firmware_bin(payload, opts.esrt_guid, opts.capsule_flags, cap_mode)
        .into_diagnostic()?;
    if let Some(parent) = cap_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).into_diagnostic()?;
    }
    write_bytes_atomic(cap_path, &cap_bytes).into_diagnostic()
}

pub(crate) fn cmd_extract(input: &Path, output_dir: &Path) -> miette::Result<()> {
    let raw = read_input_bounded(input)?;
    let input_str = input.display().to_string();
    let (_report, files) = analyze_package(&input_str, &raw).into_diagnostic()?;

    if output_dir.exists() {
        bail!(
            "output directory already exists (refusing to merge or overwrite): {}",
            output_dir.display()
        );
    }
    let parent = output_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).into_diagnostic()?;
    let staging = create_staging_dir(parent)?;
    let canon_root = fs::canonicalize(&staging).into_diagnostic()?;

    let result = (|| -> miette::Result<()> {
        for f in &files {
            let safe = sanitize_entry_path(&f.path).into_diagnostic()?;
            let dest = ensure_no_symlink_escape(&canon_root, &safe)?;
            let mut out_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dest)
                .into_diagnostic()
                .with_context(|| {
                    format!(
                        "failed to create {} (refusing to overwrite)",
                        dest.display()
                    )
                })?;
            std::io::Write::write_all(&mut out_file, &f.data).into_diagnostic()?;
            println!(
                "Extracted: {} ({} bytes)",
                output_dir.join(&safe).display(),
                f.data.len()
            );
        }
        Ok(())
    })();
    if let Err(err) = result {
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }
    fs::rename(&staging, output_dir)
        .inspect_err(|_| {
            let _ = fs::remove_dir_all(&staging);
        })
        .into_diagnostic()?;
    Ok(())
}

fn create_staging_dir(parent: &Path) -> miette::Result<PathBuf> {
    let pid = std::process::id();
    for attempt in 0..100u32 {
        let candidate = parent.join(format!(".fwbridge-extract-{pid}-{attempt}"));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(miette::miette!("{err}")),
        }
    }
    bail!("could not create a unique extraction staging directory");
}

fn ensure_no_symlink_escape(canon_root: &Path, safe_rel: &str) -> miette::Result<PathBuf> {
    let mut cur = canon_root.to_path_buf();
    let parts: Vec<&str> = Path::new(safe_rel)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        bail!("empty sanitized path: {safe_rel}");
    }
    for dir_seg in &parts[..parts.len() - 1] {
        cur.push(dir_seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to traverse symlink inside output dir: {}",
                    cur.display()
                );
            }
            if !meta.is_dir() {
                bail!("path component is not a directory: {}", cur.display());
            }
        } else {
            fs::create_dir(&cur).into_diagnostic()?;
        }
    }
    let canon_parent = fs::canonicalize(&cur).into_diagnostic()?;
    if !canon_parent.starts_with(canon_root) {
        bail!(
            "destination escaped output directory: {}",
            canon_parent.display()
        );
    }
    cur.push(parts[parts.len() - 1]);
    if let Ok(meta) = fs::symlink_metadata(&cur)
        && meta.file_type().is_symlink()
    {
        bail!("refusing to overwrite symlink: {}", cur.display());
    }
    Ok(cur)
}

fn parse_u32_arg(raw: &str) -> miette::Result<u32> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).into_diagnostic()
    } else {
        raw.parse::<u32>().into_diagnostic()
    }
}
