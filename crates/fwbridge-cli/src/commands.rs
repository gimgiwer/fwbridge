use std::fs::{self, File};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path};

use fwbridge_core::firmware::{analyze_package, capsule::FMP_CAPSULE_GUID};
use fwbridge_core::host::probe_host;
use fwbridge_core::model::{CompatibilityReport, FirmwareArtifact, HostProbe, PackageReport};
use fwbridge_core::package::{
    CapsuleHeaderMode, PackageOptions, prepare_firmware_bin, write_bytes_atomic, write_fwupd_cab,
};
use fwbridge_core::unpack::{MAX_TOTAL_BYTES, unpack_recursive};
use fwbridge_core::verify::evaluate_compatibility;
use miette::{Context, IntoDiagnostic, bail};
use rustix::fs::{Mode, OFlags, RenameFlags, mkdirat, openat, renameat_with};
use rustix::io::Errno;
use serde::Serialize;
use uuid::Uuid;

use crate::cli::{CompressArg, ConvertArgs};
use crate::output::{
    print_compatibility, print_convert_summary, print_digest_warnings, print_host_probe,
    print_package_report,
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
        return unique_match(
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
    unique_match(
        candidates.iter(),
        "no firmware payload candidates found",
        "multiple firmware candidates found; pass --candidate",
    )
}

fn unique_match<T>(
    mut matches: impl Iterator<Item = T>,
    missing: &str,
    ambiguous: &str,
) -> miette::Result<T> {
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
    check_conversion_paths(args)?;
    let raw = read_input_bounded(&args.input)?;
    let input_str = args.input.display().to_string();
    let (report, files) = analyze_package(&input_str, &raw).into_diagnostic()?;

    let host = (!args.no_host).then(probe_host);
    let artifact = select_candidate(&report.candidates, args.candidate.as_deref(), host.as_ref())?;
    let file_entry = unique_match(
        files.iter().filter(|file| file.path == artifact.path),
        "internal error: selected payload missing from unpacked files",
        "duplicate payload path in archive",
    )?;

    if let Some(cap) = &artifact.capsule
        && cap.capsule_guid == FMP_CAPSULE_GUID
    {
        if cap.fmp_images.is_empty() {
            bail!("invalid FMP capsule or missing payload image");
        }
        if cap.fmp_images.len() > 1 {
            bail!("multiple FMP images cannot be checked together. Supply a single-image capsule");
        }
    }
    print_digest_warnings(&report, artifact);

    // Host lookup and anti-rollback must use the overridden GUID.
    let mut effective_artifact = artifact.clone();
    effective_artifact.esrt_guid = args.guid.or(artifact.esrt_guid);

    let compat = host
        .as_ref()
        .map(|h| evaluate_compatibility(&report, &effective_artifact, h));

    if let Some(c) = &compat {
        if conversion_is_blocked(c, args.force) {
            for err in &c.blocking_errors {
                eprintln!("error: {err}");
            }
            if c.force_override_allowed() {
                bail!("compatibility check failed (pass --force to override)");
            }
            bail!("compatibility check failed. Anti-rollback errors cannot be overridden");
        }
        for err in &c.blocking_errors {
            eprintln!("warning: --force overrides host check: {err}");
        }
    } else {
        eprintln!("warning: --no-host skips device matching and anti-rollback checks");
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

fn check_conversion_paths(args: &ConvertArgs) -> miette::Result<()> {
    let paths = [
        Some(&args.input),
        Some(&args.output),
        args.emit_capsule.as_ref(),
    ];
    let mut resolved: Vec<(std::path::PathBuf, _)> = Vec::new();
    for path in paths.into_iter().flatten() {
        let mut absolute = std::env::current_dir().into_diagnostic()?;
        for component in path.components() {
            match component {
                Component::ParentDir => {
                    absolute.pop();
                }
                Component::CurDir => {}
                _ => {
                    absolute.push(component.as_os_str());
                    match fs::canonicalize(&absolute) {
                        Ok(canonical) => absolute = canonical,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(err) => return Err(err).into_diagnostic(),
                    }
                }
            }
        }
        let identity = match fs::metadata(path) {
            Ok(meta) if meta.is_file() => Some((meta.dev(), meta.ino())),
            Ok(_) => {
                bail!("expected a regular file: {}", path.display());
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(err).into_diagnostic(),
        };
        if resolved.iter().any(|(other, other_identity)| {
            absolute.starts_with(other)
                || other.starts_with(&absolute)
                || (identity.is_some() && identity == *other_identity)
        }) {
            bail!(
                "input, CAB and capsule paths must be distinct: {}",
                path.display()
            );
        }
        resolved.push((absolute, identity));
    }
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
    if !valid {
        bail!("version '{version}' is invalid for format '{format}'");
    }
    Ok(())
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
    if fs::symlink_metadata(output_dir).is_ok() {
        bail!("output directory already exists: {}", output_dir.display());
    }
    let raw = read_input_bounded(input)?;
    let name = input
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("input.bin");
    let (_, files) = unpack_recursive(name, &raw).into_diagnostic()?;
    let parent = output_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let destination = output_dir
        .file_name()
        .ok_or_else(|| miette::miette!("missing output directory name"))?;
    fs::create_dir_all(parent).into_diagnostic()?;
    let parent_dir = File::open(parent).into_diagnostic()?;
    let mode = parent_dir
        .metadata()
        .into_diagnostic()?
        .permissions()
        .mode();
    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        bail!(
            "refusing extraction in a shared writable parent without the sticky bit: {}",
            parent.display()
        );
    }

    // Keep creation and cleanup relative to the same open Linux directory.
    let staging = tempfile::Builder::new()
        .prefix(".fwbridge-extract-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(format!("/proc/self/fd/{}", parent_dir.as_raw_fd()))
        .into_diagnostic()?;
    let staging_name = staging
        .path()
        .file_name()
        .ok_or_else(|| miette::miette!("missing staging directory name"))?;
    let root =
        File::from(openat(&parent_dir, staging_name, DIR_FLAGS, Mode::empty()).into_diagnostic()?);
    for file in &files {
        write_entry(&root, &file.path, &file.data)
            .into_diagnostic()
            .with_context(|| format!("failed to extract {}", file.path))?;
    }
    renameat_with(
        &parent_dir,
        staging_name,
        &parent_dir,
        destination,
        RenameFlags::NOREPLACE,
    )
    .into_diagnostic()
    .with_context(|| format!("failed to publish {}", output_dir.display()))?;
    let _ = staging.keep();
    for file in &files {
        println!(
            "Extracted: {} ({} bytes)",
            output_dir.join(&file.path).display(),
            file.data.len()
        );
    }
    Ok(())
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn write_entry(root: &File, path: &str, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut dir = root.try_clone()?;
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        if matches!(part, "" | "." | "..") {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        if parts.peek().is_none() {
            let flags =
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let file = openat(&dir, part, flags, Mode::from_raw_mode(0o600))?;
            return File::from(file).write_all(data);
        }
        match mkdirat(&dir, part, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(err) => return Err(err.into()),
        }
        dir = File::from(openat(&dir, part, DIR_FLAGS, Mode::empty())?);
    }
    Err(std::io::ErrorKind::InvalidInput.into())
}

fn parse_u32_arg(raw: &str) -> miette::Result<u32> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).into_diagnostic()
    } else {
        raw.parse::<u32>().into_diagnostic()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn extraction_never_follows_a_link_inside_staging() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        symlink(outside.path(), root.path().join("sub"))?;
        let dir = File::open(root.path())?;
        assert!(write_entry(&dir, "sub/file", b"test").is_err());
        assert!(!outside.path().join("file").exists());
        Ok(())
    }
}
