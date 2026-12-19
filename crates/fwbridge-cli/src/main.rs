#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use clap::{Parser, Subcommand, ValueEnum};
use fwbridge_core::firmware::analyze_package;
use fwbridge_core::host::probe_host;
use fwbridge_core::model::{
    CertSummary, CertificateVerificationStatus, CompatibilityReport, FirmwareArtifact, HostProbe,
    PackageReport, WarningSeverity,
};
use fwbridge_core::package::{
    CapsuleHeaderMode, PackageOptions, prepare_firmware_bin, write_bytes_atomic, write_fwupd_cab,
};
use fwbridge_core::unpack::{MAX_TOTAL_BYTES, sanitize_entry_path};
use fwbridge_core::verify::evaluate_compatibility;
use miette::{Context, IntoDiagnostic, bail};
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "fwbridge",
    version,
    about = "Unpack OEM Windows BIOS/UEFI packages, verify host ESRT compatibility, and build fwupd .cab updates"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Inspect local Linux host DMI, ESRT devices, Capsule-on-Disk, Secure Boot, and power state.
    Probe {
        #[arg(long)]
        json: bool,
    },
    /// Unpack and inspect an OEM BIOS .exe, .fd, or .cap package (read-only).
    Inspect {
        input: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        no_host: bool,
    },
    /// Convert an OEM BIOS package into a validated fwupd .cab archive (and optional .cap).
    Convert {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long)]
        guid: Option<Uuid>,
        #[arg(long = "fw-version")]
        fw_version: Option<String>,
        #[arg(long)]
        version_format: Option<String>,
        #[arg(long)]
        vendor: Option<String>,
        #[arg(long, value_enum)]
        capsule_header: Option<HeaderArg>,
        #[arg(long)]
        capsule_flags: Option<String>,
        #[arg(long, value_enum, default_value_t = CompressArg::None)]
        compress: CompressArg,
        #[arg(long)]
        emit_capsule: Option<PathBuf>,
        #[arg(long)]
        no_host: bool,
        #[arg(long)]
        force: bool,
    },
    /// Extract unpacked payloads, platform.ini, .inf, and .efi tools to a directory.
    Extract {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum HeaderArg {
    None,
    Bytes28,
    Bytes4096,
}

impl From<HeaderArg> for CapsuleHeaderMode {
    fn from(arg: HeaderArg) -> Self {
        match arg {
            HeaderArg::None => Self::None,
            HeaderArg::Bytes28 => Self::Bytes28,
            HeaderArg::Bytes4096 => Self::Bytes4096,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CompressArg {
    None,
    Mszip,
}

#[derive(Debug, Serialize)]
struct InspectJson<'a> {
    package: &'a PackageReport,
    host: Option<&'a HostProbe>,
    compatibility: Option<&'a CompatibilityReport>,
}

struct ConvertArgs {
    input: PathBuf,
    output: PathBuf,
    candidate: Option<String>,
    guid: Option<Uuid>,
    fw_version: Option<String>,
    version_format: Option<String>,
    vendor: Option<String>,
    capsule_header: Option<HeaderArg>,
    capsule_flags: Option<String>,
    compress: CompressArg,
    emit_capsule: Option<PathBuf>,
    no_host: bool,
    force: bool,
}

fn main() -> miette::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Probe { json } => cmd_probe(json),
        Commands::Inspect {
            input,
            json,
            no_host,
        } => cmd_inspect(&input, json, no_host),
        Commands::Convert {
            input,
            output,
            candidate,
            guid,
            fw_version,
            version_format,
            vendor,
            capsule_header,
            capsule_flags,
            compress,
            emit_capsule,
            no_host,
            force,
        } => cmd_convert(&ConvertArgs {
            input,
            output,
            candidate,
            guid,
            fw_version,
            version_format,
            vendor,
            capsule_header,
            capsule_flags,
            compress,
            emit_capsule,
            no_host,
            force,
        }),
        Commands::Extract { input, output } => cmd_extract(&input, &output),
    }
}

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

fn select_candidate<'a>(
    candidates: &'a [FirmwareArtifact],
    requested: Option<&str>,
    host: Option<&HostProbe>,
) -> miette::Result<&'a FirmwareArtifact> {
    if let Some(name) = requested {
        return candidates
            .iter()
            .find(|c| c.path == name || c.path.ends_with(name))
            .ok_or_else(|| miette::miette!("requested candidate '{name}' not found"));
    }
    if let Some(h) = host
        && let Some(matched) = candidates.iter().find(|c| {
            c.esrt_guid
                .is_some_and(|g| h.esrt_devices.iter().any(|d| d.guids.contains(&g)))
        })
    {
        return Ok(matched);
    }
    candidates
        .first()
        .ok_or_else(|| miette::miette!("no firmware payload candidates found"))
}

fn cmd_probe(json: bool) -> miette::Result<()> {
    let host = probe_host();
    if json {
        let out = serde_json::to_string_pretty(&host).into_diagnostic()?;
        println!("{out}");
        return Ok(());
    }
    print_host_probe(&host);
    Ok(())
}

fn cmd_inspect(input: &Path, json: bool, no_host: bool) -> miette::Result<()> {
    let raw = read_input_bounded(input)?;
    let input_str = input.display().to_string();
    let (report, _files) = analyze_package(&input_str, &raw).into_diagnostic()?;

    let host = (!no_host).then(probe_host);
    let compat = match (&host, report.candidates.first()) {
        (Some(h), Some(cand)) => Some(evaluate_compatibility(&report, cand, h)),
        _ => None,
    };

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
    if let (Some(h), Some(c)) = (&host, &compat) {
        println!();
        print_compatibility(h, c);
    }
    Ok(())
}

fn cmd_convert(args: &ConvertArgs) -> miette::Result<()> {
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

    // Apply --guid override BEFORE compatibility checking so anti-rollback and host lookup still run.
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

    let cap_emitted = emit_standalone_capsule(
        args,
        &effective_artifact,
        &file_entry.data,
        esrt_guid,
        &opts,
    )?;
    print_convert_summary(
        args,
        &effective_artifact,
        file_entry.data.len(),
        &opts,
        compat.as_ref(),
        cap_emitted,
    );
    Ok(())
}

fn conversion_is_blocked(compat: &CompatibilityReport, force: bool) -> bool {
    !compat.blocking_errors.is_empty() && (!force || !compat.force_override_allowed())
}

fn build_convert_options(
    args: &ConvertArgs,
    artifact: &FirmwareArtifact,
    esrt_guid: Uuid,
    host: Option<&HostProbe>,
    compat: Option<&CompatibilityReport>,
) -> miette::Result<PackageOptions> {
    let version_format = resolve_version_format(args.version_format.as_deref(), compat);
    let vendor_name = args
        .vendor
        .clone()
        .or_else(|| host.and_then(|h| h.dmi.sys_vendor.clone()))
        .unwrap_or_else(|| "OEM".to_owned());
    let capsule_flags = match &args.capsule_flags {
        Some(raw_flags) => parse_u32_arg(raw_flags)?,
        None => compat
            .and_then(|c| c.matched_device.as_ref())
            .and_then(|d| d.capsule_flags)
            .unwrap_or(0x0001_0000),
    };

    let mut opts = PackageOptions::from_artifact(
        artifact,
        esrt_guid,
        &version_format,
        &vendor_name,
        capsule_flags,
    );
    if let Some(v) = &args.fw_version {
        opts.version_string.clone_from(v);
    }
    opts.header_mode = args
        .capsule_header
        .map_or(CapsuleHeaderMode::None, Into::into);
    opts.compress_mszip = matches!(args.compress, CompressArg::Mszip);
    Ok(opts)
}

fn emit_standalone_capsule(
    args: &ConvertArgs,
    artifact: &FirmwareArtifact,
    payload: &[u8],
    esrt_guid: Uuid,
    opts: &PackageOptions,
) -> miette::Result<bool> {
    let Some(cap_path) = &args.emit_capsule else {
        return Ok(false);
    };
    let cap_mode = match args.capsule_header {
        Some(explicit) => explicit.into(),
        // Avoid double-wrapping blobs that already begin with an EFI_CAPSULE_HEADER.
        None if artifact.capsule.is_some() => CapsuleHeaderMode::None,
        None => CapsuleHeaderMode::Bytes4096,
    };
    let cap_bytes =
        prepare_firmware_bin(payload, esrt_guid, opts.capsule_flags, cap_mode).into_diagnostic()?;
    if let Some(parent) = cap_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).into_diagnostic()?;
    }
    write_bytes_atomic(cap_path, &cap_bytes).into_diagnostic()?;
    Ok(true)
}

fn resolve_version_format(explicit: Option<&str>, compat: Option<&CompatibilityReport>) -> String {
    if let Some(fmt) = explicit {
        return fmt.to_owned();
    }
    compat
        .and_then(|c| c.matched_device.as_ref())
        .and_then(|d| d.version_format.clone())
        .unwrap_or_else(|| "number".to_owned())
}

fn print_convert_summary(
    args: &ConvertArgs,
    artifact: &FirmwareArtifact,
    payload_len: usize,
    opts: &PackageOptions,
    compat: Option<&CompatibilityReport>,
    cap_emitted: bool,
) {
    println!("Generated fwupd cabinet: {}", args.output.display());
    println!("  Payload:        {} ({payload_len} bytes)", artifact.path);
    println!("  ESRT GUID:      {}", opts.esrt_guid);
    println!(
        "  Version:        {} (format: {})",
        opts.version_string, opts.version_format
    );
    println!("  Release Date:   {}", opts.release_date);
    if cap_emitted && let Some(cap_path) = &args.emit_capsule {
        println!("Generated standalone capsule: {}", cap_path.display());
    }
    if let Some(c) = compat {
        println!();
        print_warnings(c);
    }
    println!();
    println!("Next steps (non-destructive verification first):");
    println!("  fwupdmgr get-details {}", args.output.display());
    println!();
    println!("To stage via fwupd (requires root, AC power, and reboot):");
    println!("  # Option A (temporary OnlyTrusted toggle):");
    println!("  sudo fwupdmgr modify-config OnlyTrusted false");
    println!("  sudo fwupdmgr install {}", args.output.display());
    println!("  sudo fwupdmgr modify-config OnlyTrusted true");
    println!("  # Option B (keep OnlyTrusted=true with local JCat CA in /etc/pki/fwupd/)");
}

fn cmd_extract(input: &Path, output_dir: &Path) -> miette::Result<()> {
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

fn print_host_probe(host: &HostProbe) {
    println!("Host Probe:");
    println!(
        "  System:         {} {} ({})",
        host.dmi.sys_vendor.as_deref().unwrap_or("?"),
        host.dmi.product_version.as_deref().unwrap_or(""),
        host.dmi.product_name.as_deref().unwrap_or("?"),
    );
    println!(
        "  Board / BIOS:   {} | {} ({})",
        host.dmi.board_name.as_deref().unwrap_or("?"),
        host.dmi.bios_version.as_deref().unwrap_or("?"),
        host.dmi.bios_date.as_deref().unwrap_or("?"),
    );
    println!(
        "  Capsule-on-Disk: {} (OsIndicationsSupported={})",
        if host.capsule_on_disk_supported {
            "supported"
        } else {
            "unsupported"
        },
        host.os_indications_supported
            .map_or_else(|| "none".to_owned(), |v| format!("0x{v:x}"))
    );
    println!(
        "  Secure Boot:    enabled={:?}, custom_security={:?}, setup_mode={:?}",
        host.secure_boot_enabled, host.custom_security, host.setup_mode
    );
    println!(
        "  Kernel Lockdown: {}",
        host.kernel_lockdown.as_deref().unwrap_or("unknown")
    );
    println!(
        "  Power / ESP:    AC={:?}, Battery={:?}%, ESP={} ({} MiB free)",
        host.ac_online,
        host.battery_percent,
        host.esp_mount.as_deref().unwrap_or("?"),
        host.esp_free_bytes
            .map_or_else(|| "?".to_owned(), |b| (b / (1024 * 1024)).to_string())
    );
    println!("  ESRT Devices ({}):", host.esrt_devices.len());
    for dev in &host.esrt_devices {
        let guids: Vec<String> = dev.guids.iter().map(ToString::to_string).collect();
        println!(
            "    - {} [{}] ver={} (raw={:?}, min={:?}, fmt={:?}) guids=[{}]",
            dev.name,
            dev.device_id,
            dev.version,
            dev.version_raw,
            dev.version_lowest_raw,
            dev.version_format,
            guids.join(", ")
        );
    }
}

fn print_package_report(report: &PackageReport) {
    println!(
        "Package: {} ({} bytes)",
        report.input_path, report.input_size
    );
    println!("  SHA-256:    {}", report.input_sha256);
    println!("  Containers: {:?}", report.containers);
    for cert in &report.outer_pe_certs {
        println!(
            "  Outer Cert: [{}] {} (issuer: {})",
            cert.source, cert.subject, cert.issuer
        );
        print_certificate_verification(cert);
    }
    if !report.efi_tools.is_empty() {
        println!("  EFI Tools:  {}", report.efi_tools.join(", "));
    }
    if let Some(ini) = &report.platform_ini {
        println!(
            "  platform.ini: AC={:?}, BatteryBound={:?}, ForceFlashALL={:?}, UpdateFactoryCopy={:?}, viaESP={:?}",
            ini.ac_flag,
            ini.battery_bound,
            ini.force_flash_all,
            ini.update_factory_copy,
            ini.via_esp
        );
    }
    println!("  Candidates ({}):", report.candidates.len());
    for cand in &report.candidates {
        print_artifact(cand);
    }
}

fn print_artifact(cand: &FirmwareArtifact) {
    println!("    * {} ({:?}, {} bytes)", cand.path, cand.kind, cand.size);
    println!(
        "      Version:   {} (ESRT raw: {:?})",
        cand.version_label.as_deref().unwrap_or("?"),
        cand.esrt_version
    );
    println!(
        "      Model/Date: {} | {}",
        cand.model_label.as_deref().unwrap_or("?"),
        cand.release_date.as_deref().unwrap_or("?")
    );
    println!(
        "      ESRT GUID: {}",
        cand.esrt_guid
            .map_or_else(|| "none".to_owned(), |g| g.to_string())
    );
    for cert in &cand.pe_certs {
        println!("      PE Cert: [{}] {}", cert.source, cert.subject);
        print_certificate_verification(cert);
    }
    if let Some(ins) = &cand.insyde {
        println!(
            "      Insyde:    efi_app={}, codebase={}, sections=[{}]",
            ins.is_efi_app,
            ins.codebase_version.as_deref().unwrap_or("?"),
            ins.iflash_sections.join(", ")
        );
        for cert in &ins.certs {
            println!("      Inner Cert: [{}] {}", cert.source, cert.subject);
            print_certificate_verification(cert);
        }
    }
    if let Some(cap) = &cand.capsule {
        for img in &cap.fmp_images {
            println!(
                "      FMP Image: idx={}, guid={}, ver={:?}, min={:?}, size={}",
                img.update_image_index,
                img.update_image_type_id,
                img.fw_version,
                img.lowest_supported_version,
                img.update_image_size
            );
        }
    }
    if let Some(fid) = &cand.ami_fid {
        println!(
            "      AMI $FID:  project={}, ver={}, date={}",
            fid.project_tag.as_deref().unwrap_or("?"),
            fid.bios_version.as_deref().unwrap_or("?"),
            fid.build_date.as_deref().unwrap_or("?")
        );
    }
}

fn print_certificate_verification(cert: &CertSummary) {
    let Some(verification) = &cert.verification else {
        println!("        Verification: unavailable");
        return;
    };
    let status = match verification.status {
        CertificateVerificationStatus::Trusted => "trusted",
        CertificateVerificationStatus::Expired => "expired",
        CertificateVerificationStatus::ValidUntrusted => "valid-untrusted",
        CertificateVerificationStatus::Invalid => "invalid",
        CertificateVerificationStatus::Unavailable => "unavailable",
    };
    println!("        Verification: {status} — {}", verification.reason);
    if !verification.chain.is_empty() {
        println!("        Chain: {}", verification.chain.join(" -> "));
    }
    if let Some(store) = &verification.trust_store {
        println!("        Trust store: {store}");
    }
}

fn print_compatibility(_host: &HostProbe, compat: &CompatibilityReport) {
    println!("Host Compatibility:");
    println!("  GUID Matched:   {}", compat.guid_matched);
    println!("  Version Rel:    {:?}", compat.version_relation);
    println!("  CoD Ready:      {}", compat.capsule_on_disk_ready);
    if let Some(dev) = &compat.matched_device {
        println!(
            "  Target Device:  {} ({}, cur={:?}, min={:?})",
            dev.name, dev.device_id, dev.version_raw, dev.version_lowest_raw
        );
    }
    for err in &compat.blocking_errors {
        println!("  BLOCKING ERROR: {err}");
    }
    print_warnings(compat);
}

fn print_warnings(compat: &CompatibilityReport) {
    for w in &compat.warnings {
        let tag = match w.severity {
            WarningSeverity::Info => "INFO",
            WarningSeverity::Caution => "CAUTION",
            WarningSeverity::Critical => "CRITICAL",
        };
        println!("  [{tag}] {}: {}", w.code, w.message);
    }
}

#[cfg(test)]
mod tests {
    use super::conversion_is_blocked;
    use fwbridge_core::model::{CompatibilityReport, VersionRelation};

    fn report(version_relation: VersionRelation) -> CompatibilityReport {
        CompatibilityReport {
            matched_device: None,
            guid_matched: false,
            version_relation,
            capsule_on_disk_ready: false,
            blocking_errors: vec!["blocked".to_owned()],
            warnings: Vec::new(),
        }
    }

    #[test]
    fn force_cannot_bypass_anti_rollback() {
        assert!(conversion_is_blocked(
            &report(VersionRelation::BelowMinimum),
            true
        ));
    }

    #[test]
    fn force_can_bypass_other_compatibility_errors() {
        assert!(!conversion_is_blocked(
            &report(VersionRelation::Unknown),
            true
        ));
        assert!(conversion_is_blocked(
            &report(VersionRelation::Unknown),
            false
        ));
    }
}
