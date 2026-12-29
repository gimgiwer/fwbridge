use fwbridge_core::model::{
    AuthenticodeDigest, CertSummary, CertificateVerificationStatus, CompatibilityReport,
    ContainerKind, FirmwareArtifact, HostProbe, PackageReport, WarningSeverity,
};
use fwbridge_core::package::PackageOptions;

use crate::cli::ConvertArgs;

pub(crate) fn print_host_probe(host: &HostProbe) {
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

pub(crate) fn print_package_report(report: &PackageReport) {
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
    if let Some(status) = report.outer_pe_authenticode_digest {
        println!(
            "  Outer Authenticode digest: {}",
            digest_description(status)
        );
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
    if let Some(status) = cand.authenticode_digest {
        println!("      Authenticode digest: {}", digest_description(status));
    }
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
        println!("        X.509 chain: unavailable");
        return;
    };
    let status = match verification.status {
        CertificateVerificationStatus::Trusted => "trusted",
        CertificateVerificationStatus::Expired => "expired",
        CertificateVerificationStatus::ValidUntrusted => "valid-untrusted",
        CertificateVerificationStatus::Invalid => "invalid",
        CertificateVerificationStatus::Unavailable => "unavailable",
    };
    println!("        X.509 chain: {status} — {}", verification.reason);
    if !verification.chain.is_empty() {
        println!("        Chain: {}", verification.chain.join(" -> "));
    }
    if let Some(store) = &verification.trust_store {
        println!("        Trust store: {store}");
    }
}

pub(crate) fn print_compatibility(compat: &CompatibilityReport) {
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

fn digest_description(status: AuthenticodeDigest) -> &'static str {
    match status {
        AuthenticodeDigest::Match => "matches (signer not verified)",
        AuthenticodeDigest::Mismatch => "mismatch (contents differ from the embedded digest)",
        AuthenticodeDigest::Unsigned => "unsigned (no PE certificate table)",
        AuthenticodeDigest::Unavailable => "unavailable (malformed or unsupported PE or signature)",
    }
}

pub(crate) fn print_digest_warnings(report: &PackageReport, artifact: &FirmwareArtifact) {
    let outer = if report.containers == [ContainerKind::Raw] {
        None
    } else {
        report.outer_pe_authenticode_digest
    };
    let payload = artifact.authenticode_digest;
    for (label, status) in [("outer PE", outer), ("payload", payload)] {
        if let Some(digest) = status
            && digest != AuthenticodeDigest::Match
        {
            eprintln!(
                "warning: {label} Authenticode digest: {}",
                digest_description(digest)
            );
        }
    }
}

pub(crate) fn print_convert_summary(
    args: &ConvertArgs,
    artifact: &FirmwareArtifact,
    payload_len: usize,
    opts: &PackageOptions,
    compat: Option<&CompatibilityReport>,
) {
    println!("Generated fwupd cabinet: {}", args.output.display());
    println!("  Payload:        {} ({payload_len} bytes)", artifact.path);
    println!("  ESRT GUID:      {}", opts.esrt_guid);
    println!(
        "  Version:        {} (format: {})",
        opts.version_string, opts.version_format
    );
    println!("  Release Date:   {}", opts.release_date);
    if let Some(cap_path) = &args.emit_capsule {
        println!("Generated standalone capsule: {}", cap_path.display());
    }
    if let Some(c) = compat {
        println!();
        print_warnings(c);
    }
    println!();
    println!("Review the CAB metadata before use:");
    println!("  fwupdmgr get-details {}", args.output.display());
}
