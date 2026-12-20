use crate::model::{
    CompatibilityReport, FirmwareArtifact, HostProbe, PackageReport, RiskWarning, VersionRelation,
    WarningSeverity,
};

/// Cross-checks a firmware artifact against the live host probe and package sidecars.
#[must_use]
pub fn evaluate_compatibility(
    report: &PackageReport,
    artifact: &FirmwareArtifact,
    host: &HostProbe,
) -> CompatibilityReport {
    let mut blocking_errors = Vec::new();
    let mut warnings = Vec::new();

    let matched_device = artifact.esrt_guid.and_then(|guid| {
        host.esrt_devices
            .iter()
            .find(|dev| dev.guids.contains(&guid))
            .cloned()
    });

    let guid_matched = matched_device.is_some();
    if artifact.esrt_guid.is_none() {
        blocking_errors.push(
            "firmware artifact does not expose an ESRT GUID; pass --guid <UUID> to override"
                .to_owned(),
        );
    } else if host.esrt_devices.is_empty() {
        blocking_errors.push(
            "no ESRT / uefi_capsule devices were detected on this host; use --no-host for offline packaging or --force to override".to_owned(),
        );
        warnings.push(RiskWarning {
            code: "NO_HOST_ESRT_DEVICES".to_owned(),
            severity: WarningSeverity::Caution,
            message: "no ESRT / uefi_capsule devices were detected on this host; compatibility could not be confirmed".to_owned(),
        });
    } else if !guid_matched {
        blocking_errors.push(format!(
            "artifact ESRT GUID {} does not match any ESRT device on this host",
            artifact
                .esrt_guid
                .map_or_else(String::new, |g| g.to_string())
        ));
    }

    let version_relation = compute_version_relation(artifact, matched_device.as_ref());
    match version_relation {
        VersionRelation::BelowMinimum => {
            blocking_errors.push(
                "firmware version is below host ESRT lowest_supported_fw_version (anti-rollback)"
                    .to_owned(),
            );
        }
        VersionRelation::SameVersion => {
            warnings.push(RiskWarning {
                code: "SAME_VERSION".to_owned(),
                severity: WarningSeverity::Caution,
                message: "firmware matches the currently installed version (note: fwupd compares '{v}.0' as newer than integer '{v}' on number-format devices)".to_owned(),
            });
        }
        VersionRelation::Downgrade => {
            warnings.push(RiskWarning {
                code: "FIRMWARE_DOWNGRADE".to_owned(),
                severity: WarningSeverity::Caution,
                message: "firmware is older than the currently installed version; BIOS Back Flash must be enabled and settings/keys may reset".to_owned(),
            });
        }
        VersionRelation::Upgrade | VersionRelation::Unknown => {}
    }

    collect_host_warnings(report, artifact, host, &mut warnings);

    CompatibilityReport {
        matched_device,
        guid_matched,
        version_relation,
        capsule_on_disk_ready: host.capsule_on_disk_supported && guid_matched,
        blocking_errors,
        warnings,
    }
}

fn compute_version_relation(
    artifact: &FirmwareArtifact,
    matched_device: Option<&crate::model::EsrtDevice>,
) -> VersionRelation {
    let (Some(version), Some(device)) = (artifact.esrt_version.map(u64::from), matched_device)
    else {
        return VersionRelation::Unknown;
    };
    if device
        .version_lowest_raw
        .is_some_and(|minimum| version < minimum)
    {
        return VersionRelation::BelowMinimum;
    }
    match device.version_raw {
        Some(current) if version > current => VersionRelation::Upgrade,
        Some(current) if version == current => VersionRelation::SameVersion,
        Some(_) => VersionRelation::Downgrade,
        None => VersionRelation::Unknown,
    }
}

fn collect_host_warnings(
    report: &PackageReport,
    artifact: &FirmwareArtifact,
    host: &HostProbe,
    warnings: &mut Vec<RiskWarning>,
) {
    if !host.capsule_on_disk_supported {
        let shell_note = if report.efi_tools.is_empty() {
            String::new()
        } else {
            format!(
                " (EFI flash tools found: {}; UEFI Shell fallback may be required)",
                report.efi_tools.join(", ")
            )
        };
        warnings.push(RiskWarning {
            code: "CAPSULE_ON_DISK_UNSUPPORTED".to_owned(),
            severity: WarningSeverity::Critical,
            message: format!(
                "host OsIndicationsSupported does not advertise Capsule-on-Disk (bit 0x04){shell_note}"
            ),
        });
    }

    let mut battery_bound = 25u32;
    if let Some(ini) = &report.platform_ini {
        if ini.force_flash_all == Some(true) || ini.update_factory_copy == Some(true) {
            let custom_sb = host.custom_security == Some(true);
            warnings.push(RiskWarning {
                code: "NVRAM_SECURE_BOOT_RESET_RISK".to_owned(),
                severity: if custom_sb {
                    WarningSeverity::Critical
                } else {
                    WarningSeverity::Caution
                },
                message: if custom_sb {
                    "platform.ini sets ForceFlash ALL=1 / UpdateFactoryCopy=1 and host has Custom Secure Boot keys — flashing may wipe custom PK/KEK/db keys and EFI BootOrder entries while keeping Secure Boot enabled; back up keys and ensure /EFI/BOOT/BOOTX64.EFI fallback before rebooting".to_owned()
                } else {
                    "platform.ini sets ForceFlash ALL=1 / UpdateFactoryCopy=1 — BIOS Setup settings and EFI BootOrder entries may reset to defaults".to_owned()
                },
            });
        }
        if let Some(bound) = ini.battery_bound {
            battery_bound = bound;
        }
    }

    if host.ac_online == Some(false) {
        warnings.push(RiskWarning {
            code: "AC_POWER_REQUIRED".to_owned(),
            severity: WarningSeverity::Critical,
            message: "AC power adapter is offline; plug in AC power before staging or rebooting"
                .to_owned(),
        });
    }

    if let Some(pct) = host.battery_percent
        && u32::from(pct) < battery_bound
    {
        warnings.push(RiskWarning {
            code: "LOW_BATTERY".to_owned(),
            severity: WarningSeverity::Critical,
            message: format!("battery is {pct}% which is below minimum ({battery_bound}%)"),
        });
    }

    if let Some(free) = host.esp_free_bytes {
        let required = (artifact.size as u64).saturating_mul(2);
        if free < required {
            warnings.push(RiskWarning {
                code: "ESP_LOW_SPACE".to_owned(),
                severity: WarningSeverity::Critical,
                message: format!(
                    "ESP free space ({free} B) is less than 2x payload size ({required} B)"
                ),
            });
        }
    }

    warnings.push(RiskWarning {
        code: "TPM_PCR_CHANGE".to_owned(),
        severity: WarningSeverity::Info,
        message: "BIOS updates alter TPM PCR 0/7 measurements; keep your LUKS recovery passphrase or BitLocker key ready".to_owned(),
    });
}
