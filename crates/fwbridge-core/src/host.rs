use std::fs;
use std::path::Path;
use std::process::Command;

use serde::Deserialize;
use uuid::Uuid;

use crate::model::{DmiInfo, EsrtDevice, HostProbe};

const DF_PATH: &str = "/usr/bin/df";
const FWUPDMGR_PATH: &str = "/usr/bin/fwupdmgr";

const OS_INDICATIONS_SUPPORTED_VAR: &str =
    "/sys/firmware/efi/efivars/OsIndicationsSupported-8be4df61-93ca-11d2-aa0d-00e098032b8c";
const SECURE_BOOT_VAR: &str =
    "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";
const SETUP_MODE_VAR: &str =
    "/sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c";
const CUSTOM_SECURITY_VAR: &str =
    "/sys/firmware/efi/efivars/CustomSecurity-59d1c24f-50f1-401a-b101-f33e0daed443";
const CUSTOM_SECURITY_ALT_VAR: &str =
    "/sys/firmware/efi/efivars/CustomMode-8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// Probes the local Linux host in strictly read-only, unprivileged mode.
#[must_use]
pub fn probe_host() -> HostProbe {
    let dmi = read_dmi();
    let os_indications_supported = read_efivar_u64(OS_INDICATIONS_SUPPORTED_VAR);
    let capsule_on_disk_supported = os_indications_supported.is_some_and(|v| (v & 0x04) != 0);
    let secure_boot_enabled = read_efivar_bool(SECURE_BOOT_VAR);
    let setup_mode = read_efivar_bool(SETUP_MODE_VAR);
    let custom_security =
        read_efivar_bool(CUSTOM_SECURITY_VAR).or_else(|| read_efivar_bool(CUSTOM_SECURITY_ALT_VAR));
    let kernel_lockdown = read_lockdown();
    let (ac_online, battery_percent) = read_power_supply();
    let (esp_mount, esp_free_bytes) = read_esp_space();
    let mut esrt_devices = read_fwupdmgr_esrt();
    if esrt_devices.is_empty() {
        esrt_devices = read_sysfs_esrt();
    } else {
        enrich_capsule_flags_from_sysfs(&mut esrt_devices);
    }

    HostProbe {
        dmi,
        os_indications_supported,
        capsule_on_disk_supported,
        secure_boot_enabled,
        custom_security,
        setup_mode,
        kernel_lockdown,
        ac_online,
        battery_percent,
        esp_mount,
        esp_free_bytes,
        esrt_devices,
    }
}

fn read_trimmed(path: &str) -> Option<String> {
    let s = fs::read_to_string(path).ok()?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn read_dmi() -> DmiInfo {
    DmiInfo {
        sys_vendor: read_trimmed("/sys/class/dmi/id/sys_vendor"),
        product_name: read_trimmed("/sys/class/dmi/id/product_name"),
        product_version: read_trimmed("/sys/class/dmi/id/product_version"),
        bios_version: read_trimmed("/sys/class/dmi/id/bios_version"),
        bios_date: read_trimmed("/sys/class/dmi/id/bios_date"),
        board_name: read_trimmed("/sys/class/dmi/id/board_name"),
    }
}

/// Parses a Linux `efivars` raw file (4-byte attribute header + LE integer payload).
#[must_use]
pub fn parse_efivar_u64_bytes(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < 8 {
        return None;
    }
    let payload = &bytes[4..];
    let mut arr = [0u8; 8];
    let copy_len = payload.len().min(8);
    arr[..copy_len].copy_from_slice(&payload[..copy_len]);
    Some(u64::from_le_bytes(arr))
}

fn read_efivar_u64(path: &str) -> Option<u64> {
    let bytes = fs::read(path).ok()?;
    parse_efivar_u64_bytes(&bytes)
}

fn read_efivar_bool(path: &str) -> Option<bool> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() < 5 {
        return None;
    }
    Some(bytes[4] != 0)
}

fn read_lockdown() -> Option<String> {
    let raw = fs::read_to_string("/sys/kernel/security/lockdown").ok()?;
    for tok in raw.split_whitespace() {
        if tok.starts_with('[') && tok.ends_with(']') {
            return Some(tok[1..tok.len() - 1].to_owned());
        }
    }
    Some(raw.trim().to_owned())
}

fn read_power_supply() -> (Option<bool>, Option<u8>) {
    let Ok(entries) = fs::read_dir("/sys/class/power_supply") else {
        return (None, None);
    };
    let mut ac_online: Option<bool> = None;
    let mut battery_pct: Option<u8> = None;

    for entry in entries.flatten() {
        let p = entry.path();
        let kind = fs::read_to_string(p.join("type"))
            .ok()
            .map(|s| s.trim().to_owned());
        match kind.as_deref() {
            Some("Mains") => {
                if let Ok(online) = fs::read_to_string(p.join("online")) {
                    let is_online = online.trim() == "1";
                    ac_online = Some(ac_online.unwrap_or(false) || is_online);
                }
            }
            Some("Battery") => {
                // Skip peripheral batteries (e.g. Bluetooth mice/keyboards).
                let scope = fs::read_to_string(p.join("scope"))
                    .ok()
                    .map(|s| s.trim().to_owned());
                if scope.as_deref() == Some("Device") {
                    continue;
                }
                if let Ok(cap) = fs::read_to_string(p.join("capacity"))
                    && let Ok(pct) = cap.trim().parse::<u8>()
                {
                    battery_pct = Some(pct);
                }
            }
            _ => {}
        }
    }

    (ac_online, battery_pct)
}

fn read_esp_space() -> (Option<String>, Option<u64>) {
    let mounts = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    let mut found_esp = None;
    for candidate in ["/boot/efi", "/efi", "/boot"] {
        let is_vfat_mount = mounts.lines().any(|line| {
            let mut cols = line.split_whitespace();
            let _dev = cols.next();
            let mnt = cols.next();
            let fstype = cols.next();
            mnt == Some(candidate) && fstype == Some("vfat")
        });
        if is_vfat_mount || Path::new(candidate).join("EFI").exists() {
            found_esp = Some(candidate);
            break;
        }
    }
    let Some(esp) = found_esp else {
        return (None, None);
    };
    if let Ok(out) = Command::new(DF_PATH)
        .args(["-B1", "--output=avail", esp])
        .output()
        && out.status.success()
    {
        let txt = String::from_utf8_lossy(&out.stdout);
        if let Some(last) = txt.lines().last()
            && let Ok(free) = last.trim().parse::<u64>()
        {
            return (Some(esp.to_owned()), Some(free));
        }
    }
    (Some(esp.to_owned()), None)
}

#[derive(Debug, Deserialize)]
struct FwupdJson {
    #[serde(rename = "Devices", default)]
    devices: Vec<FwupdDeviceJson>,
}

#[derive(Debug, Deserialize)]
struct FwupdDeviceJson {
    #[serde(rename = "DeviceId", default)]
    device_id: String,
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Summary")]
    summary: Option<String>,
    #[serde(rename = "Plugin", default)]
    plugin: String,
    #[serde(rename = "Guid", default)]
    guids: Vec<String>,
    #[serde(rename = "Version", default)]
    version: String,
    #[serde(rename = "VersionRaw")]
    version_raw: Option<u64>,
    #[serde(rename = "VersionLowestRaw")]
    version_lowest_raw: Option<u64>,
    #[serde(rename = "VersionFormat")]
    version_format: Option<String>,
    #[serde(rename = "Flags", default)]
    flags: Vec<String>,
}

/// Parses `fwupdmgr get-devices --json` output and returns `uefi_capsule` ESRT devices.
#[must_use]
pub fn parse_fwupdmgr_json(raw: &[u8]) -> Vec<EsrtDevice> {
    let Ok(parsed) = serde_json::from_slice::<FwupdJson>(raw) else {
        return Vec::new();
    };

    parsed
        .devices
        .into_iter()
        .filter(|d| d.plugin == "uefi_capsule")
        .map(|d| {
            let guids = d
                .guids
                .iter()
                .filter_map(|g| Uuid::parse_str(g).ok())
                .collect();
            EsrtDevice {
                device_id: d.device_id,
                name: d.name,
                summary: d.summary,
                guids,
                version: d.version,
                version_raw: d.version_raw,
                version_lowest_raw: d.version_lowest_raw,
                version_format: d.version_format,
                flags: d.flags,
                capsule_flags: None,
            }
        })
        .collect()
}

fn read_fwupdmgr_esrt() -> Vec<EsrtDevice> {
    let Ok(out) = Command::new(FWUPDMGR_PATH)
        .args(["get-devices", "--json"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_fwupdmgr_json(&out.stdout)
}

fn read_sysfs_esrt() -> Vec<EsrtDevice> {
    let Ok(entries) = fs::read_dir("/sys/firmware/efi/esrt/entries") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(fw_class) = fs::read_to_string(p.join("fw_class"))
            .ok()
            .and_then(|s| Uuid::parse_str(s.trim()).ok())
        else {
            continue;
        };
        let fw_ver = fs::read_to_string(p.join("fw_version"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let lowest = fs::read_to_string(p.join("lowest_supported_fw_version"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let cap_flags = fs::read_to_string(p.join("capsule_flags"))
            .ok()
            .and_then(|s| parse_sysfs_u32(s.trim()));

        out.push(EsrtDevice {
            device_id: format!("esrt:{fw_class}"),
            name: "System Firmware (sysfs ESRT)".to_owned(),
            summary: None,
            guids: vec![fw_class],
            version: fw_ver.map_or_else(|| "unknown".to_owned(), |v| v.to_string()),
            version_raw: fw_ver,
            version_lowest_raw: lowest,
            version_format: Some("number".to_owned()),
            flags: vec!["internal".to_owned(), "updatable".to_owned()],
            capsule_flags: cap_flags,
        });
    }
    out
}

fn enrich_capsule_flags_from_sysfs(devices: &mut [EsrtDevice]) {
    let sysfs = read_sysfs_esrt();
    for dev in devices {
        if let Some(m) = sysfs
            .iter()
            .find(|s| s.guids.iter().any(|g| dev.guids.contains(g)))
        {
            dev.capsule_flags = m.capsule_flags;
        }
    }
}

/// Parses a decimal or `0x`-prefixed hexadecimal `u32` sysfs value.
#[must_use]
pub fn parse_sysfs_u32(raw: &str) -> Option<u32> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        raw.parse::<u32>().ok()
    }
}
