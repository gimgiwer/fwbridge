use uuid::Uuid;

use crate::model::{InfSidecarInfo, PlatformIniInfo};

/// Parses Insyde `platform.ini` content into key safety and flashing flags.
#[must_use]
pub fn parse_platform_ini(raw: &[u8]) -> PlatformIniInfo {
    let text = decode_ini_or_inf_text(raw);
    let mut info = PlatformIniInfo::default();
    let mut section = String::new();

    for raw_line in text.lines() {
        let stripped = raw_line.split(';').next().unwrap_or("");
        let line = stripped.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().trim_matches('"');

        match (section.as_str(), key.as_str()) {
            ("ac_adapter", "flag") => info.ac_flag = val.parse().ok(),
            ("ac_adapter", "batterycheck") => info.battery_check = parse_bool_flag(val),
            ("ac_adapter", "batterybound") => info.battery_bound = val.parse().ok(),
            ("bios_version_check", "flag") => info.bios_version_check_flag = val.parse().ok(),
            ("forceflash", "all") => info.force_flash_all = parse_bool_flag(val),
            ("securityflashfactoryupdate", "updatefactorycopy") => {
                info.update_factory_copy = parse_bool_flag(val);
            }
            ("secureupdate", "viaesp") => info.via_esp = val.parse().ok(),
            ("platform_check", k) if k.starts_with("platformname") && !val.is_empty() => {
                info.platform_names.push(val.to_owned());
            }
            _ => {}
        }
    }

    info
}

/// Parses a Windows Firmware Update `.inf` file for ESRT GUID (`FirmwareId`) and version.
///
/// Supports both `key = value` assignments and `AddReg` directives (`HKR,,FirmwareId,,{GUID}`).
#[must_use]
pub fn parse_firmware_inf(path: &str, raw: &[u8]) -> Option<InfSidecarInfo> {
    let text = decode_ini_or_inf_text(raw);
    let mut info = InfSidecarInfo {
        file_path: path.to_owned(),
        ..InfSidecarInfo::default()
    };

    for raw_line in text.lines() {
        let line = raw_line.split(';').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.to_ascii_uppercase().starts_with("HKR,") {
            parse_hkr_line(line, &mut info);
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().trim_matches('"');

        if key == "driverver" {
            info.driver_ver = Some(val.to_owned());
        } else if key.contains("firmwareid") {
            let trimmed = val.trim_matches(|c| c == '{' || c == '}');
            if let Ok(guid) = Uuid::parse_str(trimmed) {
                info.firmware_id = Some(guid);
            }
        } else if key.contains("firmwareversion") {
            info.firmware_version = parse_u32_hex_or_dec(val);
        }
    }

    if info.firmware_id.is_some() || info.firmware_version.is_some() {
        Some(info)
    } else {
        None
    }
}

fn parse_hkr_line(line: &str, info: &mut InfSidecarInfo) {
    // Format: HKR, [subkey], value-entry-name, [flags], value
    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
    if parts.len() < 5 {
        return;
    }
    let name = parts[2].trim_matches('"').to_ascii_lowercase();
    let val = parts[4].trim_matches('"');
    if name == "firmwareid" {
        let trimmed = val.trim_matches(|c| c == '{' || c == '}');
        if let Ok(guid) = Uuid::parse_str(trimmed) {
            info.firmware_id = Some(guid);
        }
    } else if name == "firmwareversion" {
        info.firmware_version = parse_u32_hex_or_dec(val);
    }
}

fn decode_ini_or_inf_text(raw: &[u8]) -> String {
    if raw.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else if let Some(rest) = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(rest).into_owned()
    } else {
        String::from_utf8_lossy(raw).into_owned()
    }
}

fn parse_bool_flag(val: &str) -> Option<bool> {
    match val {
        "1" | "true" | "TRUE" => Some(true),
        "0" | "false" | "FALSE" => Some(false),
        _ => None,
    }
}

fn parse_u32_hex_or_dec(val: &str) -> Option<u32> {
    let trimmed = val.split(',').next()?.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}
