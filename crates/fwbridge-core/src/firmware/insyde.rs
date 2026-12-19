use uuid::Uuid;

use super::pe_sig::extract_certs_from_pkcs7;
use crate::model::{InsydeInfo, PlatformIniInfo};
use crate::unpack::{find_all_subslice_offsets, find_subslice};

const BVDT_START: &[u8; 6] = b"$BVDT$";
const BVDT_END: &[u8; 9] = b"$ENDOFBVD";

/// Parses `InsydeH2O` `$_IFLASH_*` and `$BVDT$` metadata from a `.fd` or `isflash.bin` image.
#[must_use]
pub fn parse_insyde(data: &[u8]) -> Option<(InsydeInfo, Option<PlatformIniInfo>)> {
    let bios_hdr = find_valid_iflash(data, b"$_IFLASH_BIOSIMG");
    let ini_hdr = find_valid_iflash(data, b"$_IFLASH_INI_IMG");
    let cr2_hdr = find_valid_iflash(data, b"$_IFLASH_BIOSCR2");
    let bvdt_off = find_subslice(data, BVDT_START);
    if bios_hdr.is_none() && bvdt_off.is_none() {
        return None;
    }

    let is_efi_app = is_uefi_application(data);
    let mut iflash_sections = Vec::new();
    for tag in [
        "$_IFLASH_DRV_IMG",
        "$_IFLASH_BIOSIMG",
        "$_IFLASH_INI_IMG",
        "$_IFLASH_BIOSCER",
        "$_IFLASH_BIOSCR2",
    ] {
        if find_valid_iflash(data, tag.as_bytes()).is_some() {
            iflash_sections.push(tag.to_owned());
        }
    }

    let bios_image_size = bios_hdr.map(|(_, sz)| sz);

    let embedded_ini = ini_hdr.and_then(|(off, sz)| {
        let start = off.checked_add(24)?;
        let end = start.checked_add(sz as usize)?;
        if end > data.len() {
            return None;
        }
        Some(super::sidecar::parse_platform_ini(&data[start..end]))
    });

    let certs = cr2_hdr
        .map(|(off, sz)| {
            let start = off.saturating_add(24).min(data.len());
            let span = if sz > 0 { sz as usize } else { 32 * 1024 };
            let end = start.saturating_add(span).min(data.len());
            extract_certs_from_pkcs7(&data[start..end], "IFLASH_BIOSCR2")
        })
        .unwrap_or_default();

    let mut info = InsydeInfo {
        is_efi_app,
        bios_version: None,
        platform_model: None,
        codebase_version: None,
        release_date: None,
        esrt_guid: None,
        esrt_version: None,
        bios_image_size,
        iflash_sections,
        certs,
    };

    if let Some(off) = bvdt_off {
        let end = find_subslice(&data[off..], BVDT_END).map_or_else(
            || off.saturating_add(1024).min(data.len()),
            |rel| off.saturating_add(rel).saturating_add(10).min(data.len()),
        );
        parse_bvdt(&data[off..end], &mut info);
    }

    Some((info, embedded_ini))
}

fn find_valid_iflash(data: &[u8], tag: &[u8]) -> Option<(usize, u32)> {
    // Valid $_IFLASH header: tag(16B) + TotalSize(u32 LE) + ImageSize(u32 LE).
    for off in find_all_subslice_offsets(data, tag) {
        let Some(hdr_end) = off.checked_add(24) else {
            continue;
        };
        if hdr_end > data.len() {
            continue;
        }
        let total_sz = u32::from_le_bytes([
            data[off + 16],
            data[off + 17],
            data[off + 18],
            data[off + 19],
        ]);
        let img_sz = u32::from_le_bytes([
            data[off + 20],
            data[off + 21],
            data[off + 22],
            data[off + 23],
        ]);
        if total_sz >= img_sz
            && hdr_end
                .checked_add(img_sz as usize)
                .is_some_and(|end| end <= data.len())
        {
            return Some((off, img_sz));
        }
    }
    None
}

fn is_uefi_application(data: &[u8]) -> bool {
    if data.len() < 0x40 || !data.starts_with(b"MZ") {
        return false;
    }
    let pe_off = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
    let Some(sig_end) = pe_off.checked_add(4) else {
        return false;
    };
    if sig_end > data.len() || &data[pe_off..sig_end] != b"PE\0\0" {
        return false;
    }
    let Some(subsys_off) = pe_off.checked_add(24 + 68) else {
        return false;
    };
    let Some(subsys_end) = subsys_off.checked_add(2) else {
        return false;
    };
    if subsys_end > data.len() {
        return false;
    }
    u16::from_le_bytes([data[subsys_off], data[subsys_off + 1]]) == 10
}

fn parse_bvdt(bvdt: &[u8], info: &mut InsydeInfo) {
    // Skip `$BVDT$` marker (6 bytes) and scan `$`-prefixed null-padded ASCII fields.
    let mut strings = Vec::new();
    let mut pos = 6usize.min(bvdt.len());
    while pos < bvdt.len() && strings.len() < 4 {
        if bvdt[pos] != b'$' {
            pos += 1;
            continue;
        }
        if bvdt[pos..].starts_with(b"$BME$")
            || bvdt[pos..].starts_with(b"$RDATE")
            || bvdt[pos..].starts_with(b"$ESRT")
            || bvdt[pos..].starts_with(b"$_MSC_VER")
            || bvdt[pos..].starts_with(BVDT_END)
        {
            break;
        }
        let end = bvdt[pos + 1..]
            .iter()
            .position(|&b| b == 0 || b == 0xFF)
            .map_or(bvdt.len(), |rel| pos + 1 + rel);
        let text = String::from_utf8_lossy(&bvdt[pos + 1..end])
            .trim()
            .to_owned();
        if !text.is_empty() && text.is_ascii() {
            strings.push(text);
        }
        pos = end.saturating_add(1);
    }

    info.bios_version = strings.first().cloned();
    info.platform_model = strings.get(1).cloned();
    info.codebase_version = strings.get(2).cloned();

    if let Some(rd) = find_subslice(bvdt, b"$RDATE")
        && rd + 9 <= bvdt.len()
    {
        let yy = bvdt[rd + 6];
        let mm = bvdt[rd + 7];
        let dd = bvdt[rd + 8];
        if is_valid_bcd(yy) && is_valid_bcd(mm) && is_valid_bcd(dd) {
            let month_val = bcd_to_u8(mm);
            let day_val = bcd_to_u8(dd);
            if (1..=12).contains(&month_val) && (1..=31).contains(&day_val) {
                info.release_date = Some(format!("20{yy:02x}-{mm:02x}-{dd:02x}"));
            }
        }
    }

    if let Some(esrt) = find_subslice(bvdt, b"$ESRT")
        && esrt + 25 <= bvdt.len()
    {
        // Layout: "$ESRT" (5B) + version (4B LE u32) + EFI_GUID (16B mixed-endian).
        let ver = u32::from_le_bytes([
            bvdt[esrt + 5],
            bvdt[esrt + 6],
            bvdt[esrt + 7],
            bvdt[esrt + 8],
        ]);
        let guid_bytes: [u8; 16] = [
            bvdt[esrt + 9],
            bvdt[esrt + 10],
            bvdt[esrt + 11],
            bvdt[esrt + 12],
            bvdt[esrt + 13],
            bvdt[esrt + 14],
            bvdt[esrt + 15],
            bvdt[esrt + 16],
            bvdt[esrt + 17],
            bvdt[esrt + 18],
            bvdt[esrt + 19],
            bvdt[esrt + 20],
            bvdt[esrt + 21],
            bvdt[esrt + 22],
            bvdt[esrt + 23],
            bvdt[esrt + 24],
        ];
        info.esrt_version = Some(ver);
        info.esrt_guid = Some(Uuid::from_bytes_le(guid_bytes));
    }
}

const fn is_valid_bcd(b: u8) -> bool {
    (b >> 4) <= 9 && (b & 0x0F) <= 9
}

const fn bcd_to_u8(b: u8) -> u8 {
    ((b >> 4) * 10) + (b & 0x0F)
}
