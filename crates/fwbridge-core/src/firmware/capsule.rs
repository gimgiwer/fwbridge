use uuid::Uuid;

use crate::error::{FwBridgeError, Result};
use crate::model::{AmiFidInfo, CapsuleInfo, FmpImageInfo};
use crate::unpack::{find_all_subslice_offsets, find_subslice};

/// `EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID` (`6dcbd5ed-e82d-4c44-bda1-7194199ad92a`).
pub const FMP_CAPSULE_GUID: Uuid = Uuid::from_u128(0x6dcbd5ed_e82d_4c44_bda1_7194199ad92a);

/// AMI Aptio signed firmware capsule GUID (`4a3ca68b-7723-48fb-803d-578cc1fec44d`).
pub const AMI_APTIO_CAPSULE_GUID: Uuid = Uuid::from_u128(0x4a3ca68b_7723_48fb_803d_578cc1fec44d);

/// Header size options when wrapping a raw payload in `EFI_CAPSULE_HEADER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapsuleHeaderSize {
    Header28,
    Header4096,
}

impl CapsuleHeaderSize {
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::Header28 => 28,
            Self::Header4096 => 4096,
        }
    }
}

/// Parses an `EFI_CAPSULE_HEADER` (and embedded FMP items if `CapsuleGuid == FMP_CAPSULE_GUID`).
#[must_use]
pub fn parse_capsule(data: &[u8]) -> Option<CapsuleInfo> {
    if data.len() < 28 {
        return None;
    }
    let guid_bytes: [u8; 16] = data[0..16].try_into().ok()?;
    let capsule_guid = Uuid::from_bytes_le(guid_bytes);
    let header_size = u32::from_le_bytes([data[16], data[17], data[18], data[19]]);
    let flags = u32::from_le_bytes([data[20], data[21], data[22], data[23]]);
    let capsule_image_size = u32::from_le_bytes([data[24], data[25], data[26], data[27]]);

    if header_size < 28 || header_size > capsule_image_size {
        return None;
    }
    if (capsule_image_size as usize) > data.len() {
        return None;
    }

    let mut fmp_images = Vec::new();
    if capsule_guid == FMP_CAPSULE_GUID {
        let body_start = header_size as usize;
        let body_end = capsule_image_size as usize;
        if let Some(images) = parse_fmp_header(&data[body_start..body_end]) {
            fmp_images = images;
        }
    }

    Some(CapsuleInfo {
        capsule_guid,
        header_size,
        flags,
        capsule_image_size,
        fmp_images,
    })
}

fn parse_fmp_header(body: &[u8]) -> Option<Vec<FmpImageInfo>> {
    // EFI_FIRMWARE_MANAGEMENT_CAPSULE_HEADER: Version(u32), EmbeddedDriverCount(u16), PayloadItemCount(u16)
    if body.len() < 8 {
        return None;
    }
    let version = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    if version != 1 {
        return None;
    }
    let driver_count = u16::from_le_bytes([body[4], body[5]]) as usize;
    let payload_count = u16::from_le_bytes([body[6], body[7]]) as usize;
    let total_offsets = driver_count.checked_add(payload_count)?;
    let table_end = 8usize.checked_add(total_offsets.checked_mul(8)?)?;
    if table_end > body.len() {
        return None;
    }

    let mut images = Vec::new();
    for idx in driver_count..total_offsets {
        let off_pos = 8 + idx * 8;
        let item_off = u64::from_le_bytes([
            body[off_pos],
            body[off_pos + 1],
            body[off_pos + 2],
            body[off_pos + 3],
            body[off_pos + 4],
            body[off_pos + 5],
            body[off_pos + 6],
            body[off_pos + 7],
        ]);
        let Ok(item_off) = usize::try_from(item_off) else {
            continue;
        };
        if item_off.checked_add(32).is_none_or(|e| e > body.len()) {
            continue;
        }
        let img = &body[item_off..];
        // UEFI 2.10 §23.2: v1=32B, v2=40B (+HardwareInstance), v3=48B (+ImageCapsuleSupport).
        let img_ver = u32::from_le_bytes([img[0], img[1], img[2], img[3]]);
        let hdr_len = match img_ver {
            1 => 32usize,
            2 => 40usize,
            3 => 48usize,
            _ => continue,
        };
        if item_off.checked_add(hdr_len).is_none_or(|e| e > body.len()) {
            continue;
        }
        let guid_bytes: [u8; 16] = img[4..20].try_into().ok()?;
        let update_image_type_id = Uuid::from_bytes_le(guid_bytes);
        let update_image_index = img[20];
        let update_image_size = u32::from_le_bytes([img[24], img[25], img[26], img[27]]);
        let image_end = item_off
            .checked_add(hdr_len)
            .and_then(|start| start.checked_add(update_image_size as usize));
        if image_end.is_none_or(|end| end > body.len()) {
            return None;
        }
        let hardware_instance = if img_ver >= 2 {
            u64::from_le_bytes([
                img[32], img[33], img[34], img[35], img[36], img[37], img[38], img[39],
            ])
        } else {
            0
        };
        let (fw_version, lowest_supported_version) =
            parse_fmp_payload_header(img, hdr_len, update_image_size);
        images.push(FmpImageInfo {
            update_image_type_id,
            update_image_index,
            update_image_size,
            hardware_instance,
            fw_version,
            lowest_supported_version,
        });
    }

    Some(images)
}

fn parse_fmp_payload_header(
    img_slice: &[u8],
    hdr_len: usize,
    update_image_size: u32,
) -> (Option<u32>, Option<u32>) {
    // Search inside the image payload window for EDK2 FMP_PAYLOAD_HEADER ("MSS1").
    let start = hdr_len.min(img_slice.len());
    let end = start
        .saturating_add(update_image_size as usize)
        .min(img_slice.len());
    let search_end = end.min(start.saturating_add(16 * 1024));
    let Some(rel) = find_subslice(&img_slice[start..search_end], b"MSS1") else {
        return (None, None);
    };
    let off = start + rel;
    if off.checked_add(16).is_none_or(|e| e > img_slice.len()) {
        return (None, None);
    }
    let header_size = u32::from_le_bytes([
        img_slice[off + 4],
        img_slice[off + 5],
        img_slice[off + 6],
        img_slice[off + 7],
    ]);
    if header_size < 16 {
        return (None, None);
    }
    if header_size as usize > end.saturating_sub(start) {
        return (None, None);
    }
    let fw_version = u32::from_le_bytes([
        img_slice[off + 8],
        img_slice[off + 9],
        img_slice[off + 10],
        img_slice[off + 11],
    ]);
    let lowest = u32::from_le_bytes([
        img_slice[off + 12],
        img_slice[off + 13],
        img_slice[off + 14],
        img_slice[off + 15],
    ]);
    (Some(fw_version), Some(lowest))
}

/// Scans for an AMI Aptio V `$FID` (`FW_VERSION`) firmware identifier block.
#[must_use]
pub fn parse_ami_fid(data: &[u8]) -> Option<AmiFidInfo> {
    // AMI Aptio V FW_VERSION layout (StructVersion == 0x04):
    // +0x00 "$FID"(4B), +0x04 StructVersion(u8), +0x05 StructSize(u16 LE),
    // +0x07 BiosTag(9B), +0x26 ProjectMajorVersion(3B), +0x29 ProjectMinorVersion(2B),
    // +0x2c Year(u16 LE), +0x2e Month(u8), +0x2f Day(u8).
    for off in find_all_subslice_offsets(data, b"$FID") {
        if off.checked_add(0x30).is_none_or(|e| e > data.len()) {
            continue;
        }
        if data[off + 4] != 0x04 {
            continue;
        }
        let project_tag = read_ascii_field(&data[off + 0x07..off + 0x10]);
        let major = read_ascii_field(&data[off + 0x26..off + 0x29]);
        let minor = read_ascii_field(&data[off + 0x29..off + 0x2b]);
        let bios_version = match (major, minor) {
            (Some(maj), Some(min)) => Some(format!("{maj}.{min}")),
            (Some(maj), None) => Some(maj),
            (None, Some(min)) => Some(min),
            (None, None) => None,
        };
        let year = u16::from_le_bytes([data[off + 0x2c], data[off + 0x2d]]);
        let month = data[off + 0x2e];
        let day = data[off + 0x2f];
        let build_date = if (2000..=2100).contains(&year)
            && (1..=12).contains(&month)
            && (1..=31).contains(&day)
        {
            Some(format!("{year:04}-{month:02}-{day:02}"))
        } else {
            None
        };

        if project_tag.is_some() || bios_version.is_some() || build_date.is_some() {
            return Some(AmiFidInfo {
                project_tag,
                bios_version,
                build_date,
            });
        }
    }

    None
}

fn read_ascii_field(slice: &[u8]) -> Option<String> {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let text = &slice[..end];
    if text.is_empty() || !text.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
        return None;
    }
    let s = String::from_utf8_lossy(text).trim().to_owned();
    if s.is_empty() { None } else { Some(s) }
}

/// Prepends an `EFI_CAPSULE_HEADER` (28 or 4096 bytes zero-padded) to `payload`.
///
/// # Errors
/// Returns an error if `payload.len() + header_size` overflows `u32`.
pub fn wrap_capsule_header(
    payload: &[u8],
    capsule_guid: Uuid,
    flags: u32,
    header_size: CapsuleHeaderSize,
) -> Result<Vec<u8>> {
    let hdr_len = header_size.bytes();
    let total = payload
        .len()
        .checked_add(hdr_len)
        .ok_or_else(|| FwBridgeError::Package("capsule size overflow".to_owned()))?;
    let total_u32 = u32::try_from(total)
        .map_err(|_| FwBridgeError::Package("capsule exceeds 4 GiB UEFI limit".to_owned()))?;
    let hdr_u32 = u32::try_from(hdr_len)
        .map_err(|_| FwBridgeError::Package("header size overflow".to_owned()))?;

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&capsule_guid.to_bytes_le());
    out.extend_from_slice(&hdr_u32.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&total_u32.to_le_bytes());
    out.resize(hdr_len, 0);
    out.extend_from_slice(payload);
    Ok(out)
}
