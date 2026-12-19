use std::io::Read;

use flate2::read::ZlibDecoder;

use super::{RawEntry, UnpackBudget, find_all_subslice_offsets, find_subslice, reserve_budget};
use crate::error::{FwBridgeError, Result};

const PFS_MAGIC: &[u8; 8] = b"PFS.HDR.";
/// Dell's 10-byte zlib section signature preceding compressed `PFS.HDR.` payloads.
const DELL_ZLIB_ANCHOR: &[u8; 10] = b"\xEE\xAA\x76\x1B\xEC\xBB\x20\xF1\xE6\x51";
const MAX_PFS_ZLIB_ATTEMPTS: usize = 8;

/// Attempts to locate and extract Dell `PFS.HDR.` firmware payloads anchored on Dell's header magic.
pub(crate) fn try_extract(data: &[u8], budget: &mut UnpackBudget) -> Result<Option<Vec<RawEntry>>> {
    if !data.starts_with(b"MZ") {
        return Ok(None);
    }

    // Check anchored zlib-compressed PFS streams first (avoids scanning every 0x78 byte).
    let mut attempts = 0usize;
    for anchor_off in find_all_subslice_offsets(data, DELL_ZLIB_ANCHOR) {
        if attempts >= MAX_PFS_ZLIB_ATTEMPTS {
            break;
        }
        let search_start = anchor_off.saturating_add(DELL_ZLIB_ANCHOR.len());
        let search_end = search_start.saturating_add(16).min(data.len());
        if search_start >= search_end {
            continue;
        }
        let Some(rel) = find_subslice(&data[search_start..search_end], &[0x78]) else {
            continue;
        };
        let z_off = search_start + rel;
        if z_off + 2 > data.len() {
            continue;
        }
        let cmf_flg = data[z_off + 1];
        if cmf_flg != 0x9C && cmf_flg != 0xDA && cmf_flg != 0x01 && cmf_flg != 0x5E {
            continue;
        }
        attempts += 1;
        let remaining = budget.remaining();
        let mut decoder = ZlibDecoder::new(&data[z_off..]);
        let mut probe = [0u8; 16];
        if decoder.read_exact(&mut probe).is_err() || !probe.starts_with(PFS_MAGIC) {
            continue;
        }
        let mut full = probe.to_vec();
        let take_cap = (remaining.saturating_sub(full.len()) as u64).saturating_add(1);
        if decoder.take(take_cap).read_to_end(&mut full).is_err() {
            continue;
        }
        if full.len() > remaining {
            return Err(FwBridgeError::LimitExceeded(format!(
                "Dell PFS stream exceeded remaining unpack budget ({remaining} bytes)"
            )));
        }
        let entries = parse_pfs_entries(&full, budget)?;
        if !entries.is_empty() {
            return Ok(Some(entries));
        }
    }

    Ok(None)
}

fn parse_pfs_entries(pfs: &[u8], budget: &mut UnpackBudget) -> Result<Vec<RawEntry>> {
    // PFS.HDR. layout: 8-byte magic, 4-byte version, 4-byte payload size.
    if pfs.len() < 16 || !pfs.starts_with(PFS_MAGIC) {
        return Ok(Vec::new());
    }
    let payload_size = u32::from_le_bytes([pfs[12], pfs[13], pfs[14], pfs[15]]) as usize;
    let end = 16usize.saturating_add(payload_size).min(pfs.len());
    let mut cursor = 16usize;
    let mut out = Vec::new();
    let mut idx = 0usize;

    // DellPfsEntryBase (R1=72B, R2=88B):
    // +0x00 GUID(16B), +0x10 HeaderVersion(u32), +0x14 VersionType(u32),
    // +0x18 Version(4*u16), +0x20 Reserved(u64),
    // +0x28 DataSize(u32), +0x2C DataSigSize(u32),
    // +0x30 DataMetSize(u32), +0x34 DataMetSigSize(u32), +0x38 Unknown(16B or 32B).
    while let Some(min_end) = cursor.checked_add(56)
        && min_end <= end
    {
        let hdr_ver = u32::from_le_bytes([
            pfs[cursor + 16],
            pfs[cursor + 17],
            pfs[cursor + 18],
            pfs[cursor + 19],
        ]);
        let hdr_len = match hdr_ver {
            1 => 72usize,
            2 => 88usize,
            _ => break,
        };
        let Some(data_start) = cursor.checked_add(hdr_len) else {
            break;
        };
        if data_start > end {
            break;
        }

        let data_sz = u32::from_le_bytes([
            pfs[cursor + 40],
            pfs[cursor + 41],
            pfs[cursor + 42],
            pfs[cursor + 43],
        ]) as usize;
        let rsa_sz = u32::from_le_bytes([
            pfs[cursor + 44],
            pfs[cursor + 45],
            pfs[cursor + 46],
            pfs[cursor + 47],
        ]) as usize;
        let pmim_sz = u32::from_le_bytes([
            pfs[cursor + 48],
            pfs[cursor + 49],
            pfs[cursor + 50],
            pfs[cursor + 51],
        ]) as usize;
        let pmim_rsa_sz = u32::from_le_bytes([
            pfs[cursor + 52],
            pfs[cursor + 53],
            pfs[cursor + 54],
            pfs[cursor + 55],
        ]) as usize;

        let Some(data_end) = data_start.checked_add(data_sz) else {
            break;
        };
        let Some(next) = data_end
            .checked_add(rsa_sz)
            .and_then(|v| v.checked_add(pmim_sz))
            .and_then(|v| v.checked_add(pmim_rsa_sz))
        else {
            break;
        };
        if data_end > end || next > end {
            break;
        }
        if data_sz > 0 {
            reserve_budget(budget, data_sz)?;
            out.push((
                format!("dell_pfs_{idx}.bin"),
                pfs[data_start..data_end].to_vec(),
            ));
            idx += 1;
        }
        if next <= cursor {
            break;
        }
        cursor = next;
    }

    Ok(out)
}
