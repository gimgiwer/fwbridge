use std::io::Cursor;

use cab::Cabinet;
use zip::ZipArchive;

use super::{
    MAX_ARCHIVE_ENTRIES, RawEntry, UnpackBudget, find_all_subslice_offsets, pe_overlay_offset,
    read_bounded,
};
use crate::error::{FwBridgeError, Result};
use crate::model::ContainerKind;

pub(crate) fn try_extract(
    data: &[u8],
    budget: &mut UnpackBudget,
) -> Result<Option<(ContainerKind, Vec<RawEntry>)>> {
    if data.starts_with(b"PK\x03\x04") {
        return extract_zip(data, budget).map(|files| Some((ContainerKind::Zip, files)));
    }
    if data.starts_with(b"MSCF") {
        return extract_cab(data, budget).map(|files| Some((ContainerKind::Cab, files)));
    }

    if data.starts_with(b"MZ") {
        let overlay = pe_overlay_offset(data).unwrap_or(0).min(data.len());
        if let Some(found) =
            try_sfx_offsets(data, overlay, b"PK\x03\x04", ContainerKind::ZipSfx, budget)?
        {
            return Ok(Some(found));
        }
        if let Some(found) = try_sfx_offsets(data, overlay, b"MSCF", ContainerKind::CabSfx, budget)?
        {
            return Ok(Some(found));
        }
    }

    Ok(None)
}

fn try_sfx_offsets(
    data: &[u8],
    overlay: usize,
    magic: &[u8],
    kind: ContainerKind,
    budget: &mut UnpackBudget,
) -> Result<Option<(ContainerKind, Vec<RawEntry>)>> {
    let mut offsets: Vec<usize> = find_all_subslice_offsets(&data[overlay..], magic)
        .into_iter()
        .map(|rel| overlay + rel)
        .collect();
    if offsets.is_empty() && overlay > 0 {
        offsets = find_all_subslice_offsets(data, magic);
    }

    for off in offsets {
        let slice = &data[off..];
        let valid = match kind {
            ContainerKind::ZipSfx => ZipArchive::new(Cursor::new(slice)).is_ok(),
            ContainerKind::CabSfx => Cabinet::new(Cursor::new(slice)).is_ok(),
            _ => false,
        };
        if valid {
            let files = match kind {
                ContainerKind::ZipSfx => extract_zip(slice, budget)?,
                ContainerKind::CabSfx => extract_cab(slice, budget)?,
                _ => Vec::new(),
            };
            return Ok(Some((kind, files)));
        }
    }
    Ok(None)
}

fn extract_zip(data: &[u8], budget: &mut UnpackBudget) -> Result<Vec<(String, Vec<u8>)>> {
    let mut archive = ZipArchive::new(Cursor::new(data))
        .map_err(|e| FwBridgeError::Parse(format!("failed to read zip archive: {e}")))?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(FwBridgeError::LimitExceeded(format!(
            "zip archive entry count ({}) exceeded {MAX_ARCHIVE_ENTRIES}",
            archive.len()
        )));
    }
    let mut out = Vec::new();
    for idx in 0..archive.len() {
        let file = archive
            .by_index(idx)
            .map_err(|e| FwBridgeError::Parse(format!("zip entry error: {e}")))?;
        if file.is_dir() {
            continue;
        }
        let entry_name = file
            .name()
            .map_err(|e| FwBridgeError::Parse(format!("zip entry name error: {e}")))?
            .into_owned();
        let buf = read_bounded(file, budget)?;
        out.push((entry_name, buf));
    }
    Ok(out)
}

fn extract_cab(data: &[u8], budget: &mut UnpackBudget) -> Result<Vec<(String, Vec<u8>)>> {
    let mut cabinet = Cabinet::new(Cursor::new(data))
        .map_err(|e| FwBridgeError::Parse(format!("failed to read cab archive: {e}")))?;
    let names: Vec<String> = cabinet
        .folder_entries()
        .flat_map(|folder| folder.file_entries())
        .map(|entry| entry.name().to_owned())
        .collect();
    if names.len() > MAX_ARCHIVE_ENTRIES {
        return Err(FwBridgeError::LimitExceeded(format!(
            "cab archive entry count ({}) exceeded {MAX_ARCHIVE_ENTRIES}",
            names.len()
        )));
    }

    let mut out = Vec::new();
    for name in names {
        let reader = cabinet
            .read_file(&name)
            .map_err(|e| FwBridgeError::Parse(format!("cab entry {name}: {e}")))?;
        let buf = read_bounded(reader, budget)?;
        out.push((name, buf));
    }
    Ok(out)
}
