use std::io::Cursor;

use cab::Cabinet;
use zip::ZipArchive;

use super::{
    MAX_ARCHIVE_ENTRIES, RawEntry, UnpackBudget, pe_overlay_offset, read_bounded, sfx_slices,
};
use crate::error::{FwBridgeError, Result};
use crate::model::ContainerKind;

pub(crate) fn try_extract(
    data: &[u8],
    budget: &mut UnpackBudget,
) -> Result<Option<(ContainerKind, Vec<RawEntry>)>> {
    const ZIP: &[u8] = b"PK\x03\x04";
    const CAB: &[u8] = b"MSCF";
    if data.starts_with(ZIP) {
        let archive = ZipArchive::new(Cursor::new(data))
            .map_err(|e| FwBridgeError::Parse(format!("failed to read zip archive: {e}")))?;
        return Ok(Some((ContainerKind::Zip, extract_zip(archive, budget)?)));
    }
    if data.starts_with(CAB) {
        let cabinet = Cabinet::new(Cursor::new(data))
            .map_err(|e| FwBridgeError::Parse(format!("failed to read cab archive: {e}")))?;
        return Ok(Some((ContainerKind::Cab, extract_cab(cabinet, budget)?)));
    }
    if data.starts_with(b"MZ") {
        let overlay = pe_overlay_offset(data).unwrap_or(0);
        if let Some(archive) =
            sfx_slices(data, overlay, ZIP).find_map(|s| ZipArchive::new(Cursor::new(s)).ok())
        {
            return Ok(Some((ContainerKind::ZipSfx, extract_zip(archive, budget)?)));
        }
        if let Some(cabinet) =
            sfx_slices(data, overlay, CAB).find_map(|s| Cabinet::new(Cursor::new(s)).ok())
        {
            return Ok(Some((ContainerKind::CabSfx, extract_cab(cabinet, budget)?)));
        }
    }
    Ok(None)
}

fn extract_zip(
    mut archive: ZipArchive<Cursor<&[u8]>>,
    budget: &mut UnpackBudget,
) -> Result<Vec<RawEntry>> {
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

fn extract_cab(
    mut cabinet: Cabinet<Cursor<&[u8]>>,
    budget: &mut UnpackBudget,
) -> Result<Vec<RawEntry>> {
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
