use innospect::InnoInstaller;

use super::{RawEntry, UnpackBudget, read_bounded};
use crate::error::{FwBridgeError, Result};

pub(crate) fn try_extract(data: &[u8], budget: &mut UnpackBudget) -> Result<Option<Vec<RawEntry>>> {
    let installer = match InnoInstaller::from_bytes(data) {
        Ok(inst) => inst,
        Err(innospect::Error::TooLarge { what, limit }) => {
            return Err(FwBridgeError::LimitExceeded(format!(
                "inno installer limit exceeded ({what}: {limit})"
            )));
        }
        Err(_) => return Ok(None),
    };

    if installer.files().len() > budget.remaining_files() {
        return Err(FwBridgeError::LimitExceeded(format!(
            "inno installer declares {} files, exceeding remaining budget ({})",
            installer.files().len(),
            budget.remaining_files()
        )));
    }

    // Reject oversized declared uncompressed sizes before innospect allocates chunk buffers.
    let mut declared_total = 0u64;
    let remaining = budget.remaining() as u64;
    for loc in installer.file_locations() {
        let chunk_end = loc
            .chunk_sub_offset
            .checked_add(loc.original_size)
            .ok_or_else(|| FwBridgeError::LimitExceeded("inno chunk offset overflow".to_owned()))?;
        if chunk_end > remaining {
            return Err(FwBridgeError::LimitExceeded(format!(
                "inno chunk size ({chunk_end} bytes) exceeds remaining budget ({remaining} bytes)"
            )));
        }
        declared_total = declared_total.saturating_add(loc.original_size);
        if declared_total > remaining {
            return Err(FwBridgeError::LimitExceeded(format!(
                "inno total declared size exceeds remaining budget ({remaining} bytes)"
            )));
        }
    }

    let mut files = Vec::new();
    for entry in installer.files() {
        if installer.file_location_for(entry).is_none() {
            continue;
        }
        let reader = installer.extract(entry).map_err(|e| match e {
            innospect::Error::TooLarge { what, limit } => {
                FwBridgeError::LimitExceeded(format!("inno extract limit ({what}: {limit})"))
            }
            other => FwBridgeError::Parse(format!("inno extract error: {other}")),
        })?;
        let bytes = read_bounded(reader, budget)?;
        let name = if !entry.destination.is_empty() {
            entry.destination.as_str()
        } else if !entry.source.is_empty() {
            entry.source.as_str()
        } else {
            "inno_file.bin"
        };
        let clean = name
            .replace("{app}\\", "")
            .replace("{tmp}\\", "")
            .replace("{app}/", "")
            .replace("{tmp}/", "");
        files.push((clean, bytes));
    }

    Ok(Some(files))
}
