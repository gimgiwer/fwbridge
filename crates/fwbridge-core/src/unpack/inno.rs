use std::collections::HashSet;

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
        Err(innospect::Error::NotPe | innospect::Error::NotInnoSetup) => return Ok(None),
        Err(err) => return Err(FwBridgeError::Parse(format!("inno setup header: {err}"))),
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

    let mut seen = HashSet::new();
    let mut files = Vec::new();
    for entry in installer.files() {
        if installer.file_location_for(entry).is_none() {
            continue;
        }
        let name = if !entry.destination.is_empty() {
            entry.destination.as_str()
        } else if !entry.source.is_empty() {
            entry.source.as_str()
        } else {
            "inno_file.bin"
        };
        // Conditional [Files] entries can share both the destination and stored bytes.
        if !seen.insert((entry.location_index, name)) {
            continue;
        }
        let path = relative_destination(name);
        let reader = installer.extract(entry).map_err(|e| match e {
            innospect::Error::TooLarge { what, limit } => {
                FwBridgeError::LimitExceeded(format!("inno extract limit ({what}: {limit})"))
            }
            other => FwBridgeError::Parse(format!("inno extract error: {other}")),
        })?;
        let bytes = read_bounded(reader, budget)?;
        files.push((path.to_owned(), bytes));
    }

    Ok(Some(files))
}

fn relative_destination(name: &str) -> &str {
    // Treat the leading install directory as a placeholder. Never evaluate Pascal code.
    if let Some((root, path)) = name.split_once(['\\', '/'])
        && (root.eq_ignore_ascii_case("{app}")
            || root.eq_ignore_ascii_case("{tmp}")
            || (root.starts_with("{code:") && root.ends_with('}')))
    {
        return path;
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unpack::{MAX_FILES, MAX_TOTAL_BYTES};

    const SETUP: &[u8] = include_bytes!("../../tests/fixtures/inno-setup.bin");

    #[test]
    fn only_a_leading_install_directory_is_removed() {
        for root in ["{app}", "{TMP}", "{code:GetExtractPath|}"] {
            assert_eq!(
                relative_destination(&format!(r"{root}\sub\bios.fd")),
                r"sub\bios.fd"
            );
        }
        for path in [
            "bios.fd",
            "sub/{app}/bios.fd",
            "{code:broken/bios.fd",
            "C:/bios.fd",
        ] {
            assert_eq!(relative_destination(path), path);
        }
    }

    #[test]
    fn inno_limits_declared_entries_before_deduplication() {
        let mut budget = UnpackBudget {
            total_bytes: 0,
            file_count: MAX_FILES - 1,
        };
        assert!(matches!(
            try_extract(SETUP, &mut budget),
            Err(FwBridgeError::LimitExceeded(_))
        ));
        assert_eq!(budget.remaining_files(), 1);
    }

    #[test]
    fn inno_counts_unique_destinations_with_exact_byte_budget() -> Result<()> {
        let mut budget = UnpackBudget {
            total_bytes: MAX_TOTAL_BYTES - 2 * b"fwbridge test image\n".len(),
            file_count: 0,
        };
        assert!(try_extract(SETUP, &mut budget)?.is_some());
        assert_eq!(budget.remaining(), 0);
        assert!(matches!(
            try_extract(SETUP, &mut budget),
            Err(FwBridgeError::LimitExceeded(_))
        ));
        assert_eq!(budget.remaining_files(), MAX_FILES - 2);
        Ok(())
    }
}
