use std::io::Cursor;

use sevenz_rust2::{ArchiveReader, Password};

use super::{
    MAX_ARCHIVE_ENTRIES, RawEntry, UnpackBudget, find_all_subslice_offsets, pe_overlay_offset,
    read_bounded,
};
use crate::error::{FwBridgeError, Result};

const SEVENZ_MAGIC: &[u8; 6] = &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];

pub(crate) fn try_extract(
    data: &[u8],
    budget: &mut UnpackBudget,
) -> Result<Option<(bool, Vec<RawEntry>)>> {
    let candidates: Vec<(bool, usize)> = if data.starts_with(SEVENZ_MAGIC) {
        vec![(false, 0)]
    } else if data.starts_with(b"MZ") {
        let overlay = pe_overlay_offset(data).unwrap_or(0).min(data.len());
        let mut offs: Vec<usize> = find_all_subslice_offsets(&data[overlay..], SEVENZ_MAGIC)
            .into_iter()
            .map(|rel| overlay + rel)
            .collect();
        if offs.is_empty() {
            offs = find_all_subslice_offsets(data, SEVENZ_MAGIC);
        }
        offs.into_iter().map(|off| (true, off)).collect()
    } else {
        return Ok(None);
    };

    if candidates.is_empty() {
        return Ok(None);
    }

    let mut chosen: Option<(bool, ArchiveReader<Cursor<&[u8]>>)> = None;
    for (is_sfx, start) in candidates {
        if let Ok(reader) = ArchiveReader::new(Cursor::new(&data[start..]), Password::empty()) {
            chosen = Some((is_sfx, reader));
            break;
        }
    }
    let Some((is_sfx, mut reader)) = chosen else {
        return Ok(None);
    };

    let mut files = Vec::new();
    let mut entry_count = 0usize;
    let mut limit_err: Option<FwBridgeError> = None;
    let res = reader.for_each_entries(|entry, entry_reader| {
        entry_count += 1;
        if entry_count > MAX_ARCHIVE_ENTRIES {
            let err = FwBridgeError::LimitExceeded(format!(
                "7z archive entry count exceeded {MAX_ARCHIVE_ENTRIES}"
            ));
            let msg = err.to_string();
            limit_err = Some(err);
            return Err(sevenz_rust2::Error::Io(
                std::io::Error::other(msg),
                "entry_limit".into(),
            ));
        }
        if entry.is_directory() {
            return Ok(true);
        }
        match read_bounded(entry_reader, budget) {
            Ok(buf) => {
                files.push((entry.name().to_owned(), buf));
                Ok(true)
            }
            Err(err) => {
                let msg = err.to_string();
                if matches!(err, FwBridgeError::LimitExceeded(_)) {
                    limit_err = Some(err);
                }
                Err(sevenz_rust2::Error::Io(
                    std::io::Error::other(msg),
                    "budget".into(),
                ))
            }
        }
    });

    if let Some(err) = limit_err {
        return Err(err);
    }
    res.map_err(|e| FwBridgeError::Parse(format!("failed to extract 7z entries: {e}")))?;

    Ok(Some((is_sfx, files)))
}
