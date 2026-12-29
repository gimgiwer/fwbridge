use nsis::{NsisInstaller, SolidStatus, addressmap::PeOverlay, header::scan_for_first_header};

use super::{MAX_TOTAL_BYTES, RawEntry, UnpackBudget, reserve_budget};
use crate::error::{FwBridgeError, Result};

pub(crate) fn try_extract(data: &[u8], budget: &mut UnpackBudget) -> Result<Option<Vec<RawEntry>>> {
    // NSIS's decompression budget excludes the declared setup header length.
    let Ok(overlay) = PeOverlay::from_bytes(data) else {
        return Ok(None);
    };
    let Ok((offset, header)) = scan_for_first_header(overlay.overlay()) else {
        // A corrupt FirstHeader can still carry the full NSIS signature.
        if overlay.overlay().windows(16).any(|bytes| {
            matches!(bytes[0], 0xef | 0xed)
                && bytes[1..4] == *b"\xbe\xad\xde"
                && matches!(&bytes[4..], b"NullsoftInst" | b"nsisinstall\0")
        }) {
            return Err(FwBridgeError::Parse("invalid NSIS first header".to_owned()));
        }
        return Ok(None);
    };
    if header.length_of_header().unsigned_abs() as usize > MAX_TOTAL_BYTES {
        return Err(FwBridgeError::LimitExceeded(
            "nsis setup header too large".to_owned(),
        ));
    }
    let installer = match NsisInstaller::builder(data)
        .with_overlay_offset(overlay.overlay_offset())
        .with_first_header_overlay_offset(offset)
        .max_decompressed_size(budget.remaining())
        .parse()
    {
        Ok(inst) => inst,
        Err(nsis::Error::OutputTooLarge { limit }) => {
            return Err(FwBridgeError::LimitExceeded(format!(
                "nsis stream exceeded limit ({limit} bytes)"
            )));
        }
        Err(err) => return Err(FwBridgeError::Parse(format!("nsis setup header: {err}"))),
    };

    if let SolidStatus::Truncated { limit } = installer.solid_status() {
        return Err(FwBridgeError::LimitExceeded(format!(
            "nsis solid stream truncated at limit ({limit} bytes)"
        )));
    }

    let mut files = Vec::new();
    for entry in installer.files() {
        if budget.remaining_files() == 0 {
            return Err(FwBridgeError::LimitExceeded(
                "nsis archive exceeded remaining file count budget".to_owned(),
            ));
        }
        let extracted =
            entry.map_err(|e| FwBridgeError::Parse(format!("nsis file iter error: {e}")))?;
        let bytes = extracted.decompress().map_err(|e| match e {
            nsis::Error::OutputTooLarge { limit } => {
                FwBridgeError::LimitExceeded(format!("nsis file exceeded limit ({limit} bytes)"))
            }
            other => FwBridgeError::Parse(format!("nsis decompress error: {other}")),
        })?;
        reserve_budget(budget, bytes.len())?;
        let dest = extracted
            .dest_path()
            .map_or_else(|_| "nsis_file.bin".to_owned(), |s| s.to_string());
        let clean = dest
            .replace("$INSTDIR\\", "")
            .replace("$PLUGINSDIR\\", "")
            .replace("$TEMP\\", "");
        files.push((clean, bytes));
    }

    Ok(Some(files))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unpack::MAX_FILES;

    const NON_SOLID: &[u8] = include_bytes!("../../tests/fixtures/nsis/nsis-zlib.exe");
    const SOLID: &[u8] = include_bytes!("../../tests/fixtures/nsis/nsis-zlib-solid.exe");
    const README: &[u8] = include_bytes!("../../tests/fixtures/nsis/readme.txt");
    const SETTINGS: &[u8] = include_bytes!("../../tests/fixtures/nsis/settings.ini");
    const PAYLOAD: &[u8] = include_bytes!("../../tests/fixtures/nsis/payload.txt");
    const TOTAL_BYTES: usize = README.len() * 3 + SETTINGS.len() + PAYLOAD.len();

    #[test]
    fn oversized_nsis_header_is_rejected_before_decompression() -> Result<()> {
        let marker = b"NullsoftInst";
        let mut image = SOLID.to_vec();
        let start = image
            .windows(marker.len())
            .position(|w| w == marker)
            .ok_or_else(|| FwBridgeError::Parse("missing fixture marker".to_owned()))?
            + marker.len();
        image[start..start + 4].copy_from_slice(&i32::MAX.to_le_bytes());
        assert!(matches!(
            try_extract(&image, &mut UnpackBudget::new()),
            Err(FwBridgeError::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn extracts_solid_and_non_solid_destinations_and_bytes() -> Result<()> {
        for data in [NON_SOLID, SOLID] {
            let mut budget = UnpackBudget::new();
            let files = try_extract(data, &mut budget)?.ok_or_else(|| {
                FwBridgeError::Parse("NSIS fixture was not recognized".to_owned())
            })?;
            assert_eq!(
                files,
                vec![
                    ("readme.txt".to_owned(), README.to_vec()),
                    ("nested\\config\\settings.ini".to_owned(), SETTINGS.to_vec()),
                    ("nested\\config\\payload.txt".to_owned(), PAYLOAD.to_vec()),
                    ("helpers\\plugin.txt".to_owned(), README.to_vec()),
                    ("scratch\\temp.txt".to_owned(), README.to_vec()),
                ]
            );
            assert_eq!(budget.remaining_files(), MAX_FILES - 5);
            assert_eq!(budget.remaining(), MAX_TOTAL_BYTES - TOTAL_BYTES);
        }
        Ok(())
    }

    #[test]
    fn non_nsis_input_does_not_consume_budget() -> Result<()> {
        for data in [b"ordinary bytes".as_slice(), &NON_SOLID[..64]] {
            let mut budget = UnpackBudget::new();
            assert!(try_extract(data, &mut budget)?.is_none());
            assert_eq!(budget.remaining_files(), MAX_FILES);
            assert_eq!(budget.remaining(), MAX_TOTAL_BYTES);
        }
        Ok(())
    }

    #[test]
    fn unrelated_pe_overlay_is_not_a_corrupt_nsis_installer() -> Result<()> {
        let mut pe = include_bytes!("../../tests/fixtures/pe-digest.bin").to_vec();
        // These isolated fragments are not a complete NSIS signature.
        pe.extend_from_slice(b"\xef\0\0\0abcdefghijkl");
        pe.extend_from_slice(b"\0\xbe\xad\xdeabcdefghijkl");
        pe.extend_from_slice(b"\0\0\0\0NullsoftInst");
        assert!(try_extract(&pe, &mut UnpackBudget::new())?.is_none());
        Ok(())
    }

    #[test]
    fn exact_remaining_file_budget_succeeds_and_one_less_fails() -> Result<()> {
        for data in [NON_SOLID, SOLID] {
            let mut budget = UnpackBudget {
                total_bytes: 0,
                file_count: MAX_FILES - 5,
            };
            assert!(try_extract(data, &mut budget)?.is_some());
            assert_eq!(budget.remaining_files(), 0);

            let mut budget = UnpackBudget {
                total_bytes: 0,
                file_count: MAX_FILES - 4,
            };
            assert!(matches!(
                try_extract(data, &mut budget),
                Err(FwBridgeError::LimitExceeded(message)) if message.contains("file count")
            ));
        }
        Ok(())
    }

    #[test]
    fn non_solid_enforces_cumulative_remaining_byte_budget() -> Result<()> {
        let mut budget = UnpackBudget {
            total_bytes: MAX_TOTAL_BYTES - TOTAL_BYTES,
            file_count: 0,
        };
        assert!(try_extract(NON_SOLID, &mut budget)?.is_some());
        assert_eq!(budget.remaining(), 0);

        let mut budget = UnpackBudget {
            total_bytes: MAX_TOTAL_BYTES - TOTAL_BYTES + 1,
            file_count: 0,
        };
        assert!(matches!(
            try_extract(NON_SOLID, &mut budget),
            Err(FwBridgeError::LimitExceeded(message)) if message.contains("unpacked byte budget")
        ));
        Ok(())
    }

    #[test]
    fn rejects_file_decompression_over_remaining_budget() {
        let mut budget = UnpackBudget {
            total_bytes: MAX_TOTAL_BYTES - 8192,
            file_count: 0,
        };
        assert!(matches!(
            try_extract(NON_SOLID, &mut budget),
            Err(FwBridgeError::LimitExceeded(message)) if message.contains("nsis file")
        ));
    }

    #[test]
    fn rejects_partial_solid_stream_instead_of_returning_prefix_files() {
        let mut budget = UnpackBudget {
            total_bytes: MAX_TOTAL_BYTES - 8192,
            file_count: 0,
        };
        assert!(matches!(
            try_extract(SOLID, &mut budget),
            Err(FwBridgeError::LimitExceeded(message)) if message.contains("solid stream truncated")
        ));
        assert_eq!(budget.remaining_files(), MAX_FILES);
    }

    #[test]
    fn corrupt_non_solid_file_reports_parse_error()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let installer = NsisInstaller::from_bytes(NON_SOLID)?;
        let file = installer
            .files()
            .nth(2)
            .ok_or("missing fixture payload")??;
        assert!(file.is_compressed());
        let compressed = file.data();
        let offset = NON_SOLID
            .windows(compressed.len())
            .position(|bytes| bytes == compressed)
            .ok_or("missing compressed fixture bytes")?;
        let mut corrupted = NON_SOLID.to_vec();
        // DEFLATE block type 3 is reserved and must fail decoding.
        corrupted[offset] = 0x07;
        assert!(matches!(
            try_extract(&corrupted, &mut UnpackBudget::new()),
            Err(FwBridgeError::Parse(message)) if message.contains("nsis decompress error")
        ));
        Ok(())
    }
}
