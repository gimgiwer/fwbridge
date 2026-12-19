use nsis::{NsisInstaller, SolidStatus};

use super::{RawEntry, UnpackBudget, reserve_budget};
use crate::error::{FwBridgeError, Result};

pub(crate) fn try_extract(data: &[u8], budget: &mut UnpackBudget) -> Result<Option<Vec<RawEntry>>> {
    let installer = match NsisInstaller::builder(data)
        .max_decompressed_size(budget.remaining())
        .parse()
    {
        Ok(inst) => inst,
        Err(nsis::Error::OutputTooLarge { limit }) => {
            return Err(FwBridgeError::LimitExceeded(format!(
                "nsis stream exceeded limit ({limit} bytes)"
            )));
        }
        Err(_) => return Ok(None),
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
