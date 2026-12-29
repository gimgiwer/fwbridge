pub mod archive;
pub mod dell_pfs;
#[cfg(feature = "inno")]
pub mod inno;
#[cfg(feature = "nsis")]
pub mod nsis;
pub mod sevenz;

use crate::error::{FwBridgeError, Result};
use crate::model::{ContainerKind, UnpackedFile};

pub const MAX_DEPTH: usize = 4;
pub const MAX_TOTAL_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_FILES: usize = 256;
pub const MAX_ARCHIVE_ENTRIES: usize = MAX_FILES * 8;

pub(crate) type RawEntry = (String, Vec<u8>);

#[derive(Debug)]
pub(crate) struct UnpackBudget {
    total_bytes: usize,
    file_count: usize,
}

impl UnpackBudget {
    const fn new() -> Self {
        Self {
            total_bytes: 0,
            file_count: 0,
        }
    }

    pub(crate) const fn remaining(&self) -> usize {
        MAX_TOTAL_BYTES.saturating_sub(self.total_bytes)
    }

    #[cfg(any(feature = "inno", feature = "nsis"))]
    pub(crate) const fn remaining_files(&self) -> usize {
        MAX_FILES.saturating_sub(self.file_count)
    }

    fn reserve(&mut self, len: usize) -> Result<()> {
        if self.file_count >= MAX_FILES {
            return Err(FwBridgeError::LimitExceeded(format!(
                "file count exceeded {MAX_FILES}"
            )));
        }
        let next = self.total_bytes.saturating_add(len);
        if next > MAX_TOTAL_BYTES {
            return Err(FwBridgeError::LimitExceeded(format!(
                "unpacked byte budget exceeded {MAX_TOTAL_BYTES} bytes"
            )));
        }
        self.file_count += 1;
        self.total_bytes = next;
        Ok(())
    }
}

/// Sanitizes an archive entry path to prevent directory traversal and NUL injection.
///
/// # Errors
/// Returns [`FwBridgeError::UnsafePath`] if the path contains traversal segments, drive prefixes, or NUL bytes.
pub fn sanitize_entry_path(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(FwBridgeError::UnsafePath(raw.to_owned()));
    }
    let normalized = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains(':') {
            return Err(FwBridgeError::UnsafePath(raw.to_owned()));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(FwBridgeError::UnsafePath(raw.to_owned()));
    }
    Ok(parts.join("/"))
}

/// Returns the byte offset of the PE overlay (end of the last physical section), if `data` is a PE.
#[must_use]
pub fn pe_overlay_offset(data: &[u8]) -> Option<usize> {
    use object::LittleEndian as LE;
    use object::read::pe::{PeFile32, PeFile64};

    let sections = PeFile64::parse(data)
        .map(|pe| pe.section_table())
        .or_else(|_| PeFile32::parse(data).map(|pe| pe.section_table()))
        .ok()?;
    sections
        .iter()
        .map(|section| {
            let start = section.pointer_to_raw_data.get(LE) as usize;
            start.saturating_add(section.size_of_raw_data.get(LE) as usize)
        })
        .max()
        .filter(|&end| end > 0 && end <= data.len())
}

/// Recursively unpacks an OEM container or returns the raw file when no container matches.
///
/// # Errors
/// Returns an error if an archive is malformed, contains unsafe paths, or exceeds unpack limits.
pub fn unpack_recursive(
    root_name: &str,
    data: &[u8],
) -> Result<(Vec<ContainerKind>, Vec<UnpackedFile>)> {
    let mut containers = Vec::new();
    let mut out = Vec::new();
    let mut budget = UnpackBudget::new();
    unpack_node(
        root_name,
        data,
        0,
        &[],
        &mut budget,
        &mut containers,
        &mut out,
    )?;
    Ok((containers, out))
}

fn unpack_node(
    name: &str,
    data: &[u8],
    depth: usize,
    trail: &[ContainerKind],
    budget: &mut UnpackBudget,
    containers: &mut Vec<ContainerKind>,
    out: &mut Vec<UnpackedFile>,
) -> Result<()> {
    if depth < MAX_DEPTH
        && let Some((kind, entries)) = try_extract_container(data, budget)?
    {
        if !containers.contains(&kind) {
            containers.push(kind);
        }
        let mut next_trail = trail.to_vec();
        next_trail.push(kind);
        for (entry_path, entry_bytes) in entries {
            let safe_path = sanitize_entry_path(&entry_path)?;
            let full_path = if depth == 0 {
                safe_path
            } else {
                format!("{name}/{safe_path}")
            };
            if is_archive_candidate(&full_path, &entry_bytes) {
                unpack_node(
                    &full_path,
                    &entry_bytes,
                    depth + 1,
                    &next_trail,
                    budget,
                    containers,
                    out,
                )?;
            } else {
                out.push(UnpackedFile {
                    path: full_path,
                    data: entry_bytes,
                    container_trail: next_trail.clone(),
                });
            }
        }
        return Ok(());
    }

    // Only charge leaf inputs at root depth; nested entries were already reserved on extraction.
    if depth == 0 {
        budget.reserve(data.len())?;
    }
    let mut next_trail = trail.to_vec();
    if next_trail.is_empty() {
        next_trail.push(ContainerKind::Raw);
        if !containers.contains(&ContainerKind::Raw) {
            containers.push(ContainerKind::Raw);
        }
    }
    out.push(UnpackedFile {
        path: sanitize_entry_path(name)?,
        data: data.to_vec(),
        container_trail: next_trail,
    });
    Ok(())
}

fn is_archive_candidate(path: &str, data: &[u8]) -> bool {
    let has_ext = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("exe")
                || ext.eq_ignore_ascii_case("zip")
                || ext.eq_ignore_ascii_case("7z")
                || ext.eq_ignore_ascii_case("cab")
        });
    if has_ext {
        return true;
    }
    data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
        || data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"MSCF")
}

// Bound the number and cumulative input size of speculative parses per format.
fn sfx_slices<'a>(data: &'a [u8], overlay: usize, magic: &[u8]) -> impl Iterator<Item = &'a [u8]> {
    const MAX_PROBES: usize = 8;
    let mut remaining = 512 * 1024 * 1024usize;
    let mut region = &data[overlay..];
    let mut offsets = find_all_subslice_offsets(region, magic);
    if offsets.is_empty() && overlay != 0 {
        region = data;
        offsets = find_all_subslice_offsets(region, magic);
    }
    offsets
        .into_iter()
        .take(MAX_PROBES)
        .map_while(move |offset| {
            let slice = &region[offset..];
            remaining = remaining.checked_sub(slice.len())?;
            Some(slice)
        })
}

fn try_extract_container(
    data: &[u8],
    budget: &mut UnpackBudget,
) -> Result<Option<(ContainerKind, Vec<RawEntry>)>> {
    // 1. Direct or SFX 7-Zip
    if let Some((is_sfx, entries)) = sevenz::try_extract(data, budget)? {
        let kind = if is_sfx {
            ContainerKind::SevenZipSfx
        } else {
            ContainerKind::SevenZip
        };
        return Ok(Some((kind, entries)));
    }

    // 2. Direct or SFX ZIP / CAB
    if let Some((kind, entries)) = archive::try_extract(data, budget)? {
        return Ok(Some((kind, entries)));
    }

    // 3. Inno Setup (only for PE files; checked before Dell PFS to avoid unnecessary scans)
    #[cfg(feature = "inno")]
    if data.starts_with(b"MZ")
        && let Some(entries) = inno::try_extract(data, budget)?
    {
        return Ok(Some((ContainerKind::InnoSetup, entries)));
    }

    // 4. NSIS (only for PE files)
    #[cfg(feature = "nsis")]
    if data.starts_with(b"MZ")
        && let Some(entries) = nsis::try_extract(data, budget)?
    {
        return Ok(Some((ContainerKind::Nsis, entries)));
    }

    // 5. Dell PFS.HDR. inside PE (anchored on Dell's 10-byte zlib section header)
    if let Some(entries) = dell_pfs::try_extract(data, budget)? {
        return Ok(Some((ContainerKind::DellPfs, entries)));
    }

    Ok(None)
}

pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Returns up to 64 starting offsets of `needle` inside `haystack`.
pub(crate) fn find_all_subslice_offsets(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let mut pos = 0usize;
    while pos + needle.len() <= haystack.len() && hits.len() < 64 {
        let Some(rel) = find_subslice(&haystack[pos..], needle) else {
            break;
        };
        let off = pos + rel;
        hits.push(off);
        pos = off + 1;
    }
    hits
}

pub(crate) fn reserve_budget(budget: &mut UnpackBudget, len: usize) -> Result<()> {
    budget.reserve(len)
}

/// Reads from `reader` while enforcing the global file count and byte budget.
pub(crate) fn read_bounded<R: std::io::Read>(
    reader: R,
    budget: &mut UnpackBudget,
) -> Result<Vec<u8>> {
    use std::io::Read as _;

    if budget.file_count >= MAX_FILES {
        return Err(FwBridgeError::LimitExceeded(format!(
            "file count exceeded {MAX_FILES}"
        )));
    }
    let remaining = budget.remaining();
    let cap = (remaining as u64).saturating_add(1);
    let mut buf = Vec::new();
    reader.take(cap).read_to_end(&mut buf)?;
    if buf.len() > remaining {
        return Err(FwBridgeError::LimitExceeded(format!(
            "unpacked byte budget exceeded {MAX_TOTAL_BYTES} bytes"
        )));
    }
    budget.file_count += 1;
    budget.total_bytes = budget.total_bytes.saturating_add(buf.len());
    Ok(buf)
}
