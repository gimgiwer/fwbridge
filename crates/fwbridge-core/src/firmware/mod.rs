pub mod capsule;
mod certificate;
pub mod insyde;
pub mod pe_sig;
pub mod sidecar;

use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::model::{FirmwareArtifact, FirmwareKind, PackageReport, PlatformIniInfo, UnpackedFile};
use crate::unpack::unpack_recursive;

/// Unpacks and analyzes an OEM firmware package or raw capsule/ROM image.
///
/// # Errors
/// Returns an error if unpacking fails or hits safety limits.
pub fn analyze_package(
    input_path: &str,
    raw_input: &[u8],
) -> Result<(PackageReport, Vec<UnpackedFile>)> {
    let input_sha256 = sha256_hex(raw_input);
    let (outer_pe_certs, outer_pe_authenticode_digest) = pe_sig::inspect_pe(raw_input, "OuterPE");
    let root_name = std::path::Path::new(input_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("input.bin");

    let (containers, files) = unpack_recursive(root_name, raw_input)?;

    let mut unpacked_files = Vec::with_capacity(files.len());
    let mut efi_tools = Vec::new();
    let mut platform_ini: Option<PlatformIniInfo> = None;
    let mut inf_sidecars = Vec::new();
    let mut candidates = Vec::new();

    for file in &files {
        unpacked_files.push(file.path.clone());
        let lower = file.path.to_ascii_lowercase();

        let ext = std::path::Path::new(&file.path)
            .extension()
            .and_then(|e| e.to_str());
        if ext.is_some_and(|e| e.eq_ignore_ascii_case("efi")) {
            efi_tools.push(file.path.clone());
        } else if lower == "platform.ini" || lower.ends_with("/platform.ini") {
            platform_ini = Some(sidecar::parse_platform_ini(&file.data));
        } else if ext.is_some_and(|e| e.eq_ignore_ascii_case("inf"))
            && let Some(inf) = sidecar::parse_firmware_inf(&file.path, &file.data)
        {
            inf_sidecars.push(inf);
        }

        if let Some((artifact, embedded_ini)) = inspect_candidate(file) {
            if platform_ini.is_none() {
                platform_ini = embedded_ini;
            }
            candidates.push(artifact);
        }
    }

    // A sidecar can identify only its adjacent raw image.
    if let ([candidate], [inf]) = (candidates.as_mut_slice(), inf_sidecars.as_slice())
        && matches!(candidate.kind, FirmwareKind::RawRom)
    {
        let image = std::path::Path::new(&candidate.path);
        let sidecar = std::path::Path::new(&inf.file_path);
        if image.parent() == sidecar.parent()
            && let (Some(a), Some(b)) = (image.file_stem(), sidecar.file_stem())
            && a.eq_ignore_ascii_case(b)
        {
            candidate.esrt_guid = inf.firmware_id;
            candidate.esrt_version = inf.firmware_version;
        }
    }

    candidates.sort_by_key(|c| std::cmp::Reverse(candidate_priority(c)));

    let report = PackageReport {
        input_path: input_path.to_owned(),
        input_sha256,
        input_size: raw_input.len(),
        containers,
        outer_pe_certs,
        outer_pe_authenticode_digest,
        unpacked_files,
        efi_tools,
        platform_ini,
        inf_sidecars,
        candidates,
    };

    Ok((report, files))
}

fn inspect_candidate(file: &UnpackedFile) -> Option<(FirmwareArtifact, Option<PlatformIniInfo>)> {
    let has_fw_ext = std::path::Path::new(&file.path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("fd")
                || ext.eq_ignore_ascii_case("cap")
                || ext.eq_ignore_ascii_case("bin")
                || ext.eq_ignore_ascii_case("rom")
                || ext.eq_ignore_ascii_case("bio")
        });

    let is_fmp = file
        .data
        .starts_with(&capsule::FMP_CAPSULE_GUID.to_bytes_le());
    let capsule_parsed = capsule::parse_capsule(&file.data);
    if is_fmp && capsule_parsed.is_none() {
        return None;
    }
    // Embedded markers must not override FMP metadata.
    let insyde_parsed = if is_fmp {
        None
    } else {
        insyde::parse_insyde(&file.data)
    };

    if insyde_parsed.is_none()
        && capsule_parsed.is_none()
        && (!has_fw_ext || file.data.len() < 1024 * 1024)
    {
        return None;
    }

    let (insyde_info, embedded_ini) = match insyde_parsed {
        Some((info, ini)) => (Some(info), ini),
        None => (None, None),
    };

    let kind = classify_firmware_kind(insyde_info.as_ref(), capsule_parsed.as_ref());

    let esrt_guid = resolve_esrt_guid(insyde_info.as_ref(), capsule_parsed.as_ref());

    let ami_fid = if insyde_info.is_none() {
        capsule::parse_ami_fid(&file.data)
    } else {
        None
    };

    let esrt_version = insyde_info
        .as_ref()
        .and_then(|i| i.esrt_version)
        .or_else(|| {
            capsule_parsed
                .as_ref()
                .and_then(|c| match c.fmp_images.as_slice() {
                    [image] => Some(image),
                    _ => None,
                })
                .and_then(|img| img.fw_version)
        });
    let version_label = insyde_info
        .as_ref()
        .and_then(|i| i.bios_version.clone())
        .or_else(|| ami_fid.as_ref().and_then(|f| f.bios_version.clone()));
    let model_label = insyde_info
        .as_ref()
        .and_then(|i| i.platform_model.clone())
        .or_else(|| ami_fid.as_ref().and_then(|f| f.project_tag.clone()));
    let release_date = insyde_info
        .as_ref()
        .and_then(|i| i.release_date.clone())
        .or_else(|| ami_fid.as_ref().and_then(|f| f.build_date.clone()));
    let (pe_certs, authenticode_digest) = pe_sig::inspect_pe(&file.data, &file.path);

    Some((
        FirmwareArtifact {
            path: file.path.clone(),
            kind,
            size: file.data.len(),
            sha256: sha256_hex(&file.data),
            authenticode_digest,
            esrt_guid,
            esrt_version,
            version_label,
            model_label,
            release_date,
            insyde: insyde_info,
            capsule: capsule_parsed,
            ami_fid,
            pe_certs,
        },
        embedded_ini,
    ))
}

fn resolve_esrt_guid(
    insyde_info: Option<&crate::model::InsydeInfo>,
    capsule_parsed: Option<&crate::model::CapsuleInfo>,
) -> Option<uuid::Uuid> {
    insyde_info.and_then(|i| i.esrt_guid).or_else(|| {
        capsule_parsed.and_then(|c| match c.fmp_images.as_slice() {
            [image] => Some(image.update_image_type_id),
            [] if c.capsule_guid != capsule::FMP_CAPSULE_GUID
                && c.capsule_guid != capsule::AMI_APTIO_CAPSULE_GUID =>
            {
                Some(c.capsule_guid)
            }
            _ => None,
        })
    })
}

fn classify_firmware_kind(
    insyde_info: Option<&crate::model::InsydeInfo>,
    capsule_parsed: Option<&crate::model::CapsuleInfo>,
) -> FirmwareKind {
    if insyde_info.is_some() {
        FirmwareKind::InsydeH2o
    } else if let Some(cap) = capsule_parsed {
        if !cap.fmp_images.is_empty() || cap.capsule_guid == capsule::FMP_CAPSULE_GUID {
            FirmwareKind::UefiFmpCapsule
        } else if cap.capsule_guid == capsule::AMI_APTIO_CAPSULE_GUID {
            FirmwareKind::AmiAptioCapsule
        } else {
            FirmwareKind::UefiCapsule
        }
    } else {
        FirmwareKind::RawRom
    }
}

fn candidate_priority(cand: &FirmwareArtifact) -> usize {
    let mut score = match cand.kind {
        FirmwareKind::InsydeH2o => 100,
        FirmwareKind::UefiFmpCapsule => 90,
        FirmwareKind::UefiCapsule | FirmwareKind::AmiAptioCapsule => 80,
        FirmwareKind::RawRom => 20,
    };
    if cand.esrt_guid.is_some() {
        score += 30;
    }
    if cand.esrt_version.is_some() {
        score += 20;
    }
    score
}

/// Computes lowercase hex SHA-256 of a byte slice.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}
