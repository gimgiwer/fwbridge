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
    let outer_pe_certs = pe_sig::extract_pe_certs(raw_input, "OuterPE");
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

    // Backfill ESRT GUID / version from `.inf` sidecar if a raw ROM lacked `$BVDT$`/`FMP`.
    if let Some(first_inf) = inf_sidecars.first() {
        for cand in &mut candidates {
            if cand.esrt_guid.is_none() {
                cand.esrt_guid = first_inf.firmware_id;
            }
            if cand.esrt_version.is_none() {
                cand.esrt_version = first_inf.firmware_version;
            }
        }
    }

    candidates.sort_by_key(|c| std::cmp::Reverse(candidate_priority(c)));

    let report = PackageReport {
        input_path: input_path.to_owned(),
        input_sha256,
        input_size: raw_input.len(),
        containers,
        outer_pe_certs,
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

    let insyde_parsed = insyde::parse_insyde(&file.data);
    let capsule_parsed = capsule::parse_capsule(&file.data);

    if insyde_parsed.is_none() && capsule_parsed.is_none() {
        if !has_fw_ext || file.data.len() < 1024 * 1024 {
            return None;
        }
        let ami_fid = capsule::parse_ami_fid(&file.data);
        return Some((
            FirmwareArtifact {
                path: file.path.clone(),
                kind: FirmwareKind::RawRom,
                size: file.data.len(),
                sha256: sha256_hex(&file.data),
                esrt_guid: None,
                esrt_version: None,
                version_label: ami_fid.as_ref().and_then(|f| f.bios_version.clone()),
                model_label: ami_fid.as_ref().and_then(|f| f.project_tag.clone()),
                release_date: ami_fid.as_ref().and_then(|f| f.build_date.clone()),
                insyde: None,
                capsule: None,
                ami_fid,
                pe_certs: pe_sig::extract_pe_certs(&file.data, &file.path),
            },
            None,
        ));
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
                .and_then(|c| c.fmp_images.first())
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
    let pe_certs = pe_sig::extract_pe_certs(&file.data, &file.path);

    Some((
        FirmwareArtifact {
            path: file.path.clone(),
            kind,
            size: file.data.len(),
            sha256: sha256_hex(&file.data),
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
        capsule_parsed.and_then(|c| {
            c.fmp_images
                .first()
                .map(|img| img.update_image_type_id)
                .or_else(|| {
                    if c.capsule_guid == capsule::FMP_CAPSULE_GUID
                        || c.capsule_guid == capsule::AMI_APTIO_CAPSULE_GUID
                    {
                        None
                    } else {
                        Some(c.capsule_guid)
                    }
                })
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
