#![forbid(unsafe_code)]

use std::fs;
use std::io::{Cursor, Read, Write};

use cab::{Cabinet, CabinetBuilder, CompressionType};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use fwbridge_core::firmware::capsule::{
    CapsuleHeaderSize, FMP_CAPSULE_GUID, parse_ami_fid, parse_capsule, wrap_capsule_header,
};
use fwbridge_core::firmware::insyde::parse_insyde;
use fwbridge_core::firmware::pe_sig::{extract_certs_from_pkcs7, extract_pe_certs};
use fwbridge_core::firmware::sidecar::{parse_firmware_inf, parse_platform_ini};
use fwbridge_core::host::{parse_efivar_u64_bytes, parse_fwupdmgr_json, parse_sysfs_u32};
use fwbridge_core::model::{
    ContainerKind, DmiInfo, EsrtDevice, FirmwareArtifact, FirmwareKind, HostProbe, PackageReport,
    PlatformIniInfo, VersionRelation, WarningSeverity,
};
use fwbridge_core::package::{
    CapsuleHeaderMode, PackageOptions, build_metainfo_xml, format_esrt_version,
    prepare_firmware_bin, write_bytes_atomic, write_fwupd_cab,
};
use fwbridge_core::unpack::{pe_overlay_offset, sanitize_entry_path, unpack_recursive};
use fwbridge_core::verify::evaluate_compatibility;
use uuid::Uuid;

fn sample_guid() -> Uuid {
    Uuid::parse_str("be248459-caf2-4b09-af02-69b6a49974c1").unwrap_or_else(|_| Uuid::nil())
}

fn sample_artifact(guid: Option<Uuid>, ver: Option<u32>) -> FirmwareArtifact {
    FirmwareArtifact {
        path: "WinRGCN37WW.fd".to_owned(),
        kind: FirmwareKind::InsydeH2o,
        size: 16,
        sha256: "00".repeat(32),
        authenticode_digest: None,
        esrt_guid: guid,
        esrt_version: ver,
        version_label: Some("RGCN37WW".to_owned()),
        model_label: Some("Legion 5 15AHP10".to_owned()),
        release_date: Some("2026-09-17".to_owned()),
        insyde: None,
        capsule: None,
        ami_fid: None,
        pe_certs: Vec::new(),
    }
}

fn sample_host(guid: Uuid) -> HostProbe {
    HostProbe {
        dmi: DmiInfo::default(),
        os_indications_supported: Some(0x7f),
        capsule_on_disk_supported: true,
        secure_boot_enabled: Some(true),
        custom_security: Some(true),
        setup_mode: Some(false),
        kernel_lockdown: Some("none".to_owned()),
        ac_online: Some(true),
        battery_percent: Some(90),
        esp_mount: Some("/boot".to_owned()),
        esp_free_bytes: Some(2_000_000_000),
        esrt_devices: vec![EsrtDevice {
            device_id: "1fe4".to_owned(),
            name: "System Firmware".to_owned(),
            summary: None,
            guids: vec![guid],
            version: "1931694134".to_owned(),
            version_raw: Some(1_931_694_134),
            version_lowest_raw: Some(1_380_122_624),
            version_format: Some("number".to_owned()),
            flags: Vec::new(),
            capsule_flags: Some(0),
        }],
    }
}

fn sample_report(artifact: &FirmwareArtifact, ini: Option<PlatformIniInfo>) -> PackageReport {
    PackageReport {
        input_path: "rgcn37ww.exe".to_owned(),
        input_sha256: "00".repeat(32),
        input_size: 16_000_000,
        containers: Vec::new(),
        outer_pe_certs: Vec::new(),
        outer_pe_authenticode_digest: None,
        unpacked_files: Vec::new(),
        efi_tools: Vec::new(),
        platform_ini: ini,
        inf_sidecars: Vec::new(),
        candidates: vec![artifact.clone()],
    }
}

#[test]
fn parses_bvdt_esrt_and_handles_endofbvd_at_eof() {
    let target_guid = sample_guid();
    let mut blob = Vec::new();
    blob.extend_from_slice(b"$BVDT$\x00\x00\x00$\x00\x00\x00");
    blob.extend_from_slice(b"$RGCN37WW\0\0\0");
    blob.extend_from_slice(b"$Legion 5 15AHP10\0");
    blob.extend_from_slice(b"$05.54.23\0");
    blob.extend_from_slice(b"$RDATE\x26\x09\x17");
    blob.extend_from_slice(b"$ESRT");
    blob.extend_from_slice(&0x7323_5037u32.to_le_bytes());
    blob.extend_from_slice(&target_guid.to_bytes_le());
    blob.extend_from_slice(b"$ENDOFBVDT");

    let parsed = parse_insyde(&blob);
    assert!(parsed.is_some());
    if let Some((info, _)) = parsed {
        assert_eq!(info.bios_version.as_deref(), Some("RGCN37WW"));
        assert_eq!(info.platform_model.as_deref(), Some("Legion 5 15AHP10"));
        assert_eq!(info.codebase_version.as_deref(), Some("05.54.23"));
        assert_eq!(info.release_date.as_deref(), Some("2026-09-17"));
        assert_eq!(info.esrt_version, Some(1_931_694_135));
        assert_eq!(info.esrt_guid, Some(target_guid));
    }

    // Exact regression test: input ending with 9-byte "$ENDOFBVD" must not panic OOB.
    let eof_marker = parse_insyde(b"$BVDT$$ENDOFBVD");
    assert!(eof_marker.is_some());
    if let Some((info, _)) = eof_marker {
        assert_eq!(info.bios_version, None);
    }

    // Invalid BCD month 0x19 must not emit an invalid release date.
    let mut bad_date = Vec::new();
    bad_date.extend_from_slice(b"$BVDT$\x00\x00\x00$VER\0$RDATE\x26\x19\x01$ENDOFBVDT");
    if let Some((info, _)) = parse_insyde(&bad_date) {
        assert_eq!(info.release_date, None);
    }
}

#[test]
fn wraps_and_parses_uefi_capsule_headers() {
    let guid = sample_guid();
    let payload = vec![0xAAu8; 64];

    let small_cap = wrap_capsule_header(&payload, guid, 0x0001_0000, CapsuleHeaderSize::Header28)
        .unwrap_or_default();
    assert_eq!(small_cap.len(), 28 + 64);
    let parsed_small = parse_capsule(&small_cap);
    assert!(parsed_small.is_some());
    if let Some(p) = parsed_small {
        assert_eq!(p.capsule_guid, guid);
        assert_eq!(p.header_size, 28);
        assert_eq!(p.flags, 0x0001_0000);
        assert_eq!(p.capsule_image_size, 92);
    }

    let page_cap = wrap_capsule_header(
        &payload,
        FMP_CAPSULE_GUID,
        0x0005_0000,
        CapsuleHeaderSize::Header4096,
    )
    .unwrap_or_default();
    assert_eq!(page_cap.len(), 4096 + 64);
    let parsed_page = parse_capsule(&page_cap);
    assert!(parsed_page.is_some());
    if let Some(p) = parsed_page {
        assert_eq!(p.capsule_guid, FMP_CAPSULE_GUID);
        assert_eq!(p.header_size, 4096);
    }
}

#[test]
fn parses_platform_ini_with_bom_comments_and_hkr_inf() {
    let ini = b"\xEF\xBB\xBF[AC_Adapter] ; power\r\nFlag=3 ; required\r\nBatteryCheck=1\r\nBatteryBound=30 ; pct\r\n[ForceFlash]\r\nALL=1 ; wipe protected\r\n[SecurityFlashFactoryUpdate]\r\nUpdateFactoryCopy=1\r\n[SecureUpdate]\r\nviaESP=3\r\n";
    let parsed = parse_platform_ini(ini);
    assert_eq!(parsed.ac_flag, Some(3));
    assert_eq!(parsed.battery_check, Some(true));
    assert_eq!(parsed.battery_bound, Some(30));
    assert_eq!(parsed.force_flash_all, Some(true));
    assert_eq!(parsed.update_factory_copy, Some(true));
    assert_eq!(parsed.via_esp, Some(3));

    let inf_hkr = "HKR,,FirmwareId,,{be248459-caf2-4b09-af02-69b6a49974c1}\nHKR,,FirmwareVersion,%REG_DWORD%,0x73235037\n";
    let inf = parse_firmware_inf("bios_hkr.inf", inf_hkr.as_bytes());
    assert!(inf.is_some());
    if let Some(i) = inf {
        assert_eq!(i.firmware_version, Some(0x7323_5037));
        assert_eq!(
            i.firmware_id.map(|g| g.to_string()),
            Some("be248459-caf2-4b09-af02-69b6a49974c1".to_owned())
        );
    }
}

#[test]
fn rejects_unsafe_archive_paths_and_unpacks_zip_and_cab() {
    assert!(sanitize_entry_path("../etc/passwd").is_err());
    assert!(sanitize_entry_path("C:\\Windows\\System32").is_err());
    assert!(sanitize_entry_path("foo\0bar").is_err());
    assert_eq!(
        sanitize_entry_path("\\nested\\WinRGCN37WW.fd")
            .ok()
            .as_deref(),
        Some("nested/WinRGCN37WW.fd")
    );

    // Build a synthetic CAB and wrap it inside a fake MZ SFX container.
    let mut cab_buf = Cursor::new(Vec::new());
    {
        let mut builder = CabinetBuilder::new();
        let folder = builder.add_folder(CompressionType::None);
        folder.add_file("cab_fw.bin");
        if let Ok(mut writer) = builder.build(&mut cab_buf) {
            while let Ok(Some(mut entry)) = writer.next_file() {
                let _ = entry.write_all(b"CAB_PAYLOAD_DATA");
            }
            let _ = writer.finish();
        }
    }
    let cab_bytes = cab_buf.into_inner();
    let mut mz_cab = vec![0u8; 0x80];
    mz_cab[0] = b'M';
    mz_cab[1] = b'Z';
    mz_cab.extend_from_slice(&cab_bytes);

    let unpacked = unpack_recursive("sfx.exe", &mz_cab);
    assert!(unpacked.is_ok());
    if let Ok((containers, files)) = unpacked {
        assert!(containers.contains(&ContainerKind::CabSfx));
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "cab_fw.bin");
        assert_eq!(files[0].data, b"CAB_PAYLOAD_DATA");
    }
}

#[test]
fn builds_valid_metainfo_xml_with_sha256_and_cab_options() {
    let guid = sample_guid();
    let artifact = sample_artifact(Some(guid), Some(1_931_694_135));
    let mut opts = PackageOptions::from_artifact(&artifact, guid, "number", "LENOVO", 0x0001_0000);
    let xml = build_metainfo_xml(&opts).unwrap_or_default();
    assert!(
        xml.contains("<firmware type=\"flashed\">be248459-caf2-4b09-af02-69b6a49974c1</firmware>")
    );
    assert!(xml.contains("version=\"1931694135.0\""));
    assert!(xml.contains("<value key=\"LVFS::VersionFormat\">number</value>"));
    assert!(xml.contains("<value key=\"LVFS::UpdateProtocol\">org.uefi.capsule</value>"));

    assert_eq!(format_esrt_version(0x7323_5037, "quad"), "115.35.80.55");
    assert_eq!(format_esrt_version(0x7323_5037, "triplet"), "115.35.20535");
    assert_eq!(format_esrt_version(0x7323_5037, "pair"), "29475.20535");
    assert_eq!(format_esrt_version(0x7323_5037, "hex"), "0x73235037");

    let payload = b"FAKE_FIRMWARE_BLOB";
    let wrapped28 = prepare_firmware_bin(payload, guid, 0, CapsuleHeaderMode::Bytes28);
    assert_eq!(wrapped28.ok().map(|v| v.len()), Some(28 + payload.len()));

    opts.header_mode = CapsuleHeaderMode::Bytes4096;
    opts.compress_mszip = true;
    let cab_path = std::env::temp_dir().join("fwbridge_test_roundtrip_mszip.cab");
    assert!(write_fwupd_cab(&cab_path, payload, &opts).is_ok());

    let cab_bytes = std::fs::read(&cab_path).unwrap_or_default();
    let _ = std::fs::remove_file(&cab_path);
    let cab_res = Cabinet::new(Cursor::new(cab_bytes));
    assert!(cab_res.is_ok());
    if let Ok(mut cab) = cab_res {
        let mut read_xml = String::new();
        let _ = cab
            .read_file("firmware.metainfo.xml")
            .and_then(|mut r| r.read_to_string(&mut read_xml));
        assert!(
            read_xml.contains(
                "<checksum filename=\"firmware.bin\" target=\"content\" type=\"sha256\">"
            )
        );

        let mut read_fw = Vec::new();
        let _ = cab
            .read_file("firmware.bin")
            .and_then(|mut r| r.read_to_end(&mut read_fw));
        assert_eq!(read_fw.len(), 4096 + payload.len());
    }
}

#[test]
fn writes_bytes_atomically_and_replaces_complete_output() {
    let dir = std::env::temp_dir().join(format!("fwbridge_atomic_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    let path = dir.join("payload.bin");

    assert!(write_bytes_atomic(&path, b"first payload").is_ok());
    assert_eq!(fs::read(&path).ok().as_deref(), Some(&b"first payload"[..]));
    assert!(write_bytes_atomic(&path, b"second payload").is_ok());
    assert_eq!(
        fs::read(&path).ok().as_deref(),
        Some(&b"second payload"[..])
    );
    let leftovers = fs::read_dir(&dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().contains(".fwbridge-"))
        .count();
    assert_eq!(leftovers, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compatibility_covers_all_verdicts_and_risk_warnings() {
    let guid = sample_guid();
    let other_guid =
        Uuid::parse_str("00000000-1111-2222-3333-444444444444").unwrap_or_else(|_| Uuid::nil());

    let upgrade_art = sample_artifact(Some(guid), Some(1_931_694_135));
    let mut host = sample_host(guid);
    let report = sample_report(
        &upgrade_art,
        Some(PlatformIniInfo {
            force_flash_all: Some(true),
            update_factory_copy: Some(true),
            battery_bound: Some(30),
            ..PlatformIniInfo::default()
        }),
    );

    let up = evaluate_compatibility(&report, &upgrade_art, &host);
    assert!(up.guid_matched);
    assert_eq!(up.version_relation, VersionRelation::Upgrade);
    assert_eq!(up.blocking_errors.len(), 0);
    assert!(up.warnings.iter().any(|w| {
        w.code == "NVRAM_SECURE_BOOT_RESET_RISK" && w.severity == WarningSeverity::Critical
    }));

    // BelowMinimum blocks conversion.
    let old_art = sample_artifact(Some(guid), Some(1_000_000_000));
    let below = evaluate_compatibility(&report, &old_art, &host);
    assert_eq!(below.version_relation, VersionRelation::BelowMinimum);
    assert_ne!(below.blocking_errors.len(), 0);
    assert!(!below.force_override_allowed());

    // SameVersion and Downgrade emit caution warnings.
    let same_art = sample_artifact(Some(guid), Some(1_931_694_134));
    let same = evaluate_compatibility(&report, &same_art, &host);
    assert_eq!(same.version_relation, VersionRelation::SameVersion);
    assert!(same.warnings.iter().any(|w| w.code == "SAME_VERSION"));

    let down_art = sample_artifact(Some(guid), Some(1_931_694_133));
    let down = evaluate_compatibility(&report, &down_art, &host);
    assert_eq!(down.version_relation, VersionRelation::Downgrade);
    assert!(down.warnings.iter().any(|w| w.code == "FIRMWARE_DOWNGRADE"));

    // GUID mismatch and missing GUID block conversion.
    let mismatch = evaluate_compatibility(&report, &sample_artifact(Some(other_guid), None), &host);
    assert_ne!(mismatch.blocking_errors.len(), 0);
    assert!(mismatch.force_override_allowed());
    let missing = evaluate_compatibility(&report, &sample_artifact(None, None), &host);
    assert_ne!(missing.blocking_errors.len(), 0);

    // Power, battery, CoD unsupported, and low ESP space warnings.
    host.capsule_on_disk_supported = false;
    host.ac_online = Some(false);
    host.battery_percent = Some(10);
    host.esp_free_bytes = Some(10);
    let warn_rep = evaluate_compatibility(&report, &upgrade_art, &host);
    assert!(
        warn_rep
            .warnings
            .iter()
            .any(|w| w.code == "CAPSULE_ON_DISK_UNSUPPORTED")
    );
    assert!(
        warn_rep
            .warnings
            .iter()
            .any(|w| w.code == "AC_POWER_REQUIRED")
    );
    assert!(warn_rep.warnings.iter().any(|w| w.code == "LOW_BATTERY"));
    assert!(warn_rep.warnings.iter().any(|w| w.code == "ESP_LOW_SPACE"));
}

#[test]
fn minimum_version_applies_even_without_current_version() {
    let guid = sample_guid();
    let artifact = sample_artifact(Some(guid), Some(1));
    let mut host = sample_host(guid);
    host.esrt_devices[0].version_raw = None;
    let result = evaluate_compatibility(&sample_report(&artifact, None), &artifact, &host);
    assert_eq!(result.version_relation, VersionRelation::BelowMinimum);
    assert!(!result.force_override_allowed());
}

#[test]
fn minimum_supported_version_is_inclusive() {
    let guid = sample_guid();
    let artifact = sample_artifact(Some(guid), Some(42));
    let mut host = sample_host(guid);
    host.esrt_devices[0].version_lowest_raw = Some(42);
    let result = evaluate_compatibility(&sample_report(&artifact, None), &artifact, &host);
    assert_eq!(result.blocking_errors, Vec::<String>::new());
    assert_eq!(result.version_relation, VersionRelation::Downgrade);
}

#[test]
fn missing_esrt_blocks_host_conversion() {
    let artifact = sample_artifact(Some(sample_guid()), Some(1));
    let no_esrt = evaluate_compatibility(
        &sample_report(&artifact, None),
        &artifact,
        &HostProbe::default(),
    );
    assert!(
        no_esrt
            .blocking_errors
            .iter()
            .any(|error| error.contains("no ESRT"))
    );
}

#[test]
fn parses_dell_pfs_v1_and_v2_anchored_entries() {
    let mut pfs = Vec::new();
    pfs.extend_from_slice(b"PFS.HDR.");
    pfs.extend_from_slice(&1u32.to_le_bytes()); // version
    let payload_body = b"DELL_BIOS_ROM";
    let payload_len_u32 = u32::try_from(payload_body.len()).unwrap_or(0);
    let entry_total = 72u32 + payload_len_u32;
    pfs.extend_from_slice(&entry_total.to_le_bytes());
    // DellPfsEntryBase R1 (72B): +0x10 HeaderVersion=1, +0x28 DataSize=payload_body.len()
    let mut entry = vec![0u8; 72];
    entry[16..20].copy_from_slice(&1u32.to_le_bytes());
    entry[40..44].copy_from_slice(&payload_len_u32.to_le_bytes());
    pfs.extend_from_slice(&entry);
    pfs.extend_from_slice(payload_body);

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    let _ = enc.write_all(&pfs);
    let zbytes = enc.finish().unwrap_or_default();
    let zlen_u32 = u32::try_from(zbytes.len()).unwrap_or(0);

    let mut exe = vec![0u8; 0x80];
    exe[0] = b'M';
    exe[1] = b'Z';
    exe.extend_from_slice(b"\xEE\xAA\x76\x1B\xEC\xBB\x20\xF1\xE6\x51");
    exe.extend_from_slice(&zlen_u32.to_le_bytes());
    exe.extend_from_slice(&zbytes);

    let unpacked = unpack_recursive("dell_bios.exe", &exe);
    assert!(unpacked.is_ok());
    if let Ok((containers, files)) = unpacked {
        assert!(containers.contains(&ContainerKind::DellPfs));
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].data, payload_body);
    }
}

#[test]
fn parses_all_dell_pfs_sections() -> Result<(), Box<dyn std::error::Error>> {
    let mut exe = vec![0u8; 128];
    exe[..2].copy_from_slice(b"MZ");

    for (revision, header_size, payload) in [(1u32, 72usize, b"FIRST"), (2, 88, b"IMAGE")] {
        let mut pfs = b"PFS.HDR.".to_vec();
        pfs.extend_from_slice(&1u32.to_le_bytes());
        pfs.extend_from_slice(&u32::try_from(header_size + payload.len())?.to_le_bytes());
        let mut entry = vec![0u8; header_size];
        entry[16..20].copy_from_slice(&revision.to_le_bytes());
        entry[40..44].copy_from_slice(&u32::try_from(payload.len())?.to_le_bytes());
        pfs.extend(entry);
        pfs.extend_from_slice(payload);
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&pfs)?;
        let compressed = encoder.finish()?;
        exe.extend_from_slice(b"\xEE\xAA\x76\x1B\xEC\xBB\x20\xF1\xE6\x51");
        exe.extend_from_slice(&u32::try_from(compressed.len())?.to_le_bytes());
        exe.extend(compressed);
    }
    // An anchored stream without the PFS magic must be ignored.
    let mut unrelated = ZlibEncoder::new(Vec::new(), Compression::default());
    unrelated.write_all(b"unrelated zlib stream")?;
    let unrelated = unrelated.finish()?;
    exe.extend_from_slice(b"\xEE\xAA\x76\x1B\xEC\xBB\x20\xF1\xE6\x51");
    exe.extend_from_slice(&u32::try_from(unrelated.len())?.to_le_bytes());
    exe.extend(unrelated);
    let (containers, files) = unpack_recursive("dell_bios.exe", &exe)?;
    assert_eq!(containers, [ContainerKind::DellPfs]);
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].path, "dell_pfs_0.bin");
    assert_eq!(files[0].data, b"FIRST");
    assert_eq!(files[1].path, "dell_pfs_1.bin");
    assert_eq!(files[1].data, b"IMAGE");
    // A later recognized section must not be discarded if it is malformed.
    for incomplete in [
        b"PFS.HDR.".as_slice(),
        b"PFS.HDR.\x01\0\0\0\x48\0\0\0",
        b"PFS.HDR.\x01\0\0\0\x01\0\0\0\0",
    ] {
        let mut broken = exe.clone();
        let mut invalid = ZlibEncoder::new(Vec::new(), Compression::default());
        invalid.write_all(incomplete)?;
        let invalid = invalid.finish()?;
        broken.extend_from_slice(b"\xEE\xAA\x76\x1B\xEC\xBB\x20\xF1\xE6\x51");
        broken.extend_from_slice(&u32::try_from(invalid.len())?.to_le_bytes());
        broken.extend(invalid);
        assert!(matches!(
            unpack_recursive("broken.exe", &broken),
            Err(fwbridge_core::error::FwBridgeError::Parse(_))
        ));
    }
    let mut excessive = exe.clone();
    for _ in 0..4 {
        excessive.extend_from_slice(&exe[128..]);
    }
    assert!(matches!(
        unpack_recursive("too-many.exe", &excessive),
        Err(fwbridge_core::error::FwBridgeError::LimitExceeded(_))
    ));
    Ok(())
}

#[test]
fn capsule_length_must_cover_the_entire_image() -> Result<(), Box<dyn std::error::Error>> {
    let mut image = wrap_capsule_header(b"payload", sample_guid(), 0, CapsuleHeaderSize::Header28)?;
    assert!(parse_capsule(&image).is_some());
    image.push(0);
    assert!(parse_capsule(&image).is_none());
    Ok(())
}

#[test]
fn parses_fmp_v1_v2_v3_and_ami_fid_specs() {
    let img_guid =
        Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap_or_else(|_| Uuid::nil());

    for img_ver in [1u32, 2u32, 3u32] {
        let hdr_len = match img_ver {
            1 => 32usize,
            2 => 40usize,
            _ => 48usize,
        };
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&16u64.to_le_bytes());
        let mut hdr = vec![0u8; hdr_len];
        hdr[0..4].copy_from_slice(&img_ver.to_le_bytes());
        hdr[4..20].copy_from_slice(&img_guid.to_bytes_le());
        hdr[20] = 1;
        hdr[24..28].copy_from_slice(&32u32.to_le_bytes());
        if img_ver >= 2 {
            hdr[32..40].copy_from_slice(&7u64.to_le_bytes());
        }
        body.extend_from_slice(&hdr);
        body.extend_from_slice(b"MSS1");
        body.extend_from_slice(&16u32.to_le_bytes());
        body.extend_from_slice(&0x0001_0203u32.to_le_bytes());
        body.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        body.extend_from_slice(&[0x55u8; 16]);

        let cap = wrap_capsule_header(&body, FMP_CAPSULE_GUID, 0, CapsuleHeaderSize::Header28)
            .unwrap_or_default();
        let cap_parsed = parse_capsule(&cap);
        assert!(cap_parsed.is_some());
        if let Some(p) = cap_parsed {
            assert_eq!(p.fmp_images.len(), 1);
            assert_eq!(p.fmp_images[0].fw_version, Some(0x0001_0203));
            assert_eq!(p.fmp_images[0].lowest_supported_version, Some(0x0001_0000));
            assert_eq!(
                p.fmp_images[0].hardware_instance,
                if img_ver >= 2 { 7 } else { 0 }
            );
        }
    }

    // Overflowing ItemOffsetList entry must not panic.
    let mut ovf = Vec::new();
    ovf.extend_from_slice(&1u32.to_le_bytes());
    ovf.extend_from_slice(&0u16.to_le_bytes());
    ovf.extend_from_slice(&1u16.to_le_bytes());
    ovf.extend_from_slice(&(u64::MAX - 4).to_le_bytes());
    let cap_ovf = wrap_capsule_header(&ovf, FMP_CAPSULE_GUID, 0, CapsuleHeaderSize::Header28)
        .unwrap_or_default();
    if let Some(p) = parse_capsule(&cap_ovf) {
        assert_eq!(p.fmp_images.len(), 0);
    }

    // A declared image span that extends beyond the capsule body is malformed.
    let mut truncated = Vec::new();
    truncated.extend_from_slice(&1u32.to_le_bytes());
    truncated.extend_from_slice(&0u16.to_le_bytes());
    truncated.extend_from_slice(&1u16.to_le_bytes());
    truncated.extend_from_slice(&16u64.to_le_bytes());
    let mut truncated_header = vec![0u8; 32];
    truncated_header[0..4].copy_from_slice(&1u32.to_le_bytes());
    truncated_header[4..20].copy_from_slice(&img_guid.to_bytes_le());
    truncated_header[24..28].copy_from_slice(&0x100u32.to_le_bytes());
    truncated.extend_from_slice(&truncated_header);
    truncated.extend_from_slice(&[0u8; 16]);
    let truncated_cap =
        wrap_capsule_header(&truncated, FMP_CAPSULE_GUID, 0, CapsuleHeaderSize::Header28)
            .unwrap_or_default();
    let truncated_parsed = parse_capsule(&truncated_cap);
    assert!(truncated_parsed.is_some());
    if let Some(p) = truncated_parsed {
        assert_eq!(p.fmp_images.len(), 0);
    }

    // AMI Aptio V $FID block with exact spec offsets (+0x07 tag, +0x26 maj, +0x29 min, +0x2c date).
    let mut fid = vec![0u8; 0x40];
    fid[0..4].copy_from_slice(b"$FID");
    fid[4] = 0x04;
    fid[0x07..0x10].copy_from_slice(b"ROGSTRIX9");
    fid[0x26..0x29].copy_from_slice(b"123");
    fid[0x29..0x2b].copy_from_slice(b"45");
    fid[0x2c..0x2e].copy_from_slice(&2026u16.to_le_bytes());
    fid[0x2e] = 9;
    fid[0x2f] = 17;
    let fid_parsed = parse_ami_fid(&fid);
    assert!(fid_parsed.is_some());
    if let Some(f) = fid_parsed {
        assert_eq!(f.project_tag.as_deref(), Some("ROGSTRIX9"));
        assert_eq!(f.bios_version.as_deref(), Some("123.45"));
        assert_eq!(f.build_date.as_deref(), Some("2026-09-17"));
    }
}

#[test]
fn accepts_exact_minimum_fmp_payload_header() {
    let img_guid =
        Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap_or_else(|_| Uuid::nil());
    let mut exact = Vec::new();
    exact.extend_from_slice(&1u32.to_le_bytes());
    exact.extend_from_slice(&0u16.to_le_bytes());
    exact.extend_from_slice(&1u16.to_le_bytes());
    exact.extend_from_slice(&16u64.to_le_bytes());
    let mut exact_header = vec![0u8; 32];
    exact_header[0..4].copy_from_slice(&1u32.to_le_bytes());
    exact_header[4..20].copy_from_slice(&img_guid.to_bytes_le());
    exact_header[24..28].copy_from_slice(&16u32.to_le_bytes());
    exact.extend_from_slice(&exact_header);
    exact.extend_from_slice(b"MSS1");
    exact.extend_from_slice(&16u32.to_le_bytes());
    exact.extend_from_slice(&0x0102_0304u32.to_le_bytes());
    exact.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    let exact_cap = wrap_capsule_header(&exact, FMP_CAPSULE_GUID, 0, CapsuleHeaderSize::Header28)
        .unwrap_or_default();
    let exact_parsed = parse_capsule(&exact_cap);
    assert!(exact_parsed.is_some());
    if let Some(p) = exact_parsed {
        assert_eq!(p.fmp_images.len(), 1);
        assert_eq!(p.fmp_images[0].fw_version, Some(0x0102_0304));
    }
}

#[test]
fn ignores_fmp_payload_header_outside_declared_image() {
    let image_guid =
        Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap_or_else(|_| Uuid::nil());
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&16u64.to_le_bytes());

    let mut image_header = vec![0u8; 32];
    image_header[0..4].copy_from_slice(&1u32.to_le_bytes());
    image_header[4..20].copy_from_slice(&image_guid.to_bytes_le());
    image_header[24..28].copy_from_slice(&16u32.to_le_bytes());
    body.extend_from_slice(&image_header);
    body.extend_from_slice(b"XXXXXXXXXXXXMSS1");
    body.extend_from_slice(&16u32.to_le_bytes());
    body.extend_from_slice(&0xdead_beefu32.to_le_bytes());
    body.extend_from_slice(&0xcafe_babeu32.to_le_bytes());

    let capsule = wrap_capsule_header(&body, FMP_CAPSULE_GUID, 0, CapsuleHeaderSize::Header28)
        .unwrap_or_default();
    let parsed = parse_capsule(&capsule);
    assert!(parsed.is_some());
    if let Some(parsed) = parsed {
        assert_eq!(parsed.fmp_images.len(), 1);
        assert_eq!(parsed.fmp_images[0].fw_version, None);
        assert_eq!(parsed.fmp_images[0].lowest_supported_version, None);
    }
}

#[test]
fn pe_overlay_requires_complete_physical_sections() {
    // The four data bytes occupy a 512-byte section on disk.
    let pe = include_bytes!("fixtures/pe-digest.bin");
    assert_eq!(pe_overlay_offset(pe), Some(1024));
    assert_eq!(pe_overlay_offset(&pe[..1024]), Some(1024));
    assert_eq!(pe_overlay_offset(&pe[..1023]), None);
    let mut virtual_only = pe.to_vec();
    virtual_only[392..400].fill(0); // No raw data size or disk offset
    assert_eq!(pe_overlay_offset(&virtual_only), None);
}

#[test]
fn seven_zip_sfx_skips_a_false_marker() -> Result<(), Box<dyn std::error::Error>> {
    use sevenz_rust2::{ArchiveEntry, ArchiveWriter};

    let mut archive = ArchiveWriter::new(Cursor::new(Vec::new()))?;
    archive.push_archive_entry(ArchiveEntry::new_file("image.fd"), Some(&b"payload"[..]))?;
    let mut sfx = include_bytes!("fixtures/pe-digest.bin").to_vec();
    sfx.extend_from_slice(b"7z\xbc\xaf\x27\x1cinvalid");
    sfx.extend(archive.finish()?.into_inner());

    let (containers, files) = unpack_recursive("setup.exe", &sfx)?;
    assert_eq!(containers, [ContainerKind::SevenZipSfx]);
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "image.fd");
    assert_eq!(files[0].data, b"payload");
    Ok(())
}

#[test]
fn parses_host_helpers_and_multi_offset_zip_sfx() {
    assert_eq!(parse_sysfs_u32("0x10000"), Some(0x10000));
    assert_eq!(parse_sysfs_u32("42"), Some(42));
    assert_eq!(
        parse_efivar_u64_bytes(&[7, 0, 0, 0, 0x7f, 0, 0, 0]),
        Some(0x7f)
    );
    assert_eq!(parse_efivar_u64_bytes(&[7, 0, 0, 0, 1]), None);

    let json = br#"{"Devices":[{"DeviceId":"abc","Name":"System Firmware","Plugin":"uefi_capsule","Guid":["be248459-caf2-4b09-af02-69b6a49974c1"],"Version":"10","VersionRaw":10,"VersionFormat":"number"},{"DeviceId":"ignored","Name":"Disk","Plugin":"nvme","Guid":[],"Version":"1"}]}"#;
    let devs = parse_fwupdmgr_json(json);
    assert_eq!(devs.len(), 1);
    assert_eq!(devs[0].device_id, "abc");

    let mut fake_pe = vec![0u8; 0x100];
    fake_pe[0] = b'M';
    fake_pe[1] = b'Z';
    fake_pe[0x40..0x48].copy_from_slice(b"PK\x03\x04XXXX");
    let mut zip_buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_buf);
        let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default();
        let _ = zw.start_file("nested.bin", opts);
        let _ = zw.write_all(b"REAL_ZIP_PAYLOAD");
        let _ = zw.finish();
    }
    fake_pe.extend_from_slice(&zip_buf.into_inner());
    let decoy_res = unpack_recursive("decoy.exe", &fake_pe);
    assert!(decoy_res.is_ok());
    if let Ok((_containers, files)) = decoy_res {
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].data, b"REAL_ZIP_PAYLOAD");
    }
}

#[test]
fn handles_malformed_and_truncated_inputs_without_panicking() {
    let cases: &[&[u8]] = &[
        b"",
        b"MZ",
        b"$BVDT$",
        b"$BVDT$$ENDOFBVD",
        b"$BVDT$\x00\x00\x00$VER\x00$ESRT\x01\x02",
        b"\x01\x02\x03\x04",
        &[0x30, 0x81, 0xFF, 0x01, 0x02],
        &[0x30, 0x82, 0xFF, 0xFF, 0x01, 0x02],
        b"MZ\x78\x9C\xFF\xFF\xFF\xFF",
    ];

    for (idx, buf) in cases.iter().enumerate() {
        let _ = parse_insyde(buf);
        let _ = parse_capsule(buf);
        let _ = extract_pe_certs(buf, "truncated");
        let _ = extract_certs_from_pkcs7(buf, "truncated");
        let _ = parse_platform_ini(buf);
        let _ = parse_firmware_inf("broken.inf", buf);
        let _ = unpack_recursive(&format!("case_{idx}.bin"), buf);
    }
}

#[test]
fn inf_metadata_requires_an_adjacent_matching_raw_image() -> Result<(), Box<dyn std::error::Error>>
{
    let raw = vec![0x55; 1024 * 1024];
    let capsule = wrap_capsule_header(&raw, Uuid::nil(), 0, CapsuleHeaderSize::Header28)?;
    let inf = b"FirmwareId={be248459-caf2-4b09-af02-69b6a49974c1}\nFirmwareVersion=42\n";
    for (image_path, inf_path, image, expected) in [
        ("bios/image.bin", "bios/IMAGE.inf", &raw, true),
        ("bios/image.bin", "other/image.inf", &raw, false),
        ("bios/image.bin", "bios/other.inf", &raw, false),
        ("bios/image.cap", "bios/image.inf", &capsule, false),
    ] {
        let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        archive.start_file(image_path, options)?;
        archive.write_all(image)?;
        archive.start_file(inf_path, options)?;
        archive.write_all(inf)?;
        let bytes = archive.finish()?.into_inner();
        let (report, _) = fwbridge_core::firmware::analyze_package("package.zip", &bytes)?;
        assert_eq!(report.candidates.len(), 1);
        assert_eq!(report.candidates[0].esrt_version, expected.then_some(42));
        if expected {
            assert_eq!(report.candidates[0].esrt_guid, Some(sample_guid()));
        } else if matches!(report.candidates[0].kind, FirmwareKind::RawRom) {
            assert_eq!(report.candidates[0].esrt_guid, None);
        }
    }
    Ok(())
}

#[test]
fn fmp_inspection_requires_one_complete_image_for_metadata()
-> Result<(), Box<dyn std::error::Error>> {
    for (image_count, malformed_second) in [(1u16, false), (2, false), (2, true)] {
        let table_end = 8 + u64::from(image_count) * 8;
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&image_count.to_le_bytes());
        for index in 0..image_count {
            body.extend_from_slice(&(table_end + u64::from(index) * 48).to_le_bytes());
        }
        for index in 0..image_count {
            let mut image = vec![0u8; 48];
            let version = if malformed_second && index == 1 {
                99u32
            } else {
                1u32
            };
            image[0..4].copy_from_slice(&version.to_le_bytes());
            image[4..20].copy_from_slice(&sample_guid().to_bytes_le());
            image[24..28].copy_from_slice(&16u32.to_le_bytes());
            image[32..36].copy_from_slice(b"MSS1");
            image[36..40].copy_from_slice(&16u32.to_le_bytes());
            image[40..44].copy_from_slice(&42u32.to_le_bytes());
            body.extend_from_slice(&image);
        }
        let bytes = wrap_capsule_header(&body, FMP_CAPSULE_GUID, 0, CapsuleHeaderSize::Header28)?;
        let (report, _) = fwbridge_core::firmware::analyze_package("image.cap", &bytes)?;
        assert_eq!(report.candidates.len(), 1);
        let candidate = &report.candidates[0];
        let single = image_count == 1;
        assert_eq!(candidate.esrt_guid, single.then_some(sample_guid()));
        assert_eq!(candidate.esrt_version, single.then_some(42));
        let parsed = candidate.capsule.as_ref().ok_or("parsed capsule")?;
        assert_eq!(
            parsed.fmp_images.len(),
            if malformed_second {
                0
            } else {
                usize::from(image_count)
            }
        );
    }
    Ok(())
}

#[test]
fn malformed_fmp_never_falls_back_to_raw() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = vec![0u8; 1024 * 1024];
    bytes[..16].copy_from_slice(&FMP_CAPSULE_GUID.to_bytes_le());
    for name in ["broken.cap", "broken.bin"] {
        let (report, _) = fwbridge_core::firmware::analyze_package(name, &bytes)?;
        assert!(report.candidates.is_empty());
    }
    Ok(())
}

#[test]
fn fmp_rejects_out_of_range_driver_and_vendor_data() -> Result<(), Box<dyn std::error::Error>> {
    let mut body = [0u8; 80];
    body[0] = 1;
    body[4] = 1;
    body[6] = 1;
    body[16] = 32;
    body[32] = 1;
    body[56] = 8;
    for (driver, vendor, count) in [(24, 8, 1), (23, 8, 0), (32, 8, 0), (24, 9, 0)] {
        body[8] = driver;
        body[60] = vendor;
        let bytes = wrap_capsule_header(&body, FMP_CAPSULE_GUID, 0, CapsuleHeaderSize::Header28)?;
        assert_eq!(
            parse_capsule(&bytes)
                .ok_or("missing header")?
                .fmp_images
                .len(),
            count
        );
    }
    Ok(())
}

#[test]
fn fmp_marker_search_is_bounded_but_accepts_a_late_header() -> Result<(), Box<dyn std::error::Error>>
{
    let mut body = vec![0u8; 48 + 16384 + 16];
    body[0] = 1;
    body[6] = 1;
    body[8] = 16;
    body[16] = 1;
    body[40..44].copy_from_slice(&16400u32.to_le_bytes());
    for (offset, expected) in [(16380, Some(42)), (16381, None)] {
        let image = &mut body[48..];
        image.fill(0);
        image[offset..offset + 4].copy_from_slice(b"MSS1");
        image[offset + 4] = 16;
        image[offset + 8] = 42;
        let bytes = wrap_capsule_header(&body, FMP_CAPSULE_GUID, 0, CapsuleHeaderSize::Header28)?;
        let capsule = parse_capsule(&bytes).ok_or("missing capsule")?;
        assert_eq!(capsule.fmp_images[0].fw_version, expected);
    }
    Ok(())
}
