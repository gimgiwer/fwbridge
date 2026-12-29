#![forbid(unsafe_code)]

use std::fs;
use std::io::{Cursor, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use cab::Cabinet;
use uuid::Uuid;

fn build_synthetic_zip_insyde() -> Vec<u8> {
    let guid =
        Uuid::parse_str("be248459-caf2-4b09-af02-69b6a49974c1").unwrap_or_else(|_| Uuid::nil());
    let mut fd = Vec::new();
    fd.extend_from_slice(b"$_IFLASH_BIOSIMG");
    fd.extend_from_slice(&[0u8; 8]);
    fd.extend_from_slice(b"$BVDT$\x00\x00\x00$\x00\x00\x00");
    fd.extend_from_slice(b"$TEST01WW\0\0\0");
    fd.extend_from_slice(b"$TestBoard\0");
    fd.extend_from_slice(b"$05.54.00\0");
    fd.extend_from_slice(b"$RDATE\x26\x12\x19");
    fd.extend_from_slice(b"$ESRT");
    fd.extend_from_slice(&0x0102_0304u32.to_le_bytes());
    fd.extend_from_slice(&guid.to_bytes_le());
    fd.extend_from_slice(b"$ENDOFBVDT");

    let mut zip_buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_buf);
        let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default();
        let _ = zw.start_file("WinTEST01WW.fd", opts);
        let _ = zw.write_all(&fd);
        let _ = zw.start_file("platform.ini", opts);
        let _ = zw.write_all(b"[AC_Adapter]\r\nFlag=3\r\nBatteryBound=30\r\n");
        let _ = zw.finish();
    }
    zip_buf.into_inner()
}

#[test]
fn cli_help_and_probe_json() {
    let bin = env!("CARGO_BIN_EXE_fwbridge");

    let help = Command::new(bin).arg("--help").output();
    assert!(help.as_ref().is_ok_and(|o| o.status.success()));

    let probe = Command::new(bin).args(["probe", "--json"]).output();
    assert!(probe.as_ref().is_ok_and(|o| o.status.success()));
    if let Ok(out) = probe {
        let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&out.stdout);
        assert!(parsed.is_ok());
    }
}

#[test]
fn cli_inspect_convert_extract_roundtrip() {
    let bin = env!("CARGO_BIN_EXE_fwbridge");
    let tmp = std::env::temp_dir().join(format!("fwbridge_cli_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    assert!(fs::create_dir_all(&tmp).is_ok());

    let input_zip = tmp.join("pkg.zip");
    let out_cab = tmp.join("out.cab");
    let extract_dir = tmp.join("extracted");
    assert!(fs::write(&input_zip, build_synthetic_zip_insyde()).is_ok());

    let inspect = Command::new(bin)
        .args(["inspect", "--no-host", "--json"])
        .arg(&input_zip)
        .output();
    assert!(inspect.as_ref().is_ok_and(|o| o.status.success()));
    if let Ok(out) = inspect {
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(txt.contains("TEST01WW"));
        assert!(txt.contains("be248459-caf2-4b09-af02-69b6a49974c1"));
    }

    let convert = Command::new(bin)
        .args(["convert", "--no-host"])
        .arg(&input_zip)
        .arg("-o")
        .arg(&out_cab)
        .output();
    assert!(convert.as_ref().is_ok_and(|o| o.status.success()));
    assert!(out_cab.exists());
    if let Ok(out) = convert {
        let summary = String::from_utf8_lossy(&out.stdout);
        assert!(summary.contains("get-details"));
        assert!(!summary.contains("local-install"));
        assert!(String::from_utf8_lossy(&out.stderr).contains("--no-host"));
    }

    if let Ok(cab_bytes) = fs::read(&out_cab) {
        let cab_res = Cabinet::new(Cursor::new(cab_bytes));
        assert!(cab_res.is_ok());
    }

    let extract = Command::new(bin)
        .arg("extract")
        .arg(&input_zip)
        .arg("-o")
        .arg(&extract_dir)
        .output();
    assert!(extract.as_ref().is_ok_and(|o| o.status.success()));
    assert!(extract_dir.join("WinTEST01WW.fd").exists());
    assert!(extract_dir.join("platform.ini").exists());
    assert!(fs::metadata(&extract_dir).is_ok_and(|m| m.permissions().mode() & 0o777 == 0o700));

    // Human-readable outputs and standalone capsule emission.
    let probe_txt = Command::new(bin).arg("probe").output();
    assert!(probe_txt.as_ref().is_ok_and(|o| o.status.success()));
    let inspect_txt = Command::new(bin)
        .args(["inspect", "--no-host"])
        .arg(&input_zip)
        .output();
    assert!(inspect_txt.as_ref().is_ok_and(|o| o.status.success()));

    let capsule_file = tmp.join("caps/out.cap");
    let out_cab2 = tmp.join("out2.cab");
    let conv_cap = Command::new(bin)
        .args([
            "convert",
            "--no-host",
            "--capsule-header",
            "bytes28",
            "--capsule-flags",
            "0x10000",
            "--compress",
            "mszip",
            "--emit-capsule",
        ])
        .arg(&capsule_file)
        .arg(&input_zip)
        .arg("-o")
        .arg(&out_cab2)
        .output();
    assert!(conv_cap.as_ref().is_ok_and(|o| o.status.success()));
    assert!(capsule_file.exists());

    // Re-running extract into the same directory must refuse to overwrite existing files.
    let extract_dup = Command::new(bin)
        .arg("extract")
        .arg(&input_zip)
        .arg("-o")
        .arg(&extract_dir)
        .output();
    assert!(extract_dup.as_ref().is_ok_and(|o| !o.status.success()));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn unsigned_pe_is_packaged_unchanged() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Read;
    let tmp = tempfile::tempdir()?;
    let input = tmp.path().join("custom.fd");
    let output = tmp.path().join("custom.cab");
    // Minimal PE32 header with an empty certificate directory.
    let mut image = vec![0; 1024 * 1024];
    image[..2].copy_from_slice(b"MZ");
    image[0x3c] = 0x80;
    image[0x80..0x84].copy_from_slice(b"PE\0\0");
    image[0x84..0x86].copy_from_slice(&0x14cu16.to_le_bytes());
    image[0x94] = 224;
    image[0x98..0x9a].copy_from_slice(&0x10bu16.to_le_bytes());
    image[0x98 + 92] = 16;
    fs::write(&input, &image)?;
    let result = Command::new(env!("CARGO_BIN_EXE_fwbridge"))
        .args([
            "convert",
            "--no-host",
            "--guid",
            "be248459-caf2-4b09-af02-69b6a49974c1",
            "--fw-version",
            "42",
        ])
        .arg(&input)
        .arg("-o")
        .arg(&output)
        .output()?;
    let warnings = String::from_utf8_lossy(&result.stderr);
    assert!(result.status.success(), "{warnings}");
    assert_eq!(warnings.matches("unsigned").count(), 1);
    let mut cab = Cabinet::new(fs::File::open(output)?)?;
    let mut payload = Vec::new();
    cab.read_file("firmware.bin")?.read_to_end(&mut payload)?;
    assert!(payload == image);
    Ok(())
}

#[test]
fn fmp_requires_exactly_one_image_even_with_overrides() -> Result<(), Box<dyn std::error::Error>> {
    use fwbridge_core::firmware::capsule::{
        CapsuleHeaderSize, FMP_CAPSULE_GUID, wrap_capsule_header,
    };
    let tmp = tempfile::tempdir()?;
    let input = tmp.path().join("bundle.cap");
    let output = tmp.path().join("bundle.cab");
    let mut body = vec![0u8; 104];
    body[0] = 1;
    body[6] = 2;
    body[8] = 24;
    body[16] = 64;
    for start in [24, 64] {
        body[start] = 1;
        body[start + 20] = 1;
        body[start + 24] = 8;
    }
    for (version, reason) in [(1, "multiple FMP images"), (99, "invalid FMP capsule")] {
        body[64] = version;
        fs::write(
            &input,
            wrap_capsule_header(&body, FMP_CAPSULE_GUID, 0, CapsuleHeaderSize::Header28)?,
        )?;
        let result = Command::new(env!("CARGO_BIN_EXE_fwbridge"))
            .args([
                "convert",
                "--no-host",
                "--force",
                "--guid",
                "be248459-caf2-4b09-af02-69b6a49974c1",
            ])
            .arg(&input)
            .arg("-o")
            .arg(&output)
            .output()?;
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains(reason));
        assert!(!output.exists());
    }
    Ok(())
}

#[test]
fn convert_rejects_duplicate_normalized_payload_paths() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let input = tmp.path().join("input.zip");
    let output = tmp.path().join("output.cab");
    let mut zip = zip::ZipWriter::new(fs::File::create(&input)?);
    let options = zip::write::SimpleFileOptions::default();
    zip.start_file("./custom.fd", options)?;
    zip.write_all(b"not the selected firmware")?;
    zip.start_file("custom.fd", options)?;
    zip.write_all(&vec![0; 1024 * 1024])?;
    zip.finish()?;

    let result = Command::new(env!("CARGO_BIN_EXE_fwbridge"))
        .args([
            "convert",
            "--no-host",
            "--guid",
            "be248459-caf2-4b09-af02-69b6a49974c1",
        ])
        .arg(&input)
        .arg("-o")
        .arg(&output)
        .output()?;
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("duplicate payload path"));
    assert!(!output.exists());
    Ok(())
}

#[test]
fn conversion_rejects_colliding_paths_before_writes() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir()?;
    let input = tmp.path().join("input.zip");
    let cab = tmp.path().join("output.cab");
    let capsule = tmp.path().join("output.cap");
    let source = build_synthetic_zip_insyde();
    fs::write(&input, &source)?;
    fs::write(&cab, b"existing CAB")?;
    fs::write(&capsule, b"existing capsule")?;
    let linked_input = tmp.path().join("linked.zip");
    let hardlinked_input = tmp.path().join("hardlinked.zip");
    symlink(&input, &linked_input)?;
    fs::hard_link(&input, &hardlinked_input)?;
    let directory_link = tmp.path().join("linked-dir");
    symlink(tmp.path(), &directory_link)?;
    let new_output = tmp.path().join("new.cab");
    let cases = [
        (new_output.clone(), new_output.join("out.cap")),
        (new_output.join("out.cab"), new_output.clone()),
        (input.clone(), capsule.clone()),
        (cab.clone(), input.clone()),
        (cab.clone(), cab.clone()),
        (tmp.path().join("missing/../output.cab"), cab.clone()),
        (linked_input, capsule.clone()),
        (hardlinked_input, capsule.clone()),
        (directory_link.join("new.cab"), new_output.clone()),
    ];
    for (output, cap) in cases {
        let result = Command::new(env!("CARGO_BIN_EXE_fwbridge"))
            .args(["convert", "--no-host"])
            .arg(&input)
            .arg("-o")
            .arg(&output)
            .arg("--emit-capsule")
            .arg(&cap)
            .output()?;
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("paths must be distinct"));
        assert_eq!(fs::read(&input)?, source);
        assert_eq!(fs::read(&cab)?, b"existing CAB");
        assert_eq!(fs::read(&capsule)?, b"existing capsule");
        assert!(!new_output.exists());
        assert!(!tmp.path().join("missing").exists());
    }
    let result = Command::new(env!("CARGO_BIN_EXE_fwbridge"))
        .args(["convert", "--no-host"])
        .arg(&input)
        .arg("-o")
        .arg(&cab)
        .arg("--emit-capsule")
        .arg(tmp.path())
        .output()?;
    assert!(!result.status.success());
    assert_eq!(fs::read(&cab)?, b"existing CAB");
    Ok(())
}

#[test]
fn conversion_replaces_distinct_existing_outputs() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let input = tmp.path().join("input.zip");
    let cab = tmp.path().join("output.cab");
    let capsule = tmp.path().join("output.cap");
    let source = build_synthetic_zip_insyde();
    fs::write(&input, &source)?;
    fs::write(&cab, b"old CAB")?;
    fs::write(&capsule, b"old capsule")?;
    let result = Command::new(env!("CARGO_BIN_EXE_fwbridge"))
        .args(["convert", "--no-host"])
        .arg(&input)
        .arg("-o")
        .arg(&cab)
        .arg("--emit-capsule")
        .arg(&capsule)
        .output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(input)?, source);
    Cabinet::new(fs::File::open(cab)?)?;
    assert_ne!(fs::read(capsule)?, b"old capsule");
    Ok(())
}
