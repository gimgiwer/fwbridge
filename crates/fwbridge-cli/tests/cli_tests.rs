#![forbid(unsafe_code)]

use std::fs;
use std::io::{Cursor, Write};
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
