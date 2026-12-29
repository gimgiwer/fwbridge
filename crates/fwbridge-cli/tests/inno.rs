#![forbid(unsafe_code)]

use std::fs;
use std::process::Command;

const INSTALLER: &[u8] = include_bytes!("../../fwbridge-core/tests/fixtures/inno-setup.bin");

#[test]
fn extract_inno_writes_repeated_location_once() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let input = tmp.path().join("installer.exe");
    let output = tmp.path().join("output");
    fs::write(&input, INSTALLER)?;
    let result = Command::new(env!("CARGO_BIN_EXE_fwbridge"))
        .arg("extract")
        .arg(&input)
        .arg("-o")
        .arg(&output)
        .output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        fs::read(output.join("bios/test.fd"))?,
        b"fwbridge test image\n"
    );
    assert_eq!(
        fs::read(output.join("bios/copy.fd"))?,
        b"fwbridge test image\n"
    );
    assert_eq!(String::from_utf8(result.stdout)?.lines().count(), 2);
    Ok(())
}

#[test]
fn damaged_inno_setup_leaves_no_output() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let input = tmp.path().join("damaged.exe");
    let output = tmp.path().join("output");
    for offset in [108, 192] {
        // Stored payload and setup header CRC
        let mut image = INSTALLER.to_vec();
        image[offset] ^= 1;
        fs::write(&input, image)?;
        let result = Command::new(env!("CARGO_BIN_EXE_fwbridge"))
            .arg("extract")
            .arg(&input)
            .arg("-o")
            .arg(&output)
            .output()?;
        assert!(!result.status.success(), "accepted damage at {offset}");
        assert!(!output.exists());
    }
    Ok(())
}
