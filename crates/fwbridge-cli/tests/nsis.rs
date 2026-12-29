#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

const NON_SOLID: &[u8] = include_bytes!("../../fwbridge-core/tests/fixtures/nsis/nsis-zlib.exe");
const SOLID: &[u8] = include_bytes!("../../fwbridge-core/tests/fixtures/nsis/nsis-zlib-solid.exe");
const README: &[u8] = include_bytes!("../../fwbridge-core/tests/fixtures/nsis/readme.txt");
const SETTINGS: &[u8] = include_bytes!("../../fwbridge-core/tests/fixtures/nsis/settings.ini");
const PAYLOAD: &[u8] = include_bytes!("../../fwbridge-core/tests/fixtures/nsis/payload.txt");

#[test]
fn extract_nsis_preserves_nested_paths_bytes_and_private_modes()
-> Result<(), Box<dyn std::error::Error>> {
    for data in [NON_SOLID, SOLID] {
        let tmp = tempfile::tempdir()?;
        let input = tmp.path().join("fixture.exe");
        let output = tmp.path().join("extracted");
        fs::write(&input, data)?;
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
        let expected = [
            ("readme.txt", README),
            ("nested/config/settings.ini", SETTINGS),
            ("nested/config/payload.txt", PAYLOAD),
            ("helpers/plugin.txt", README),
            ("scratch/temp.txt", README),
        ];
        assert_eq!(
            String::from_utf8_lossy(&result.stdout).lines().count(),
            expected.len()
        );
        for (path, bytes) in expected {
            let file = output.join(path);
            assert_eq!(fs::read(&file)?, bytes, "{path}");
            assert_eq!(fs::metadata(file)?.permissions().mode() & 0o777, 0o600);
        }
        for directory in ["", "nested", "nested/config", "helpers", "scratch"] {
            assert_eq!(
                fs::metadata(output.join(directory))?.permissions().mode() & 0o777,
                0o700
            );
        }
        assert_eq!(fs::read(&input)?, data);
    }
    Ok(())
}

#[test]
fn extract_nsis_refuses_existing_destination_without_changing_it()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let input = tmp.path().join("fixture.exe");
    let output = tmp.path().join("extracted");
    fs::write(&input, NON_SOLID)?;
    fs::create_dir(&output)?;
    fs::write(output.join("readme.txt"), b"existing owner data")?;
    let result = Command::new(env!("CARGO_BIN_EXE_fwbridge"))
        .arg("extract")
        .arg(&input)
        .arg("-o")
        .arg(&output)
        .output()?;
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("output directory already exists"));
    assert_eq!(fs::read(output.join("readme.txt"))?, b"existing owner data");
    assert_eq!(fs::read_dir(output)?.count(), 1);
    assert_eq!(fs::read_dir(tmp.path())?.count(), 2);
    Ok(())
}

#[test]
fn damaged_nsis_header_must_not_fall_back_to_raw() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let input = tmp.path().join("corrupt.exe");
    let output = tmp.path().join("output");
    let marker = b"NullsoftInst";
    let start = SOLID
        .windows(marker.len())
        .position(|w| w == marker)
        .ok_or("missing NSIS header")?
        + marker.len();
    for damaged_length in [true, false] {
        let mut image = SOLID.to_vec();
        if damaged_length {
            image[start..start + 4].copy_from_slice(&(-1i32).to_le_bytes());
        } else {
            image[start + 12] ^= 1;
        }
        fs::write(&input, image)?;
        let result = Command::new(env!("CARGO_BIN_EXE_fwbridge"))
            .arg("extract")
            .arg(&input)
            .arg("-o")
            .arg(&output)
            .output()?;
        assert!(
            !result.status.success(),
            "damaged setup treated as a raw file"
        );
        assert!(!output.exists());
    }
    Ok(())
}
