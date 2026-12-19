use std::io::Write;
use std::path::{Path, PathBuf};

use cab::{CabinetBuilder, CompressionType};
use quick_xml::Writer;
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{FwBridgeError, Result};
use crate::firmware::capsule::{CapsuleHeaderSize, wrap_capsule_header};
use crate::firmware::sha256_hex;
use crate::model::FirmwareArtifact;

/// Controls whether `EFI_CAPSULE_HEADER` is prepended to `firmware.bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapsuleHeaderMode {
    /// Keep payload verbatim (recommended for `fwupd`, which prepends a 4096B header using live ESRT flags).
    None,
    /// Prepend a 28-byte `EFI_CAPSULE_HEADER`.
    Bytes28,
    /// Prepend a 4096-byte zero-padded `EFI_CAPSULE_HEADER`.
    Bytes4096,
}

/// Parameters required to build an `fwupd`-compatible `.cab` archive.
#[derive(Debug, Clone)]
pub struct PackageOptions {
    pub esrt_guid: Uuid,
    pub version_string: String,
    pub version_format: String,
    pub release_date: String,
    pub vendor_name: String,
    pub device_name: String,
    pub summary: String,
    pub description: String,
    pub header_mode: CapsuleHeaderMode,
    pub capsule_flags: u32,
    pub compress_mszip: bool,
}

/// Formats a raw 32-bit ESRT version integer according to `fwupd` `LVFS::VersionFormat`.
#[must_use]
pub fn format_esrt_version(raw: u32, format: &str) -> String {
    match format {
        "quad" => format!(
            "{}.{}.{}.{}",
            (raw >> 24) & 0xff,
            (raw >> 16) & 0xff,
            (raw >> 8) & 0xff,
            raw & 0xff
        ),
        "triplet" => format!(
            "{}.{}.{}",
            (raw >> 24) & 0xff,
            (raw >> 16) & 0xff,
            raw & 0xffff
        ),
        "pair" => format!("{}.{}", (raw >> 16) & 0xffff, raw & 0xffff),
        "hex" => format!("0x{raw:08x}"),
        _ => raw.to_string(),
    }
}

fn current_utc_date() -> String {
    let now = OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}",
        now.year(),
        u8::from(now.month()),
        now.day()
    )
}

impl PackageOptions {
    /// Builds sensible defaults from an analyzed `FirmwareArtifact` and optional host metadata.
    #[must_use]
    pub fn from_artifact(
        artifact: &FirmwareArtifact,
        esrt_guid: Uuid,
        version_format: &str,
        vendor_name: &str,
        capsule_flags: u32,
    ) -> Self {
        let version_string = match (version_format, artifact.esrt_version) {
            // fwupd 2.1.x fu_release_load calls unimplemented fu_device_convert_version on
            // lazy-verfmt UEFI devices whenever <release version> lacks a '.', while "{v}.0"
            // compares cleanly against integer Current/Minimum versions (note: SameVersion
            // evaluates as newer, so verify.rs warns on SameVersion).
            ("number", Some(v)) => format!("{v}.0"),
            ("quad" | "triplet" | "pair" | "hex", Some(v)) => {
                format_esrt_version(v, version_format)
            }
            (_, Some(v)) => artifact
                .version_label
                .clone()
                .unwrap_or_else(|| v.to_string()),
            (_, None) => artifact
                .version_label
                .clone()
                .unwrap_or_else(|| "1".to_owned()),
        };

        let release_date = artifact
            .release_date
            .clone()
            .unwrap_or_else(current_utc_date);

        let device_name = artifact
            .model_label
            .clone()
            .unwrap_or_else(|| "System Firmware".to_owned());

        let label = artifact
            .version_label
            .clone()
            .unwrap_or_else(|| version_string.clone());

        Self {
            esrt_guid,
            version_string,
            version_format: version_format.to_owned(),
            release_date,
            vendor_name: vendor_name.to_owned(),
            device_name: format!("{device_name} System Firmware"),
            summary: format!("UEFI Capsule Update {label} converted by fwbridge"),
            description: format!(
                "System firmware update {label} extracted from OEM package ({}).",
                artifact.path
            ),
            header_mode: CapsuleHeaderMode::None,
            capsule_flags,
            compress_mszip: false,
        }
    }
}

/// Renders `AppStream` `firmware.metainfo.xml` expected by `fwupd` `uefi_capsule`.
///
/// # Errors
/// Returns an error if XML serialization fails.
pub fn build_metainfo_xml(opts: &PackageOptions) -> Result<String> {
    build_metainfo_xml_with_checksum(opts, None)
}

/// Renders `AppStream` `firmware.metainfo.xml` with an optional SHA-256 content checksum.
///
/// # Errors
/// Returns an error if XML serialization fails.
pub fn build_metainfo_xml_with_checksum(
    opts: &PackageOptions,
    firmware_sha256: Option<&str>,
) -> Result<String> {
    let mut writer = Writer::new_with_indent(Vec::new(), b' ', 2);
    writer
        .write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;

    let mut comp = BytesStart::new("component");
    comp.push_attribute(("type", "firmware"));
    writer
        .write_event(Event::Start(comp))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;

    write_text_elem(&mut writer, "id", &build_component_id(opts))?;
    write_text_elem(&mut writer, "name", &opts.device_name)?;
    write_text_elem(&mut writer, "summary", &opts.summary)?;
    write_paragraph_elem(&mut writer, "description", &opts.description)?;
    write_provides_elem(&mut writer, opts.esrt_guid)?;
    write_text_elem(&mut writer, "metadata_license", "CC0-1.0")?;
    write_text_elem(&mut writer, "project_license", "proprietary")?;
    write_text_elem(&mut writer, "developer_name", &opts.vendor_name)?;
    write_releases_elem(&mut writer, opts, firmware_sha256)?;
    write_custom_elem(&mut writer, opts)?;

    writer
        .write_event(Event::Start(BytesStart::new("categories")))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    write_text_elem(&mut writer, "category", "X-System")?;
    writer
        .write_event(Event::End(BytesEnd::new("categories")))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;

    writer
        .write_event(Event::End(BytesEnd::new("component")))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;

    String::from_utf8(writer.into_inner()).map_err(|e| FwBridgeError::Package(e.to_string()))
}

fn build_component_id(opts: &PackageOptions) -> String {
    let guid_hex: String = opts
        .esrt_guid
        .to_string()
        .chars()
        .filter(|c| *c != '-')
        .take(8)
        .collect();
    let vendor_slug: String = opts
        .vendor_name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let vendor_slug = if vendor_slug.is_empty() {
        "oem".to_owned()
    } else {
        vendor_slug
    };
    format!("com.{vendor_slug}.guid{guid_hex}.firmware")
}

fn write_paragraph_elem(writer: &mut Writer<Vec<u8>>, tag: &str, text: &str) -> Result<()> {
    writer
        .write_event(Event::Start(BytesStart::new(tag)))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    write_text_elem(writer, "p", text)?;
    writer
        .write_event(Event::End(BytesEnd::new(tag)))
        .map_err(|e| FwBridgeError::Package(e.to_string()))
}

fn write_provides_elem(writer: &mut Writer<Vec<u8>>, esrt_guid: Uuid) -> Result<()> {
    writer
        .write_event(Event::Start(BytesStart::new("provides")))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    let mut fw = BytesStart::new("firmware");
    fw.push_attribute(("type", "flashed"));
    writer
        .write_event(Event::Start(fw))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    writer
        .write_event(Event::Text(BytesText::new(&esrt_guid.to_string())))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    writer
        .write_event(Event::End(BytesEnd::new("firmware")))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    writer
        .write_event(Event::End(BytesEnd::new("provides")))
        .map_err(|e| FwBridgeError::Package(e.to_string()))
}

fn write_releases_elem(
    writer: &mut Writer<Vec<u8>>,
    opts: &PackageOptions,
    firmware_sha256: Option<&str>,
) -> Result<()> {
    writer
        .write_event(Event::Start(BytesStart::new("releases")))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    let mut rel = BytesStart::new("release");
    rel.push_attribute(("urgency", "medium"));
    rel.push_attribute(("version", opts.version_string.as_str()));
    rel.push_attribute(("date", opts.release_date.as_str()));
    writer
        .write_event(Event::Start(rel))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;

    let mut csum = BytesStart::new("checksum");
    csum.push_attribute(("filename", "firmware.bin"));
    csum.push_attribute(("target", "content"));
    if let Some(hex) = firmware_sha256 {
        csum.push_attribute(("type", "sha256"));
        writer
            .write_event(Event::Start(csum))
            .map_err(|e| FwBridgeError::Package(e.to_string()))?;
        writer
            .write_event(Event::Text(BytesText::new(hex)))
            .map_err(|e| FwBridgeError::Package(e.to_string()))?;
        writer
            .write_event(Event::End(BytesEnd::new("checksum")))
            .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    } else {
        writer
            .write_event(Event::Empty(csum))
            .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    }

    write_paragraph_elem(writer, "description", &opts.description)?;
    writer
        .write_event(Event::End(BytesEnd::new("release")))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    writer
        .write_event(Event::End(BytesEnd::new("releases")))
        .map_err(|e| FwBridgeError::Package(e.to_string()))
}

fn write_custom_elem(writer: &mut Writer<Vec<u8>>, opts: &PackageOptions) -> Result<()> {
    writer
        .write_event(Event::Start(BytesStart::new("custom")))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    write_custom_val(writer, "LVFS::VersionFormat", &opts.version_format)?;
    write_custom_val(writer, "LVFS::UpdateProtocol", "org.uefi.capsule")?;
    writer
        .write_event(Event::End(BytesEnd::new("custom")))
        .map_err(|e| FwBridgeError::Package(e.to_string()))
}

fn write_text_elem(writer: &mut Writer<Vec<u8>>, tag: &str, text: &str) -> Result<()> {
    writer
        .write_event(Event::Start(BytesStart::new(tag)))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    writer
        .write_event(Event::Text(BytesText::new(text)))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    writer
        .write_event(Event::End(BytesEnd::new(tag)))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    Ok(())
}

fn write_custom_val(writer: &mut Writer<Vec<u8>>, key: &str, value: &str) -> Result<()> {
    let mut elem = BytesStart::new("value");
    elem.push_attribute(("key", key));
    writer
        .write_event(Event::Start(elem))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    writer
        .write_event(Event::Text(BytesText::new(value)))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    writer
        .write_event(Event::End(BytesEnd::new("value")))
        .map_err(|e| FwBridgeError::Package(e.to_string()))?;
    Ok(())
}

/// Applies the requested `EFI_CAPSULE_HEADER` mode to `payload`.
///
/// # Errors
/// Returns an error if capsule wrapping overflows `u32`.
pub fn prepare_firmware_bin(
    payload: &[u8],
    esrt_guid: Uuid,
    flags: u32,
    mode: CapsuleHeaderMode,
) -> Result<Vec<u8>> {
    match mode {
        CapsuleHeaderMode::None => Ok(payload.to_vec()),
        CapsuleHeaderMode::Bytes28 => {
            wrap_capsule_header(payload, esrt_guid, flags, CapsuleHeaderSize::Header28)
        }
        CapsuleHeaderMode::Bytes4096 => {
            wrap_capsule_header(payload, esrt_guid, flags, CapsuleHeaderSize::Header4096)
        }
    }
}

/// Builds a pure-Rust Microsoft Cabinet (`.cab`) containing `firmware.bin` and `firmware.metainfo.xml`.
///
/// # Errors
/// Returns an error if file creation or CAB compression fails.
pub fn write_fwupd_cab(output_path: &Path, payload: &[u8], opts: &PackageOptions) -> Result<()> {
    let firmware_bin = prepare_firmware_bin(
        payload,
        opts.esrt_guid,
        opts.capsule_flags,
        opts.header_mode,
    )?;
    let fw_sha256 = sha256_hex(&firmware_bin);
    let xml = build_metainfo_xml_with_checksum(opts, Some(&fw_sha256))?;

    let mut builder = CabinetBuilder::new();
    let compression = if opts.compress_mszip {
        CompressionType::MsZip
    } else {
        CompressionType::None
    };
    let folder = builder.add_folder(compression);
    folder.add_file("firmware.metainfo.xml");
    folder.add_file("firmware.bin");

    let (temp_path, file) = create_atomic_temp(output_path)?;
    let write_result = (|| -> Result<()> {
        let mut writer = builder
            .build(file)
            .map_err(|e| FwBridgeError::Package(format!("failed to create cab writer: {e}")))?;

        while let Some(mut entry) = writer
            .next_file()
            .map_err(|e| FwBridgeError::Package(format!("cab next_file error: {e}")))?
        {
            match entry.file_name() {
                "firmware.metainfo.xml" => entry.write_all(xml.as_bytes())?,
                "firmware.bin" => entry.write_all(&firmware_bin)?,
                other => {
                    return Err(FwBridgeError::Package(format!(
                        "unexpected cab entry {other}"
                    )));
                }
            }
        }

        writer
            .finish()
            .map_err(|e| FwBridgeError::Package(format!("failed to finalize cab: {e}")))?;
        std::fs::File::open(&temp_path)?.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = std::fs::remove_file(&temp_path);
        return Err(err);
    }
    std::fs::rename(&temp_path, output_path).map_err(|err| {
        let _ = std::fs::remove_file(&temp_path);
        FwBridgeError::Io(err)
    })?;
    Ok(())
}

fn create_atomic_temp(output_path: &Path) -> Result<(PathBuf, std::fs::File)> {
    let parent = output_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = output_path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| FwBridgeError::Package("output path has no valid file name".to_owned()))?;
    let pid = std::process::id();
    for attempt in 0..100u32 {
        let temp_path = parent.join(format!(".{name}.fwbridge-{pid}-{attempt}.tmp"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(file) => return Ok((temp_path, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(FwBridgeError::Io(err)),
        }
    }
    Err(FwBridgeError::Package(
        "could not create a unique temporary output file".to_owned(),
    ))
}

/// Writes a file through a same-directory temporary file and atomic rename.
///
/// # Errors
/// Returns an error if the temporary file cannot be created, written, synced, or renamed.
pub fn write_bytes_atomic(output_path: &Path, bytes: &[u8]) -> Result<()> {
    let (temp_path, mut file) = create_atomic_temp(output_path)?;
    let write_result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = std::fs::remove_file(&temp_path);
        return Err(err);
    }
    std::fs::rename(&temp_path, output_path).map_err(|err| {
        let _ = std::fs::remove_file(&temp_path);
        FwBridgeError::Io(err)
    })
}
