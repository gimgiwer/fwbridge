use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Container format detected during recursive unpacking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContainerKind {
    SevenZip,
    SevenZipSfx,
    InnoSetup,
    Nsis,
    Zip,
    ZipSfx,
    Cab,
    CabSfx,
    DellPfs,
    Raw,
}

/// Firmware payload format classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FirmwareKind {
    InsydeH2o,
    UefiFmpCapsule,
    UefiCapsule,
    AmiAptioCapsule,
    RawRom,
}

/// One unpacked file kept in memory with its sanitized relative path.
#[derive(Debug, Clone)]
pub struct UnpackedFile {
    pub path: String,
    pub data: Vec<u8>,
    pub container_trail: Vec<ContainerKind>,
}

/// Result of checking a certificate against the local trust store and embedded chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertificateVerificationStatus {
    Trusted,
    Expired,
    ValidUntrusted,
    Invalid,
    Unavailable,
}

/// Diagnostic details for certificate chain verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateVerification {
    pub status: CertificateVerificationStatus,
    pub reason: String,
    pub chain: Vec<String>,
    pub trust_store: Option<String>,
}

/// X.509 certificate summary extracted from PE Authenticode or Insyde BIOSCR2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertSummary {
    pub source: String,
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub verification: Option<CertificateVerification>,
}

/// `InsydeH2O` `$BVDT$` and `$_IFLASH_*` metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsydeInfo {
    pub is_efi_app: bool,
    pub bios_version: Option<String>,
    pub platform_model: Option<String>,
    pub codebase_version: Option<String>,
    pub release_date: Option<String>,
    pub esrt_guid: Option<Uuid>,
    pub esrt_version: Option<u32>,
    pub bios_image_size: Option<u32>,
    pub iflash_sections: Vec<String>,
    pub certs: Vec<CertSummary>,
}

/// Parsed UEFI capsule header (`EFI_CAPSULE_HEADER`) and optional FMP payload info.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleInfo {
    pub capsule_guid: Uuid,
    pub header_size: u32,
    pub flags: u32,
    pub capsule_image_size: u32,
    pub fmp_images: Vec<FmpImageInfo>,
}

/// Embedded image entry inside an `EFI_FIRMWARE_MANAGEMENT_CAPSULE_HEADER`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FmpImageInfo {
    pub update_image_type_id: Uuid,
    pub update_image_index: u8,
    pub update_image_size: u32,
    pub hardware_instance: u64,
    pub fw_version: Option<u32>,
    pub lowest_supported_version: Option<u32>,
}

/// AMI Aptio V `$FID` firmware identifier block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmiFidInfo {
    pub project_tag: Option<String>,
    pub bios_version: Option<String>,
    pub build_date: Option<String>,
}

/// Selected flags parsed from Insyde `platform.ini` (standalone or `$_IFLASH_INI_IMG`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformIniInfo {
    pub ac_flag: Option<u32>,
    pub battery_check: Option<bool>,
    pub battery_bound: Option<u32>,
    pub bios_version_check_flag: Option<u32>,
    pub force_flash_all: Option<bool>,
    pub update_factory_copy: Option<bool>,
    pub via_esp: Option<u32>,
    pub platform_names: Vec<String>,
}

/// Metadata parsed from a Windows Firmware Update `.inf` sidecar.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfSidecarInfo {
    pub file_path: String,
    pub firmware_id: Option<Uuid>,
    pub firmware_version: Option<u32>,
    pub driver_ver: Option<String>,
}

/// PE content comparison only. The CMS signer and timestamp are not verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthenticodeDigest {
    Match,
    Mismatch,
    Unsigned,
    Unavailable,
}

/// Analyzed firmware candidate ready for verification and packaging.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirmwareArtifact {
    pub path: String,
    pub kind: FirmwareKind,
    pub size: usize,
    pub sha256: String,
    /// Authenticode content digest result when this artifact is a PE image.
    pub authenticode_digest: Option<AuthenticodeDigest>,
    pub esrt_guid: Option<Uuid>,
    pub esrt_version: Option<u32>,
    pub version_label: Option<String>,
    pub model_label: Option<String>,
    pub release_date: Option<String>,
    pub insyde: Option<InsydeInfo>,
    pub capsule: Option<CapsuleInfo>,
    pub ami_fid: Option<AmiFidInfo>,
    pub pe_certs: Vec<CertSummary>,
}

/// Complete inspection report for an OEM package or raw firmware file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageReport {
    pub input_path: String,
    pub input_sha256: String,
    pub input_size: usize,
    pub containers: Vec<ContainerKind>,
    pub outer_pe_certs: Vec<CertSummary>,
    /// Whether the outer PE Authenticode digest matches the embedded digest.
    pub outer_pe_authenticode_digest: Option<AuthenticodeDigest>,
    pub unpacked_files: Vec<String>,
    pub efi_tools: Vec<String>,
    pub platform_ini: Option<PlatformIniInfo>,
    pub inf_sidecars: Vec<InfSidecarInfo>,
    pub candidates: Vec<FirmwareArtifact>,
}

/// DMI identification read from `/sys/class/dmi/id/`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DmiInfo {
    pub sys_vendor: Option<String>,
    pub product_name: Option<String>,
    pub product_version: Option<String>,
    pub bios_version: Option<String>,
    pub bios_date: Option<String>,
    pub board_name: Option<String>,
}

/// ESRT / `uefi_capsule` device reported by `fwupdmgr get-devices --json` or sysfs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EsrtDevice {
    pub device_id: String,
    pub name: String,
    pub summary: Option<String>,
    pub guids: Vec<Uuid>,
    pub version: String,
    pub version_raw: Option<u64>,
    pub version_lowest_raw: Option<u64>,
    pub version_format: Option<String>,
    pub flags: Vec<String>,
    pub capsule_flags: Option<u32>,
}

/// Read-only snapshot of the local Linux host firmware update environment.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostProbe {
    pub dmi: DmiInfo,
    pub os_indications_supported: Option<u64>,
    pub capsule_on_disk_supported: bool,
    pub secure_boot_enabled: Option<bool>,
    pub custom_security: Option<bool>,
    pub setup_mode: Option<bool>,
    pub kernel_lockdown: Option<String>,
    pub ac_online: Option<bool>,
    pub battery_percent: Option<u8>,
    pub esp_mount: Option<String>,
    pub esp_free_bytes: Option<u64>,
    pub esrt_devices: Vec<EsrtDevice>,
}

/// Version ordering relative to the currently installed firmware.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VersionRelation {
    Upgrade,
    SameVersion,
    Downgrade,
    BelowMinimum,
    Unknown,
}

/// Severity level for pre-flight compatibility warnings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WarningSeverity {
    Info,
    Caution,
    Critical,
}

/// Safety or compatibility warning emitted by `verify`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskWarning {
    pub code: String,
    pub severity: WarningSeverity,
    pub message: String,
}

/// Result of cross-checking a firmware artifact against the live host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompatibilityReport {
    pub matched_device: Option<EsrtDevice>,
    pub guid_matched: bool,
    pub version_relation: VersionRelation,
    pub capsule_on_disk_ready: bool,
    pub blocking_errors: Vec<String>,
    pub warnings: Vec<RiskWarning>,
}

impl CompatibilityReport {
    /// Returns whether `--force` may override the report's blocking errors.
    ///
    /// Anti-rollback protection is always enforced because installing a
    /// firmware image below the platform minimum can permanently brick a host.
    #[must_use]
    pub const fn force_override_allowed(&self) -> bool {
        !matches!(self.version_relation, VersionRelation::BelowMinimum)
    }
}
