use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use fwbridge_core::package::CapsuleHeaderMode;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "fwbridge",
    version,
    about = "Unpack OEM Windows BIOS/UEFI packages, verify host ESRT compatibility, and build fwupd .cab updates"
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Commands {
    /// Inspect local Linux host DMI, ESRT devices, Capsule-on-Disk, Secure Boot, and power state.
    Probe {
        #[arg(long)]
        json: bool,
    },
    /// Unpack and inspect an OEM BIOS .exe, .fd, or .cap package (read-only).
    Inspect {
        input: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        no_host: bool,
    },
    /// Package a firmware image as a fwupd .cab and optionally write a .cap.
    Convert(ConvertArgs),
    /// Extract unpacked payloads, platform.ini, .inf, and .efi tools to a directory.
    Extract {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum HeaderArg {
    None,
    Bytes28,
    Bytes4096,
}

impl From<HeaderArg> for CapsuleHeaderMode {
    fn from(arg: HeaderArg) -> Self {
        match arg {
            HeaderArg::None => Self::None,
            HeaderArg::Bytes28 => Self::Bytes28,
            HeaderArg::Bytes4096 => Self::Bytes4096,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CompressArg {
    None,
    Mszip,
}

#[derive(Debug, Args)]
pub(crate) struct ConvertArgs {
    /// OEM package, capsule or raw firmware image.
    pub(crate) input: PathBuf,
    /// Destination CAB file.
    #[arg(short, long)]
    pub(crate) output: PathBuf,
    /// Select a payload by its unique path or suffix.
    #[arg(long)]
    pub(crate) candidate: Option<String>,
    /// Set the target ESRT GUID before checking compatibility.
    #[arg(long)]
    pub(crate) guid: Option<Uuid>,
    /// Override the CAB release version, leaving the image unchanged.
    #[arg(long = "fw-version")]
    pub(crate) fw_version: Option<String>,
    /// Format used for the CAB release version.
    #[arg(long, value_parser = ["number", "quad", "triplet", "pair", "hex"])]
    pub(crate) version_format: Option<String>,
    /// Override the vendor name in CAB metadata.
    #[arg(long)]
    pub(crate) vendor: Option<String>,
    /// Set the capsule header for both outputs. By default CAB keeps the input intact.
    #[arg(long, value_enum)]
    pub(crate) capsule_header: Option<HeaderArg>,
    /// Set UEFI capsule flags in decimal or hexadecimal.
    #[arg(long)]
    pub(crate) capsule_flags: Option<String>,
    /// Compression for the CAB payload.
    #[arg(long, value_enum, default_value_t = CompressArg::None)]
    pub(crate) compress: CompressArg,
    /// Also write a standalone capsule to this path.
    #[arg(long)]
    pub(crate) emit_capsule: Option<PathBuf>,
    /// Skip host detection and compatibility checks for offline packaging.
    #[arg(long)]
    pub(crate) no_host: bool,
    /// Override host compatibility errors except the anti-rollback minimum.
    #[arg(long)]
    pub(crate) force: bool,
}
