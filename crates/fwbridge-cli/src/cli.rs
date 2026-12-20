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
    /// Convert an OEM BIOS package into a validated fwupd .cab archive (and optional .cap).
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
    pub(crate) input: PathBuf,
    #[arg(short, long)]
    pub(crate) output: PathBuf,
    #[arg(long)]
    pub(crate) candidate: Option<String>,
    #[arg(long)]
    pub(crate) guid: Option<Uuid>,
    #[arg(long = "fw-version")]
    pub(crate) fw_version: Option<String>,
    #[arg(long, value_parser = ["number", "quad", "triplet", "pair", "hex"])]
    pub(crate) version_format: Option<String>,
    #[arg(long)]
    pub(crate) vendor: Option<String>,
    #[arg(long, value_enum)]
    pub(crate) capsule_header: Option<HeaderArg>,
    #[arg(long)]
    pub(crate) capsule_flags: Option<String>,
    #[arg(long, value_enum, default_value_t = CompressArg::None)]
    pub(crate) compress: CompressArg,
    #[arg(long)]
    pub(crate) emit_capsule: Option<PathBuf>,
    #[arg(long)]
    pub(crate) no_host: bool,
    #[arg(long)]
    pub(crate) force: bool,
}
