use thiserror::Error;

/// Errors returned by `fwbridge-core`.
#[derive(Debug, Error)]
pub enum FwBridgeError {
    /// I/O error reading or writing files.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Input container or firmware format could not be parsed.
    #[error("parse error: {0}")]
    Parse(String),

    /// Archive exceeded safety limits (depth, file count, or byte budget).
    #[error("unpack limit exceeded: {0}")]
    LimitExceeded(String),

    /// Archive entry path failed traversal/sanitization checks.
    #[error("unsafe archive path rejected: {0}")]
    UnsafePath(String),

    /// No supported firmware payload was found in the package.
    #[error("no firmware payload found in input")]
    NoFirmwareFound,

    /// Firmware payload failed host compatibility verification.
    #[error("compatibility check failed: {0}")]
    CompatibilityMismatch(String),

    /// Error building XML metadata or CAB archive.
    #[error("packaging error: {0}")]
    Package(String),

    /// Error querying host state or external `fwupdmgr`.
    #[error("host probe error: {0}")]
    HostProbe(String),
}

/// Convenience result alias for `fwbridge-core`.
pub type Result<T> = std::result::Result<T, FwBridgeError>;
