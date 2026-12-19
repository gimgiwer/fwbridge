#![forbid(unsafe_code)]
//! Pure-Rust OEM firmware bridge for `fwupd` and UEFI Capsule-on-Disk.
//!
//! # Quick Example
//!
//! ```
//! use fwbridge_core::firmware::capsule::{CapsuleHeaderSize, wrap_capsule_header};
//! use fwbridge_core::firmware::analyze_package;
//! use uuid::Uuid;
//!
//! let guid = Uuid::parse_str("be248459-caf2-4b09-af02-69b6a49974c1")
//!     .unwrap_or_else(|_| Uuid::nil());
//! let cap = wrap_capsule_header(&[0xAA; 16], guid, 0, CapsuleHeaderSize::Header28);
//! assert!(cap.is_ok());
//! if let Ok(bytes) = cap {
//!     let analyzed = analyze_package("sample.cap", &bytes);
//!     assert!(analyzed.is_ok());
//! }
//! ```

pub mod error;
pub mod firmware;
pub mod host;
pub mod model;
pub mod package;
pub mod unpack;
pub mod verify;

pub use error::{FwBridgeError, Result};
