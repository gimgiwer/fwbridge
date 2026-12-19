#![forbid(unsafe_code)]

use fwbridge_core::firmware::capsule::{
    CapsuleHeaderSize, parse_ami_fid, parse_capsule, wrap_capsule_header,
};
use fwbridge_core::firmware::insyde::parse_insyde;
use fwbridge_core::firmware::pe_sig::{extract_certs_from_pkcs7, extract_pe_certs};
use fwbridge_core::firmware::sidecar::{parse_firmware_inf, parse_platform_ini};
use fwbridge_core::package::format_esrt_version;
use fwbridge_core::unpack::{sanitize_entry_path, unpack_recursive};
use proptest::prelude::*;
use uuid::Uuid;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn parsers_never_panic_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = parse_insyde(&data);
        let _ = parse_capsule(&data);
        let _ = parse_ami_fid(&data);
        let _ = extract_pe_certs(&data, "fuzz");
        let _ = extract_certs_from_pkcs7(&data, "fuzz");
        let _ = parse_platform_ini(&data);
        let _ = parse_firmware_inf("fuzz.inf", &data);
        let _ = unpack_recursive("fuzz.bin", &data);
    }

    #[test]
    fn sanitize_entry_path_never_yields_traversal(raw in ".*") {
        if let Ok(clean) = sanitize_entry_path(&raw) {
            prop_assert!(!clean.is_empty());
            prop_assert!(!clean.contains('\0'));
            prop_assert!(!clean.contains('\\'));
            prop_assert!(!clean.contains(':'));
            prop_assert!(!clean.starts_with('/'));
            for seg in clean.split('/') {
                prop_assert_ne!(seg, "..");
                prop_assert_ne!(seg, ".");
            }
        }
    }

    #[test]
    fn capsule_wrap_roundtrips_guid_flags_and_size(
        guid_bytes in any::<[u8; 16]>(),
        flags in any::<u32>(),
        use_page_header in any::<bool>(),
        payload in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let guid = Uuid::from_bytes_le(guid_bytes);
        let hdr_mode = if use_page_header {
            CapsuleHeaderSize::Header4096
        } else {
            CapsuleHeaderSize::Header28
        };
        let wrapped = wrap_capsule_header(&payload, guid, flags, hdr_mode);
        prop_assert!(wrapped.is_ok());
        if let Ok(bytes) = wrapped {
            let parsed = parse_capsule(&bytes);
            prop_assert!(parsed.is_some());
            if let Some(info) = parsed {
                prop_assert_eq!(info.capsule_guid, guid);
                prop_assert_eq!(info.flags, flags);
                prop_assert_eq!(info.header_size as usize, hdr_mode.bytes());
                prop_assert_eq!(info.capsule_image_size as usize, bytes.len());
            }
        }
    }

    #[test]
    fn quad_version_format_is_lossless(raw in any::<u32>()) {
        let formatted = format_esrt_version(raw, "quad");
        let parts: Vec<u32> = formatted
            .split('.')
            .filter_map(|p| p.parse::<u32>().ok())
            .collect();
        prop_assert_eq!(parts.len(), 4);
        let rebuilt = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
        prop_assert_eq!(rebuilt, raw);
    }
}
