use authenticode::{
    AttributeCertificateIterator, AuthenticodeSignature, PeTrait, WIN_CERT_TYPE_PKCS_SIGNED_DATA,
    authenticode_digest,
};
use const_oid::db::rfc5912::{ID_SHA_1, ID_SHA_256, ID_SHA_384, ID_SHA_512};
use object::read::pe::{PeFile32, PeFile64};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_parser::prelude::{FromDer, X509Certificate};

use super::certificate::summarize_certificates;
use crate::model::{AuthenticodeDigest, CertSummary};

const MAX_EMBEDDED_CERTIFICATES: usize = 64;

/// Extracts X.509 certificate summaries from the PE certificate table.
#[must_use]
pub fn extract_pe_certs(pe_bytes: &[u8], source_label: &str) -> Vec<CertSummary> {
    inspect_pe(pe_bytes, source_label).0
}

pub(super) fn inspect_pe(
    data: &[u8],
    label: &str,
) -> (Vec<CertSummary>, Option<AuthenticodeDigest>) {
    if !data.starts_with(b"MZ") {
        return (Vec::new(), None);
    }
    let mut certs = Vec::new();
    let status = if let Ok(pe) = PeFile64::parse(data) {
        inspect_table(&pe, &mut certs, label)
    } else if let Ok(pe) = PeFile32::parse(data) {
        inspect_table(&pe, &mut certs, label)
    } else {
        AuthenticodeDigest::Unavailable
    };
    (certs, Some(status))
}

fn inspect_table(
    pe: &dyn PeTrait,
    summaries: &mut Vec<CertSummary>,
    label: &str,
) -> AuthenticodeDigest {
    use AuthenticodeDigest::{Unavailable, Unsigned};
    let entries = match AttributeCertificateIterator::new(pe) {
        Ok(Some(entries)) => entries,
        Ok(None) => return Unsigned,
        Err(_) => return Unavailable,
    };
    let mut certs = Vec::new();
    let mut signature = None;
    for entry in entries {
        let Ok(entry) = entry else { return Unavailable };
        if entry.certificate_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA {
            collect_certificates(entry.data, &mut certs);
            if signature.is_none() {
                signature = Some(entry);
            }
        }
    }
    *summaries = summarize_certificates(&certs, label);
    signature
        .and_then(|entry| entry.get_authenticode_signature().ok())
        .and_then(|signature| compare_digest(pe, &signature))
        .unwrap_or(Unavailable)
}

fn compare_digest(
    pe: &dyn PeTrait,
    signature: &AuthenticodeSignature,
) -> Option<AuthenticodeDigest> {
    fn matches<D: Digest + sha2::digest::Update>(
        pe: &dyn PeTrait,
        expected: &[u8],
    ) -> Option<bool> {
        let mut hash = D::new();
        authenticode_digest(pe, &mut hash).ok()?;
        Some(&hash.finalize()[..] == expected)
    }
    let expected = signature.digest();
    let equal = match signature.digest_algorithm().oid {
        ID_SHA_1 => matches::<sha1::Sha1>(pe, expected),
        ID_SHA_256 => matches::<Sha256>(pe, expected),
        ID_SHA_384 => matches::<Sha384>(pe, expected),
        ID_SHA_512 => matches::<Sha512>(pe, expected),
        _ => None,
    }?;
    Some(if equal {
        AuthenticodeDigest::Match
    } else {
        AuthenticodeDigest::Mismatch
    })
}

/// Scans a DER-encoded PKCS#7 / CMS blob and extracts embedded X.509 certificates.
///
/// Handles DER long-form lengths `0x81` (1B), `0x82` (2B), and `0x83` (3B).
#[must_use]
pub fn extract_certs_from_pkcs7(blob: &[u8], source_label: &str) -> Vec<CertSummary> {
    let mut certs = Vec::new();
    collect_certificates(blob, &mut certs);
    summarize_certificates(&certs, source_label)
}

fn collect_certificates<'a>(blob: &'a [u8], certs: &mut Vec<X509Certificate<'a>>) {
    let mut idx = 0usize;

    while idx + 4 <= blob.len() && certs.len() < MAX_EMBEDDED_CERTIFICATES {
        if blob[idx] == 0x30
            && let Some((hdr_len, body_len)) = parse_der_long_len(&blob[idx + 1..])
        {
            let total_len = 1usize.saturating_add(hdr_len).saturating_add(body_len);
            if total_len > 64 && idx.checked_add(total_len).is_some_and(|e| e <= blob.len()) {
                let candidate = &blob[idx..idx + total_len];
                if let Ok((_, cert)) = X509Certificate::from_der(candidate) {
                    if !certs.iter().any(|seen| seen.as_raw() == cert.as_raw()) {
                        certs.push(cert);
                    }
                    idx += total_len;
                    continue;
                }
            }
        }
        idx += 1;
    }
}

fn parse_der_long_len(slice: &[u8]) -> Option<(usize, usize)> {
    let &tag = slice.first()?;
    match tag {
        0x81 if slice.len() >= 2 => Some((2, usize::from(slice[1]))),
        0x82 if slice.len() >= 3 => {
            Some((3, usize::from(u16::from_be_bytes([slice[1], slice[2]]))))
        }
        0x83 if slice.len() >= 4 => Some((
            4,
            (usize::from(slice[1]) << 16) | (usize::from(slice[2]) << 8) | usize::from(slice[3]),
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_status_distinguishes_non_pe_and_invalid_pe() {
        assert_eq!(inspect_pe(b"not a PE", "test").1, None);

        let mut malformed_pe = vec![0; 64];
        malformed_pe[..2].copy_from_slice(b"MZ");
        assert_eq!(
            inspect_pe(&malformed_pe, "test").1,
            Some(AuthenticodeDigest::Unavailable)
        );
    }

    // Synthetic PE32 with one padded data section and no real signer.
    const TEST_PE: &[u8] = include_bytes!("../../tests/fixtures/pe-digest.bin");

    #[test]
    fn digest_tracks_section_content_but_excludes_pe_checksum() {
        for fixture in [
            include_bytes!("../../tests/fixtures/pe-sha1.bin").as_slice(),
            TEST_PE,
            include_bytes!("../../tests/fixtures/pe-sha384.bin"),
            include_bytes!("../../tests/fixtures/pe-sha512.bin"),
        ] {
            let mut pe = fixture.to_vec();
            pe[216] ^= 1; // OptionalHeader.CheckSum
            assert_eq!(inspect_pe(&pe, "test").1, Some(AuthenticodeDigest::Match));
            pe[512] ^= 1;
            assert_eq!(
                inspect_pe(&pe, "test").1,
                Some(AuthenticodeDigest::Mismatch)
            );
        }
    }

    #[test]
    fn rejects_malformed_win_certificate_lengths_without_panicking() {
        let mut pe = TEST_PE.to_vec();
        for length in [0u32, 7, 1024, u32::MAX] {
            pe[1024..1028].copy_from_slice(&length.to_le_bytes());
            assert_eq!(
                inspect_pe(&pe, "test").1,
                Some(AuthenticodeDigest::Unavailable)
            );
        }
    }

    #[test]
    fn only_identical_certificates_are_deduplicated() -> Result<(), Box<dyn std::error::Error>> {
        let (_, leaf) =
            X509Certificate::from_der(include_bytes!("../../tests/fixtures/chain.der"))?;
        let mut blob = leaf.as_raw().repeat(3);
        let last = blob.last_mut().ok_or("empty certificate")?;
        *last ^= 1;
        assert_eq!(extract_certs_from_pkcs7(&blob, "test").len(), 2);
        Ok(())
    }
}
