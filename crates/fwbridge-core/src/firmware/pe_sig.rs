use x509_parser::prelude::{FromDer, X509Certificate};

use super::certificate::summarize_certificates;
use crate::model::CertSummary;

const MAX_EMBEDDED_CERTIFICATES: usize = 64;

/// Extracts X.509 certificate summaries from a PE file's `WIN_CERTIFICATE` Authenticode table.
#[must_use]
pub fn extract_pe_certs(pe_bytes: &[u8], source_label: &str) -> Vec<CertSummary> {
    let mut certs = Vec::new();
    for pkcs7 in find_pe_authenticode_blobs(pe_bytes) {
        collect_certificates(pkcs7, &mut certs);
    }
    summarize_certificates(&certs, source_label)
}

fn find_pe_authenticode_blobs(data: &[u8]) -> Vec<&[u8]> {
    let mut blobs = Vec::new();
    if data.len() < 0x40 || !data.starts_with(b"MZ") {
        return blobs;
    }
    let pe_off = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
    let Some(opt_off) = pe_off.checked_add(24) else {
        return blobs;
    };
    if opt_off.checked_add(2).is_none_or(|e| e > data.len())
        || &data[pe_off..opt_off - 20] != b"PE\0\0"
    {
        return blobs;
    }
    let magic = u16::from_le_bytes([data[opt_off], data[opt_off + 1]]);
    let sec_dir_off = match magic {
        0x010b => opt_off.saturating_add(128), // PE32
        0x020b => opt_off.saturating_add(144), // PE32+
        _ => return blobs,
    };
    if sec_dir_off.checked_add(8).is_none_or(|e| e > data.len()) {
        return blobs;
    }
    let table_off = u32::from_le_bytes([
        data[sec_dir_off],
        data[sec_dir_off + 1],
        data[sec_dir_off + 2],
        data[sec_dir_off + 3],
    ]) as usize;
    let table_len = u32::from_le_bytes([
        data[sec_dir_off + 4],
        data[sec_dir_off + 5],
        data[sec_dir_off + 6],
        data[sec_dir_off + 7],
    ]) as usize;

    let Some(table_end) = table_off.checked_add(table_len) else {
        return blobs;
    };
    if table_off == 0 || table_len < 8 || table_end > data.len() {
        return blobs;
    }

    // Walk 8-byte-aligned WIN_CERTIFICATE entries: dwLength(u32), wRevision(u16), wCertificateType(u16).
    let mut cur = table_off;
    while let Some(hdr_end) = cur.checked_add(8)
        && hdr_end <= table_end
    {
        let dw_len =
            u32::from_le_bytes([data[cur], data[cur + 1], data[cur + 2], data[cur + 3]]) as usize;
        let cert_type = u16::from_le_bytes([data[cur + 6], data[cur + 7]]);
        if dw_len < 8 {
            break;
        }
        let Some(rec_end) = cur.checked_add(dw_len) else {
            break;
        };
        if rec_end > table_end {
            break;
        }
        if cert_type == 0x0002 {
            blobs.push(&data[hdr_end..rec_end]);
        }
        let aligned = (dw_len + 7) & !7;
        let Some(next) = cur.checked_add(aligned) else {
            break;
        };
        if next <= cur {
            break;
        }
        cur = next;
    }

    blobs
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
