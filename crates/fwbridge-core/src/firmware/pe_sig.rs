use std::fs;

use x509_parser::pem::Pem;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::model::{CertSummary, CertificateVerification, CertificateVerificationStatus};

const TRUST_STORE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
];
const MAX_EMBEDDED_CERTIFICATES: usize = 64;
const MAX_CHAIN_DEPTH: usize = 16;

#[derive(Debug, Clone)]
struct ParsedCert {
    der: Vec<u8>,
    summary: CertSummary,
}

#[derive(Debug)]
struct TrustStore {
    path: String,
    roots: Vec<Vec<u8>>,
}

/// Extracts X.509 certificate summaries from a PE file's `WIN_CERTIFICATE` Authenticode table.
#[must_use]
pub fn extract_pe_certs(pe_bytes: &[u8], source_label: &str) -> Vec<CertSummary> {
    let mut certs = Vec::new();
    for pkcs7 in find_pe_authenticode_blobs(pe_bytes) {
        certs.extend(extract_cert_records_from_pkcs7(pkcs7, source_label));
    }
    annotate_certificates(&mut certs);
    certs.into_iter().map(|cert| cert.summary).collect()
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
    let mut certs = extract_cert_records_from_pkcs7(blob, source_label);
    annotate_certificates(&mut certs);
    certs.into_iter().map(|cert| cert.summary).collect()
}

fn extract_cert_records_from_pkcs7(blob: &[u8], source_label: &str) -> Vec<ParsedCert> {
    let mut certs = Vec::new();
    let mut seen = Vec::new();
    let mut idx = 0usize;

    while idx + 4 <= blob.len() {
        if blob[idx] == 0x30
            && let Some((hdr_len, body_len)) = parse_der_long_len(&blob[idx + 1..])
        {
            let total_len = 1usize.saturating_add(hdr_len).saturating_add(body_len);
            if total_len > 64 && idx.checked_add(total_len).is_some_and(|e| e <= blob.len()) {
                let candidate = &blob[idx..idx + total_len];
                if let Ok((_, cert)) = X509Certificate::from_der(candidate) {
                    let key = (
                        cert.subject().to_string(),
                        cert.issuer().to_string(),
                        cert.validity().not_before.to_string(),
                    );
                    if !seen.contains(&key) && certs.len() < MAX_EMBEDDED_CERTIFICATES {
                        seen.push(key);
                        certs.push(ParsedCert {
                            der: candidate.to_vec(),
                            summary: CertSummary {
                                source: source_label.to_owned(),
                                subject: cert.subject().to_string(),
                                issuer: cert.issuer().to_string(),
                                not_before: cert.validity().not_before.to_string(),
                                not_after: cert.validity().not_after.to_string(),
                                verification: None,
                            },
                        });
                    }
                    idx += total_len;
                    continue;
                }
            }
        }
        idx += 1;
    }

    certs
}

fn annotate_certificates(certs: &mut [ParsedCert]) {
    let trust_store = match load_trust_store() {
        Ok(store) => store,
        Err(reason) => {
            for cert in certs {
                cert.summary.verification = Some(CertificateVerification {
                    status: CertificateVerificationStatus::Unavailable,
                    reason: reason.clone(),
                    chain: vec![cert.summary.subject.clone()],
                    trust_store: None,
                });
            }
            return;
        }
    };

    for index in 0..certs.len() {
        certs[index].summary.verification = Some(verify_certificate_path(
            index,
            certs,
            &trust_store,
            &mut Vec::new(),
        ));
    }
}

fn load_trust_store() -> Result<TrustStore, String> {
    let mut failures = Vec::new();
    for path in TRUST_STORE_PATHS {
        let data = match fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                failures.push(format!("{path}: {error}"));
                continue;
            }
        };

        let roots: Vec<Vec<u8>> = Pem::iter_from_buffer(&data)
            .filter_map(Result::ok)
            .filter(|pem| pem.label == "CERTIFICATE")
            .map(|pem| pem.contents)
            .filter(|der| X509Certificate::from_der(der).is_ok())
            .collect();
        if !roots.is_empty() {
            return Ok(TrustStore {
                path: (*path).to_owned(),
                roots,
            });
        }
        failures.push(format!("{path}: no parseable certificates"));
    }

    Err(format!(
        "system X.509 trust store unavailable ({})",
        failures.join("; ")
    ))
}

fn verify_certificate_path(
    index: usize,
    certs: &[ParsedCert],
    trust_store: &TrustStore,
    visiting: &mut Vec<usize>,
) -> CertificateVerification {
    let trust_store_path = Some(trust_store.path.clone());
    if visiting.len() >= MAX_CHAIN_DEPTH {
        return verification(
            CertificateVerificationStatus::Invalid,
            format!("certificate chain exceeds {MAX_CHAIN_DEPTH} certificates"),
            Vec::new(),
            trust_store_path,
        );
    }
    if visiting.contains(&index) {
        return verification(
            CertificateVerificationStatus::Invalid,
            "certificate chain contains a cycle",
            Vec::new(),
            trust_store_path,
        );
    }
    visiting.push(index);

    let current = match X509Certificate::from_der(&certs[index].der) {
        Ok((_, current)) => current,
        Err(error) => {
            visiting.pop();
            return verification(
                CertificateVerificationStatus::Invalid,
                format!("certificate DER is invalid: {error}"),
                vec![certs[index].summary.subject.clone()],
                trust_store_path,
            );
        }
    };
    let current_subject = current.subject().to_string();
    let current_valid = current.validity().is_valid();

    if find_matching_root(&current, &trust_store.roots) {
        visiting.pop();
        let (status, reason) = trusted_status(current_valid, false);
        return verification(status, reason, vec![current_subject], trust_store_path);
    }

    if let Some(root_subject) = find_issuer_root(&current, &trust_store.roots) {
        visiting.pop();
        let (status, reason) = trusted_status(current_valid, false);
        return verification(
            status,
            reason,
            vec![current_subject, root_subject],
            trust_store_path,
        );
    }

    let (issuer_found, chain) = find_embedded_issuer(index, &current, certs, trust_store, visiting);
    if let Some((mut chain, parent_expired)) = chain {
        visiting.pop();
        chain.insert(0, current_subject);
        let (status, reason) = trusted_status(current_valid, parent_expired);
        return verification(status, reason, chain, trust_store_path);
    }

    visiting.pop();
    let status = if issuer_found || !current_valid {
        CertificateVerificationStatus::Invalid
    } else {
        CertificateVerificationStatus::ValidUntrusted
    };
    let reason = if !current_valid {
        "certificate is outside its validity period and no trusted chain was found"
    } else if issuer_found {
        "issuer certificates were found, but their signatures or trust constraints failed"
    } else if current.subject().as_raw() == current.issuer().as_raw()
        && current.verify_signature(None).is_ok()
    {
        "self-signed certificate is not present in the system trust store"
    } else {
        "issuer is absent from the embedded chain and system trust store"
    };
    verification(status, reason, vec![current_subject], trust_store_path)
}

fn trusted_status(
    current_valid: bool,
    parent_expired: bool,
) -> (CertificateVerificationStatus, &'static str) {
    if current_valid && !parent_expired {
        (
            CertificateVerificationStatus::Trusted,
            "certificate chain verifies to a system trust anchor",
        )
    } else {
        (
            CertificateVerificationStatus::Expired,
            "certificate chain verifies to a system trust anchor, but a certificate is outside its current validity period; Authenticode timestamp was not evaluated",
        )
    }
}

fn find_matching_root(current: &X509Certificate<'_>, roots: &[Vec<u8>]) -> bool {
    roots.iter().any(|root_der| {
        X509Certificate::from_der(root_der)
            .is_ok_and(|(_, root)| same_certificate_identity(current, &root))
    })
}

fn find_issuer_root(current: &X509Certificate<'_>, roots: &[Vec<u8>]) -> Option<String> {
    roots.iter().find_map(|root_der| {
        let Ok((_, root)) = X509Certificate::from_der(root_der) else {
            return None;
        };
        (current.issuer().as_raw() == root.subject().as_raw()
            && current.verify_signature(Some(root.public_key())).is_ok())
        .then(|| root.subject().to_string())
    })
}

fn find_embedded_issuer(
    index: usize,
    current: &X509Certificate<'_>,
    certs: &[ParsedCert],
    trust_store: &TrustStore,
    visiting: &mut Vec<usize>,
) -> (bool, Option<(Vec<String>, bool)>) {
    let mut issuer_found = false;
    for (parent_index, parent) in certs.iter().enumerate() {
        if parent_index == index {
            continue;
        }
        let Ok((_, parent_cert)) = X509Certificate::from_der(&parent.der) else {
            continue;
        };
        if current.issuer().as_raw() != parent_cert.subject().as_raw() {
            continue;
        }
        issuer_found = true;
        if current
            .verify_signature(Some(parent_cert.public_key()))
            .is_err()
            || !is_ca(&parent_cert)
        {
            continue;
        }
        let parent_result = verify_certificate_path(parent_index, certs, trust_store, visiting);
        if matches!(
            parent_result.status,
            CertificateVerificationStatus::Trusted | CertificateVerificationStatus::Expired
        ) {
            return (
                issuer_found,
                Some((
                    parent_result.chain,
                    parent_result.status == CertificateVerificationStatus::Expired,
                )),
            );
        }
    }
    (issuer_found, None)
}

fn is_ca(cert: &X509Certificate<'_>) -> bool {
    cert.basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|constraints| constraints.value.ca)
}

fn same_certificate_identity(left: &X509Certificate<'_>, right: &X509Certificate<'_>) -> bool {
    left.subject().as_raw() == right.subject().as_raw()
        && left.public_key().raw == right.public_key().raw
}

fn verification(
    status: CertificateVerificationStatus,
    reason: impl Into<String>,
    chain: Vec<String>,
    trust_store: Option<String>,
) -> CertificateVerification {
    CertificateVerification {
        status,
        reason: reason.into(),
        chain,
        trust_store,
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
