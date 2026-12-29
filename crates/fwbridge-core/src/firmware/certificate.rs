use std::collections::VecDeque;
use std::fs;

use x509_parser::pem::Pem;
use x509_parser::prelude::X509Certificate;

use crate::model::{CertSummary, CertificateVerification, CertificateVerificationStatus as Status};

const TRUST_STORE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
];
const MAX_CHAIN_DEPTH: usize = 16;

pub(super) fn summarize_certificates(
    certs: &[X509Certificate<'_>],
    source: &str,
) -> Vec<CertSummary> {
    if certs.is_empty() {
        return Vec::new();
    }
    let mut failures = Vec::new();
    for &path in TRUST_STORE_PATHS {
        let data = match fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                failures.push(format!("{path}: {error}"));
                continue;
            }
        };
        let bundle: Vec<_> = Pem::iter_from_buffer(&data)
            .filter_map(Result::ok)
            .filter(|pem| pem.label == "CERTIFICATE")
            .collect();
        let roots: Vec<_> = bundle
            .iter()
            .filter_map(|pem| pem.parse_x509().ok())
            .collect();
        if !roots.is_empty() {
            let verifier = CertificateVerifier {
                certs,
                roots: &roots,
                path,
            };
            return certs
                .iter()
                .enumerate()
                .map(|(i, cert)| summary(cert, source, verifier.verify(i)))
                .collect();
        }
        failures.push(format!("{path}: no parseable certificates"));
    }

    let reason = format!(
        "system X.509 trust store unavailable ({})",
        failures.join("; ")
    );
    certs
        .iter()
        .map(|cert| {
            summary(
                cert,
                source,
                CertificateVerification {
                    status: Status::Unavailable,
                    reason: reason.clone(),
                    chain: vec![cert.subject().to_string()],
                    trust_store: None,
                },
            )
        })
        .collect()
}

fn summary(
    cert: &X509Certificate<'_>,
    source: &str,
    verification: CertificateVerification,
) -> CertSummary {
    CertSummary {
        source: source.to_owned(),
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: cert.validity().not_before.to_string(),
        not_after: cert.validity().not_after.to_string(),
        verification: Some(verification),
    }
}

struct CertificateVerifier<'a> {
    certs: &'a [X509Certificate<'a>],
    roots: &'a [X509Certificate<'a>],
    path: &'a str,
}

impl CertificateVerifier<'_> {
    fn verify(&self, index: usize) -> CertificateVerification {
        if let Some(chain) = self.trusted_chain(index) {
            return chain;
        }

        let cert = &self.certs[index];
        let (status, reason) = if !cert.validity().is_valid() {
            (
                Status::Invalid,
                "certificate is outside its validity period and no trusted chain was found",
            )
        } else if self
            .certs
            .iter()
            .enumerate()
            .any(|(i, parent)| i != index && cert.issuer().as_raw() == parent.subject().as_raw())
        {
            (
                Status::Invalid,
                "issuer certificates were found, but their signatures or trust constraints failed",
            )
        } else if cert.subject().as_raw() == cert.issuer().as_raw()
            && cert.verify_signature(None).is_ok()
        {
            (
                Status::ValidUntrusted,
                "self-signed certificate is not present in the system trust store",
            )
        } else {
            (
                Status::ValidUntrusted,
                "issuer is absent from the embedded chain and system trust store",
            )
        };
        CertificateVerification {
            status,
            reason: reason.to_owned(),
            chain: vec![cert.subject().to_string()],
            trust_store: Some(self.path.to_owned()),
        }
    }

    fn trusted_chain(&self, index: usize) -> Option<CertificateVerification> {
        // Breadth-first traversal visits each issuer once, even with cross-signed CAs.
        let mut seen = vec![false; self.certs.len()];
        seen[index] = true;
        let mut pending = VecDeque::from([vec![index]]);
        while let Some(path) = pending.pop_front() {
            let current = &self.certs[*path.last()?];
            if self
                .roots
                .iter()
                .any(|root| current.as_raw() == root.as_raw())
            {
                return Some(self.trusted(&path, None));
            }
            if let Some(root) = self.roots.iter().find(|root| signed_by(current, root)) {
                return Some(self.trusted(&path, Some(root)));
            }
            if path.len() >= MAX_CHAIN_DEPTH {
                continue;
            }
            for (i, issuer) in self.certs.iter().enumerate() {
                if !seen[i] && issuer.is_ca() && signed_by(current, issuer) {
                    seen[i] = true;
                    let mut next = path.clone();
                    next.push(i);
                    pending.push_back(next);
                }
            }
        }
        None
    }

    fn trusted(
        &self,
        path: &[usize],
        root: Option<&X509Certificate<'_>>,
    ) -> CertificateVerification {
        let mut chain: Vec<_> = path
            .iter()
            .map(|&i| self.certs[i].subject().to_string())
            .collect();
        if let Some(root) = root {
            chain.push(root.subject().to_string());
        }
        let (status, reason) = if path.iter().all(|&i| self.certs[i].validity().is_valid())
            && root.is_none_or(|cert| cert.validity().is_valid())
        {
            (
                Status::Trusted,
                "certificate chain verifies to a system trust anchor",
            )
        } else {
            (
                Status::Expired,
                "certificate chain verifies to a system trust anchor, but a certificate is outside its current validity period; Authenticode timestamp was not evaluated",
            )
        };
        CertificateVerification {
            status,
            reason: reason.to_owned(),
            chain,
            trust_store: Some(self.path.to_owned()),
        }
    }
}

fn signed_by(cert: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> bool {
    cert.issuer().as_raw() == issuer.subject().as_raw()
        && cert.verify_signature(Some(issuer.public_key())).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::prelude::FromDer;

    // Concatenated DER certificates in leaf, intermediate, root order.
    const CHAIN: &[u8] = include_bytes!("../../tests/fixtures/chain.der");

    fn verify_leaf(bytes: &[u8]) -> Result<CertificateVerification, Box<dyn std::error::Error>> {
        let (rest, leaf) = X509Certificate::from_der(bytes)?;
        let (rest, intermediate) = X509Certificate::from_der(rest)?;
        let (_, root) = X509Certificate::from_der(rest)?;
        Ok(CertificateVerifier {
            certs: &[leaf, intermediate],
            roots: &[root],
            path: "test",
        }
        .verify(0))
    }

    #[test]
    fn follows_embedded_issuer_to_root() -> Result<(), Box<dyn std::error::Error>> {
        let result = verify_leaf(CHAIN)?;
        assert_eq!(result.status, Status::Trusted);
        assert_eq!(result.chain, ["CN=Leaf", "CN=Issuer", "CN=Root"]);
        Ok(())
    }

    #[test]
    fn modified_anchor_is_not_trusted() -> Result<(), Box<dyn std::error::Error>> {
        let (_, leaf) = X509Certificate::from_der(CHAIN)?;
        let mut modified_der = leaf.as_raw().to_vec();
        let last = modified_der.len() - 1;
        modified_der[last] ^= 1;
        let (_, modified_anchor) = X509Certificate::from_der(&modified_der)?;
        let verifier = CertificateVerifier {
            certs: &[leaf],
            roots: &[modified_anchor],
            path: "test",
        };
        assert_eq!(verifier.verify(0).status, Status::ValidUntrusted);
        Ok(())
    }

    #[test]
    fn trust_anchor_requires_exact_der() -> Result<(), Box<dyn std::error::Error>> {
        let (rest, _) = X509Certificate::from_der(CHAIN)?;
        let (rest, _) = X509Certificate::from_der(rest)?;
        let (_, root) = X509Certificate::from_der(rest)?;
        let roots = [root];
        let verifier = CertificateVerifier {
            certs: &roots,
            roots: &roots,
            path: "test",
        };
        assert_eq!(verifier.verify(0).status, Status::Trusted);
        Ok(())
    }

    #[test]
    fn rejects_modified_der_with_same_identity() -> Result<(), Box<dyn std::error::Error>> {
        let (rest, _) = X509Certificate::from_der(CHAIN)?;
        let (rest, _) = X509Certificate::from_der(rest)?;
        let (_, root) = X509Certificate::from_der(rest)?;
        let mut modified = root.as_raw().to_vec();
        let last = modified.len() - 1;
        modified[last] ^= 1;
        let (_, modified_root) = X509Certificate::from_der(&modified)?;
        let verifier = CertificateVerifier {
            certs: &[modified_root],
            roots: &[root],
            path: "test",
        };
        assert_eq!(verifier.verify(0).status, Status::ValidUntrusted);
        Ok(())
    }

    #[test]
    fn rejects_invalid_leaf_signature() -> Result<(), Box<dyn std::error::Error>> {
        let mut bytes = CHAIN.to_vec();
        let (_, leaf) = X509Certificate::from_der(&bytes)?;
        let last = leaf.as_raw().len() - 1;
        bytes[last] ^= 1;
        assert_eq!(verify_leaf(&bytes)?.status, Status::Invalid);
        Ok(())
    }
}
