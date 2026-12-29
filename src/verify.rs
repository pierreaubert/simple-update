use crate::{PlatformPackage, SbomFormat, SbomInfo, UpdateError};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

/// Trusted Ed25519 public keys indexed by `public_key_id` (enabling key rotation).
#[derive(Debug, Clone, Default)]
pub struct TrustedKeySet {
    keys: BTreeMap<String, VerifyingKey>,
}

impl TrustedKeySet {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a hex-encoded 32-byte Ed25519 public key.
    pub fn add_hex_key(
        &mut self,
        key_id: impl Into<String>,
        hex_bytes: &str,
    ) -> Result<(), UpdateError> {
        let id = key_id.into();
        let decoded = hex::decode(hex_bytes.trim()).map_err(|e| UpdateError::InvalidPublicKey {
            id: id.clone(),
            message: e.to_string(),
        })?;
        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| UpdateError::InvalidPublicKey {
                id: id.clone(),
                message: "expected 32-byte Ed25519 public key".to_string(),
            })?;
        let key = VerifyingKey::from_bytes(&arr).map_err(|e| UpdateError::InvalidPublicKey {
            id: id.clone(),
            message: e.to_string(),
        })?;
        self.keys.insert(id, key);
        Ok(())
    }

    #[must_use]
    pub fn get(&self, key_id: &str) -> Option<&VerifyingKey> {
        self.keys.get(key_id)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Proof-carrying wrapper produced only after ALL package and SBOM checks succeed.
#[derive(Debug, Clone)]
pub struct VerifiedArtifact {
    pub package_sha256: String,
    pub sbom_sha256: String,
    pub key_id: String,
    pub package_bytes: Vec<u8>,
    pub sbom_bytes: Vec<u8>,
}

/// Compute lowercase hexadecimal SHA-256 digest of `bytes`.
#[must_use]
pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Generate a new Ed25519 signing keypair `(private_hex, public_hex)` for releases.
#[must_use]
pub fn generate_signing_keypair() -> (String, String) {
    let signing = SigningKey::generate(&mut OsRng);
    let verifying = signing.verifying_key();
    (hex::encode(signing.to_bytes()), hex::encode(verifying.to_bytes()))
}

/// Sign raw SBOM bytes with a hex-encoded 32-byte Ed25519 private key.
/// Returns the base64-encoded detached signature.
pub fn sign_sbom_bytes(sbom_bytes: &[u8], private_key_hex: &str) -> Result<String, UpdateError> {
    let decoded = hex::decode(private_key_hex.trim()).map_err(|e| UpdateError::InvalidPublicKey {
        id: "signing-key".to_string(),
        message: e.to_string(),
    })?;
    let arr: [u8; 32] = decoded
        .try_into()
        .map_err(|_| UpdateError::InvalidPublicKey {
            id: "signing-key".to_string(),
            message: "expected 32-byte Ed25519 private key".to_string(),
        })?;
    let key = SigningKey::from_bytes(&arr);
    let sig = key.sign(sbom_bytes);
    Ok(BASE64.encode(sig.to_bytes()))
}

fn validate_hex_sha256(value: &str) -> Result<String, UpdateError> {
    let lower = value.trim().to_ascii_lowercase();
    if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UpdateError::InvalidDigest(value.to_string()));
    }
    Ok(lower)
}

/// Fail-closed verification pipeline executed before installing any update package:
/// 1. Validates package size (if specified) and SHA-256 against manifest.
/// 2. Validates SBOM SHA-256 against manifest.
/// 3. Verifies detached Ed25519 signature over the exact SBOM bytes against `trusted_keys`.
/// 4. Parses the SBOM as SPDX or CycloneDX JSON and confirms it references the package SHA-256.
pub fn verify_sbom_and_package(
    package_meta: &PlatformPackage,
    package_bytes: &[u8],
    sbom_bytes: &[u8],
    trusted_keys: &TrustedKeySet,
) -> Result<VerifiedArtifact, UpdateError> {
    // 1. Package size and SHA-256.
    if let Some(expected_size) = package_meta.size_bytes {
        let actual_size = package_bytes.len() as u64;
        if actual_size != expected_size {
            return Err(UpdateError::PackageSizeMismatch {
                expected: expected_size,
                actual: actual_size,
            });
        }
    }
    let expected_pkg_sha = validate_hex_sha256(&package_meta.sha256)?;
    let actual_pkg_sha = compute_sha256_hex(package_bytes);
    if actual_pkg_sha != expected_pkg_sha {
        return Err(UpdateError::PackageDigestMismatch {
            expected: expected_pkg_sha,
            actual: actual_pkg_sha,
        });
    }

    // 2. SBOM SHA-256.
    let sbom: &SbomInfo = &package_meta.sbom;
    let expected_sbom_sha = validate_hex_sha256(&sbom.sha256)?;
    let actual_sbom_sha = compute_sha256_hex(sbom_bytes);
    if actual_sbom_sha != expected_sbom_sha {
        return Err(UpdateError::SbomDigestMismatch {
            expected: expected_sbom_sha,
            actual: actual_sbom_sha,
        });
    }

    // 3. Detached Ed25519 signature verification against trusted key set.
    let verifying_key = trusted_keys
        .get(&sbom.public_key_id)
        .ok_or_else(|| UpdateError::UntrustedKey(sbom.public_key_id.clone()))?;
    let sig_bytes = BASE64
        .decode(sbom.signature.trim())
        .map_err(|e| UpdateError::InvalidSignatureEncoding(e.to_string()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| UpdateError::InvalidSignatureEncoding("expected 64-byte signature".into()))?;
    let signature = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify(sbom_bytes, &signature)
        .map_err(|_| UpdateError::InvalidSignature {
            key_id: sbom.public_key_id.clone(),
        })?;

    // 4. Parse SBOM JSON format and ensure it binds to this exact package digest.
    let doc: serde_json::Value = serde_json::from_slice(sbom_bytes).map_err(|e| {
        UpdateError::InvalidSbomFormat {
            format: format!("{:?}", sbom.format),
            message: e.to_string(),
        }
    })?;
    validate_sbom_shape(sbom.format, &doc)?;
    if !sbom_references_digest(sbom.format, &doc, &expected_pkg_sha) {
        return Err(UpdateError::SbomMissingPackageDigest(expected_pkg_sha));
    }

    Ok(VerifiedArtifact {
        package_sha256: actual_pkg_sha,
        sbom_sha256: actual_sbom_sha,
        key_id: sbom.public_key_id.clone(),
        package_bytes: package_bytes.to_vec(),
        sbom_bytes: sbom_bytes.to_vec(),
    })
}

fn validate_sbom_shape(format: SbomFormat, doc: &serde_json::Value) -> Result<(), UpdateError> {
    let ok = match format {
        SbomFormat::SpdxJson => doc.get("spdxVersion").is_some() && doc.get("packages").is_some(),
        SbomFormat::CycloneDxJson => {
            doc.get("bomFormat").and_then(|v| v.as_str()) == Some("CycloneDX")
                && doc.get("components").is_some()
        }
    };
    if !ok {
        return Err(UpdateError::InvalidSbomFormat {
            format: format!("{format:?}"),
            message: "missing required top-level SPDX/CycloneDX fields".to_string(),
        });
    }
    Ok(())
}

/// Returns true if the parsed SPDX or CycloneDX document records `sha256_hex`
/// as a SHA-256 checksum/hash on at least one package or component.
#[must_use]
pub fn sbom_references_digest(
    format: SbomFormat,
    doc: &serde_json::Value,
    sha256_hex: &str,
) -> bool {
    let needle = sha256_hex.to_ascii_lowercase();
    match format {
        SbomFormat::SpdxJson => doc
            .get("packages")
            .and_then(|v| v.as_array())
            .is_some_and(|packages| {
                packages.iter().any(|pkg| {
                    pkg.get("checksums")
                        .and_then(|v| v.as_array())
                        .is_some_and(|checksums| {
                            checksums.iter().any(|cs| {
                                let alg_ok = cs
                                    .get("algorithm")
                                    .and_then(|v| v.as_str())
                                    .is_some_and(|a| a.eq_ignore_ascii_case("SHA256"));
                                let val_ok = cs
                                    .get("checksumValue")
                                    .and_then(|v| v.as_str())
                                    .is_some_and(|v| v.eq_ignore_ascii_case(&needle));
                                alg_ok && val_ok
                            })
                        })
                })
            }),
        SbomFormat::CycloneDxJson => doc
            .get("components")
            .and_then(|v| v.as_array())
            .is_some_and(|components| {
                components.iter().any(|comp| {
                    comp.get("hashes")
                        .and_then(|v| v.as_array())
                        .is_some_and(|hashes| {
                            hashes.iter().any(|h| {
                                let alg_ok = h
                                    .get("alg")
                                    .and_then(|v| v.as_str())
                                    .is_some_and(|a| a.eq_ignore_ascii_case("SHA-256"));
                                let val_ok = h
                                    .get("content")
                                    .and_then(|v| v.as_str())
                                    .is_some_and(|v| v.eq_ignore_ascii_case(&needle));
                                alg_ok && val_ok
                            })
                        })
                })
            }),
    }
}

/// Write a verified package and its verified SBOM atomically into `out_dir`.
pub fn write_verified_package(
    artifact: &VerifiedArtifact,
    out_dir: &Path,
    filename: &str,
) -> Result<(std::path::PathBuf, std::path::PathBuf), UpdateError> {
    std::fs::create_dir_all(out_dir)?;
    let pkg_path = out_dir.join(filename);
    let sbom_path = out_dir.join(format!("{filename}.sbom.json"));
    let tmp_pkg = out_dir.join(format!(".{filename}.part"));
    let tmp_sbom = out_dir.join(format!(".{filename}.sbom.part"));
    std::fs::write(&tmp_pkg, &artifact.package_bytes)?;
    std::fs::write(&tmp_sbom, &artifact.sbom_bytes)?;
    std::fs::rename(&tmp_pkg, &pkg_path)?;
    std::fs::rename(&tmp_sbom, &sbom_path)?;
    Ok((pkg_path, sbom_path))
}
