//! Reusable update checker and SBOM-verified package verifier/stager.
//!
//! Designed for `sotf`, `sotf-systemwide`, `spinorama`, and `sonium`.
//!
//! Core guarantees:
//! - Supports a centralized `updates.json` manifest (for example
//!   `https://www.spinorama.org/updates.json`) with optional fallback to
//!   GitHub Releases API (`https://api.github.com/repos/{owner}/{repo}/releases/latest`).
//! - Fails closed on install: a package is rejected unless:
//!   1. Its SHA-256 matches the manifest digest.
//!   2. Its SBOM SHA-256 matches the manifest digest.
//!   3. Its detached Ed25519 signature verifies against a trusted public key.
//!   4. The parsed SBOM (SPDX or CycloneDX JSON) references the exact package SHA-256.

pub mod error;
#[cfg(feature = "http")]
pub mod http;
pub mod manifest;
pub mod verify;

pub use error::UpdateError;
#[cfg(feature = "http")]
pub use http::{check_for_update, download_and_verify, fetch_github_latest, fetch_manifest};
pub use manifest::{
    AppUpdateEntry, DEFAULT_MANIFEST_URL, MANIFEST_SCHEMA_JSON, PlatformPackage, ReleaseChannel,
    SbomFormat, SbomInfo, UpdateAvailability, UpdateCheckConfig, UpdateManifest, UpdateSource,
    check_manifest_for_update, current_platform_key, parse_semver,
};
pub use verify::{
    TrustedKeySet, VerifiedArtifact, compute_sha256_hex, generate_signing_keypair,
    sbom_references_digest, sign_sbom_bytes, verify_sbom_and_package, write_verified_package,
};
