use thiserror::Error;

/// Errors returned by `simple-update`.
#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("invalid manifest schema version {found}; expected {expected}")]
    UnsupportedSchemaVersion { expected: u32, found: u32 },

    #[error("application '{0}' not found in update manifest")]
    AppNotFound(String),

    #[error("no package published for app '{app}' on platform '{platform}'")]
    PlatformNotFound { app: String, platform: String },

    #[error("invalid semantic version '{value}': {source}")]
    InvalidVersion {
        value: String,
        #[source]
        source: semver::Error,
    },

    #[error("invalid JSON payload: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP request failed for {url}: {message}")]
    Http { url: String, message: String },

    #[error("invalid SHA-256 digest '{0}'")]
    InvalidDigest(String),

    #[error("package SHA-256 mismatch: expected {expected}, got {actual}")]
    PackageDigestMismatch { expected: String, actual: String },

    #[error("SBOM SHA-256 mismatch: expected {expected}, got {actual}")]
    SbomDigestMismatch { expected: String, actual: String },

    #[error("SBOM payload is missing (neither inline content nor URL provided)")]
    MissingSbomPayload,

    #[error("untrusted SBOM signing key id '{0}'")]
    UntrustedKey(String),

    #[error("invalid public key '{id}': {message}")]
    InvalidPublicKey { id: String, message: String },

    #[error("invalid Ed25519 signature encoding: {0}")]
    InvalidSignatureEncoding(String),

    #[error("SBOM Ed25519 signature verification failed for key '{key_id}'")]
    InvalidSignature { key_id: String },

    #[error("SBOM document does not reference expected package SHA-256 '{0}'")]
    SbomMissingPackageDigest(String),

    #[error("SBOM is not valid {format:?} JSON: {message}")]
    InvalidSbomFormat { format: String, message: String },

    #[error("downloaded package size mismatch: expected {expected} bytes, got {actual}")]
    PackageSizeMismatch { expected: u64, actual: u64 },
}
