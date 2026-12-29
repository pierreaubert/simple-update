use crate::UpdateError;
use semver::Version;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Default centralized update configuration URL shared across Spinorama projects.
pub const DEFAULT_MANIFEST_URL: &str = "https://www.spinorama.org/updates.json";

/// Embedded JSON Schema (Draft 2020-12) describing `updates.json`.
pub const MANIFEST_SCHEMA_JSON: &str = include_str!("../schema/updates.schema.json");

/// Top-level `updates.json` manifest schema (version 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_at: Option<String>,
    #[serde(default)]
    pub default_source: UpdateSource,
    pub apps: BTreeMap<String, AppUpdateEntry>,
}

impl UpdateManifest {
    /// Parse and validate `updates.json` bytes.
    pub fn from_json_str(raw: &str) -> Result<Self, UpdateError> {
        let manifest: Self = serde_json::from_str(raw)?;
        if manifest.schema_version != 1 {
            return Err(UpdateError::UnsupportedSchemaVersion {
                expected: 1,
                found: manifest.schema_version,
            });
        }
        Ok(manifest)
    }
}

/// Source preference for checking/downloading updates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateSource {
    #[default]
    Manifest,
    Github,
}

/// Release maturity channel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReleaseChannel {
    #[default]
    Stable,
    Beta,
    Alpha,
}

/// Metadata for a single application inside `updates.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUpdateEntry {
    pub latest_version: String,
    #[serde(default)]
    pub channel: ReleaseChannel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_supported_version: Option<String>,
    #[serde(default)]
    pub platforms: BTreeMap<String, PlatformPackage>,
}

/// Platform-specific downloadable artifact and its signed SBOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformPackage {
    pub url: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    pub sbom: SbomInfo,
}

/// Supported SBOM document formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SbomFormat {
    #[serde(rename = "spdx-json")]
    SpdxJson,
    #[serde(rename = "cyclonedx-json")]
    CycloneDxJson,
}

/// Signed Software Bill of Materials metadata attached to a package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomInfo {
    pub format: SbomFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline: Option<String>,
    pub sha256: String,
    /// Base64-encoded detached Ed25519 signature over the exact SBOM bytes.
    pub signature: String,
    pub public_key_id: String,
}

/// Configuration passed by an application when checking for updates.
#[derive(Debug, Clone)]
pub struct UpdateCheckConfig {
    pub app_id: String,
    pub current_version: String,
    pub platform: String,
    pub manifest_url: String,
    pub github_repo: Option<String>,
    pub source: UpdateSource,
    pub skipped_version: Option<String>,
    pub timeout_secs: u64,
}

impl UpdateCheckConfig {
    #[must_use]
    pub fn new(app_id: impl Into<String>, current_version: impl Into<String>) -> Self {
        Self {
            app_id: app_id.into(),
            current_version: current_version.into(),
            platform: current_platform_key().to_string(),
            manifest_url: DEFAULT_MANIFEST_URL.to_string(),
            github_repo: None,
            source: UpdateSource::Manifest,
            skipped_version: None,
            timeout_secs: 10,
        }
    }

    #[must_use]
    pub fn with_github_repo(mut self, repo: impl Into<String>) -> Self {
        self.github_repo = Some(repo.into());
        self
    }

    #[must_use]
    pub fn with_manifest_url(mut self, url: impl Into<String>) -> Self {
        self.manifest_url = url.into();
        self
    }

    #[must_use]
    pub fn with_skipped_version(mut self, skipped: Option<String>) -> Self {
        self.skipped_version = skipped;
        self
    }

    #[must_use]
    pub fn with_source(mut self, source: UpdateSource) -> Self {
        self.source = source;
        self
    }
}

/// Result of comparing the current version with the latest published release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateAvailability {
    pub app_id: String,
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub skipped: bool,
    pub source_used: UpdateSource,
    pub release_notes_url: Option<String>,
    pub notes: Option<String>,
    pub platform: String,
    pub package: Option<PlatformPackage>,
}

/// Canonical platform key matching `updates.json` `platforms` entries.
#[must_use]
pub const fn current_platform_key() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "macos-aarch64"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "macos-x86_64"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "linux-x86_64"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "linux-aarch64"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "windows-x86_64"
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "windows-aarch64"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "aarch64"),
    )))]
    {
        "unknown"
    }
}

/// Strip an optional leading `v`/`V` and parse as semantic version.
pub fn parse_semver(raw: &str) -> Result<Version, UpdateError> {
    let trimmed = raw
        .trim()
        .strip_prefix('v')
        .or_else(|| raw.trim().strip_prefix('V'))
        .unwrap_or_else(|| raw.trim());
    Version::parse(trimmed).map_err(|source| UpdateError::InvalidVersion {
        value: raw.to_string(),
        source,
    })
}

/// Evaluate whether an already-loaded [`UpdateManifest`] offers an update.
pub fn check_manifest_for_update(
    manifest: &UpdateManifest,
    config: &UpdateCheckConfig,
) -> Result<UpdateAvailability, UpdateError> {
    let entry = manifest
        .apps
        .get(&config.app_id)
        .ok_or_else(|| UpdateError::AppNotFound(config.app_id.clone()))?;

    let current = parse_semver(&config.current_version)?;
    let latest = parse_semver(&entry.latest_version)?;
    let is_stable = entry.channel == ReleaseChannel::Stable && latest.pre.is_empty();
    let update_available = is_stable && latest > current;
    let skipped = config
        .skipped_version
        .as_deref()
        .is_some_and(|skip| parse_semver(skip).ok().as_ref() == Some(&latest));
    let package = entry.platforms.get(&config.platform).cloned();

    Ok(UpdateAvailability {
        app_id: config.app_id.clone(),
        current_version: current.to_string(),
        latest_version: latest.to_string(),
        update_available,
        skipped,
        source_used: UpdateSource::Manifest,
        release_notes_url: entry.release_notes_url.clone(),
        notes: entry.notes.clone(),
        platform: config.platform.clone(),
        package,
    })
}
