use crate::{
    TrustedKeySet, UpdateAvailability, UpdateCheckConfig, UpdateError, UpdateManifest,
    UpdateSource, VerifiedArtifact, check_manifest_for_update, parse_semver,
    verify_sbom_and_package,
};
use serde::Deserialize;
use std::io::Read;
use std::time::Duration;

fn build_agent(timeout_secs: u64) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .user_agent(concat!("simple-update/", env!("CARGO_PKG_VERSION")))
        .build()
}

fn get_bytes(agent: &ureq::Agent, url: &str) -> Result<Vec<u8>, UpdateError> {
    let resp = agent
        .get(url)
        .set("Accept", "application/json, application/octet-stream")
        .call()
        .map_err(|e| UpdateError::Http {
            url: url.to_string(),
            message: e.to_string(),
        })?;
    let mut bytes = Vec::new();
    resp.into_reader()
        .read_to_end(&mut bytes)
        .map_err(|e| UpdateError::Http {
            url: url.to_string(),
            message: e.to_string(),
        })?;
    Ok(bytes)
}

/// Fetch and validate `updates.json` from `url`.
pub fn fetch_manifest(url: &str, timeout_secs: u64) -> Result<UpdateManifest, UpdateError> {
    let agent = build_agent(timeout_secs);
    let bytes = get_bytes(&agent, url)?;
    let raw = String::from_utf8(bytes).map_err(|e| UpdateError::Http {
        url: url.to_string(),
        message: format!("response is not valid UTF-8: {e}"),
    })?;
    UpdateManifest::from_json_str(&raw)
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: Option<String>,
    body: Option<String>,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    draft: bool,
}

/// Query GitHub Releases API (`/repos/{owner}/{repo}/releases/latest`) for the latest stable tag.
pub fn fetch_github_latest(
    config: &UpdateCheckConfig,
    repo: &str,
) -> Result<UpdateAvailability, UpdateError> {
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let agent = build_agent(config.timeout_secs);
    let bytes = get_bytes(&agent, &url)?;
    let release: GithubRelease = serde_json::from_slice(&bytes)?;
    let current = parse_semver(&config.current_version)?;
    let latest = parse_semver(&release.tag_name)?;
    let is_stable = !release.draft && !release.prerelease && latest.pre.is_empty();
    let update_available = is_stable && latest > current;
    let skipped = config
        .skipped_version
        .as_deref()
        .is_some_and(|skip| parse_semver(skip).ok().as_ref() == Some(&latest));

    Ok(UpdateAvailability {
        app_id: config.app_id.clone(),
        current_version: current.to_string(),
        latest_version: latest.to_string(),
        update_available,
        skipped,
        source_used: UpdateSource::Github,
        release_notes_url: release.html_url,
        notes: release.body,
        platform: config.platform.clone(),
        package: None,
    })
}

/// Check for updates using the configured source (`updates.json` manifest by default,
/// with automatic fallback to GitHub Releases when `github_repo` is set).
pub fn check_for_update(config: &UpdateCheckConfig) -> Result<UpdateAvailability, UpdateError> {
    match config.source {
        UpdateSource::Manifest => match fetch_manifest(&config.manifest_url, config.timeout_secs) {
            Ok(manifest) => {
                let effective_source = manifest.default_source;
                if effective_source == UpdateSource::Github
                    && let Some(repo) = manifest
                        .apps
                        .get(&config.app_id)
                        .and_then(|e| e.github_repo.as_deref())
                        .or(config.github_repo.as_deref())
                {
                    return fetch_github_latest(config, repo);
                }
                check_manifest_for_update(&manifest, config)
            }
            Err(manifest_err) => {
                if let Some(repo) = config.github_repo.as_deref() {
                    fetch_github_latest(config, repo)
                } else {
                    Err(manifest_err)
                }
            }
        },
        UpdateSource::Github => {
            if let Some(repo) = config.github_repo.as_deref() {
                fetch_github_latest(config, repo)
            } else {
                let manifest = fetch_manifest(&config.manifest_url, config.timeout_secs)?;
                check_manifest_for_update(&manifest, config)
            }
        }
    }
}

/// Download both the platform package and its SBOM, then run the full fail-closed
/// SHA-256 + Ed25519 signature + SBOM-digest-binding verification pipeline.
pub fn download_and_verify(
    availability: &UpdateAvailability,
    trusted_keys: &TrustedKeySet,
    timeout_secs: u64,
) -> Result<VerifiedArtifact, UpdateError> {
    let package = availability
        .package
        .as_ref()
        .ok_or_else(|| UpdateError::PlatformNotFound {
            app: availability.app_id.clone(),
            platform: availability.platform.clone(),
        })?;
    let agent = build_agent(timeout_secs);
    let package_bytes = get_bytes(&agent, &package.url)?;
    let sbom_bytes = if let Some(inline) = package.sbom.inline.as_deref() {
        inline.as_bytes().to_vec()
    } else if let Some(url) = package.sbom.url.as_deref() {
        get_bytes(&agent, url)?
    } else {
        return Err(UpdateError::MissingSbomPayload);
    };
    verify_sbom_and_package(package, &package_bytes, &sbom_bytes, trusted_keys)
}
