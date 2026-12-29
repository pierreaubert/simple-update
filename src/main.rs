use clap::{Parser, Subcommand};
use simple_update::{
    DEFAULT_MANIFEST_URL, MANIFEST_SCHEMA_JSON, PlatformPackage, SbomFormat, SbomInfo,
    TrustedKeySet, UpdateCheckConfig, UpdateSource, check_for_update, compute_sha256_hex,
    download_and_verify, generate_signing_keypair, sign_sbom_bytes, verify_sbom_and_package,
    write_verified_package,
};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "simple-update", about = "SBOM-verified updater for SOTF, Spinorama, and Sonium")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print the JSON Schema for `updates.json`.
    Schema,
    /// Generate a fresh Ed25519 signing keypair (hex).
    Keygen,
    /// Sign an SBOM file with a hex-encoded Ed25519 private key (outputs base64 signature).
    SignSbom {
        #[arg(long)]
        sbom: PathBuf,
        #[arg(long)]
        private_key_hex: String,
    },
    /// Verify a package against a signed SBOM (exits non-zero on any failure).
    VerifySbom {
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        sbom: PathBuf,
        #[arg(long)]
        signature: String,
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        public_key_hex: String,
        #[arg(long, default_value = "cyclonedx-json")]
        format: String,
    },
    /// Check for a newer stable release using `updates.json` (with GitHub fallback).
    Check {
        #[arg(long)]
        app: String,
        #[arg(long)]
        current: String,
        #[arg(long, default_value = DEFAULT_MANIFEST_URL)]
        config_url: String,
        #[arg(long)]
        github_repo: Option<String>,
        #[arg(long)]
        skipped: Option<String>,
        #[arg(long, default_value = "manifest")]
        source: String,
        #[arg(long)]
        json: bool,
    },
    /// Download the latest package + SBOM, strictly verify both, and stage to `--out-dir`.
    DownloadAndVerify {
        #[arg(long)]
        app: String,
        #[arg(long)]
        current: String,
        #[arg(long, default_value = DEFAULT_MANIFEST_URL)]
        config_url: String,
        #[arg(long)]
        github_repo: Option<String>,
        /// One or more trusted keys formatted as `<key_id>:<hex_pubkey>`.
        #[arg(long = "trusted-key", required = true)]
        trusted_keys: Vec<String>,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

fn parse_source(raw: &str) -> UpdateSource {
    if raw.eq_ignore_ascii_case("github") {
        UpdateSource::Github
    } else {
        UpdateSource::Manifest
    }
}

fn parse_format(raw: &str) -> SbomFormat {
    if raw.eq_ignore_ascii_case("spdx-json") || raw.eq_ignore_ascii_case("spdx") {
        SbomFormat::SpdxJson
    } else {
        SbomFormat::CycloneDxJson
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Schema => {
            println!("{MANIFEST_SCHEMA_JSON}");
        }
        Command::Keygen => {
            let (priv_hex, pub_hex) = generate_signing_keypair();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "private_key_hex": priv_hex,
                    "public_key_hex": pub_hex
                }))?
            );
        }
        Command::SignSbom {
            sbom,
            private_key_hex,
        } => {
            let bytes = std::fs::read(&sbom)?;
            let sig = sign_sbom_bytes(&bytes, &private_key_hex)?;
            println!("{sig}");
        }
        Command::VerifySbom {
            package,
            sbom,
            signature,
            key_id,
            public_key_hex,
            format,
        } => {
            let pkg_bytes = std::fs::read(&package)?;
            let sbom_bytes = std::fs::read(&sbom)?;
            let mut keys = TrustedKeySet::new();
            keys.add_hex_key(&key_id, &public_key_hex)?;
            let meta = PlatformPackage {
                url: "local://package".into(),
                sha256: compute_sha256_hex(&pkg_bytes),
                size_bytes: Some(pkg_bytes.len() as u64),
                sbom: SbomInfo {
                    format: parse_format(&format),
                    url: None,
                    inline: None,
                    sha256: compute_sha256_hex(&sbom_bytes),
                    signature,
                    public_key_id: key_id,
                },
            };
            let verified = verify_sbom_and_package(&meta, &pkg_bytes, &sbom_bytes, &keys)?;
            println!(
                "VERIFIED package_sha256={} sbom_sha256={} key_id={}",
                verified.package_sha256, verified.sbom_sha256, verified.key_id
            );
        }
        Command::Check {
            app,
            current,
            config_url,
            github_repo,
            skipped,
            source,
            json,
        } => {
            let mut cfg = UpdateCheckConfig::new(app, current)
                .with_manifest_url(config_url)
                .with_skipped_version(skipped)
                .with_source(parse_source(&source));
            if let Some(repo) = github_repo {
                cfg = cfg.with_github_repo(repo);
            }
            let avail = check_for_update(&cfg)?;
            if json {
                println!("{}", serde_json::to_string(&avail)?);
            } else if avail.update_available {
                println!(
                    "UPDATE_AVAILABLE {} -> {} (source: {:?})",
                    avail.current_version, avail.latest_version, avail.source_used
                );
            } else {
                println!("UP_TO_DATE {}", avail.current_version);
            }
        }
        Command::DownloadAndVerify {
            app,
            current,
            config_url,
            github_repo,
            trusted_keys,
            out_dir,
            json,
        } => {
            let mut keys = TrustedKeySet::new();
            for entry in trusted_keys {
                let (id, hex_pub) = entry
                    .split_once(':')
                    .ok_or("trusted key must be formatted as <key_id>:<hex_pubkey>")?;
                keys.add_hex_key(id, hex_pub)?;
            }
            let mut cfg = UpdateCheckConfig::new(app, current).with_manifest_url(config_url);
            if let Some(repo) = github_repo {
                cfg = cfg.with_github_repo(repo);
            }
            let avail = check_for_update(&cfg)?;
            let verified = download_and_verify(&avail, &keys, cfg.timeout_secs)?;
            let filename = avail
                .package
                .as_ref()
                .and_then(|p| p.url.rsplit('/').next())
                .filter(|s| !s.is_empty())
                .unwrap_or("update-package.bin");
            let (pkg_path, sbom_path) = write_verified_package(&verified, &out_dir, filename)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "verified": true,
                        "latest_version": avail.latest_version,
                        "package_path": pkg_path,
                        "sbom_path": sbom_path,
                        "package_sha256": verified.package_sha256,
                        "sbom_sha256": verified.sbom_sha256,
                        "key_id": verified.key_id,
                    }))?
                );
            } else {
                println!("VERIFIED and staged to {}", pkg_path.display());
            }
        }
    }
    Ok(())
}
