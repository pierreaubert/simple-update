use simple_update::{
    MANIFEST_SCHEMA_JSON, PlatformPackage, SbomFormat, SbomInfo, TrustedKeySet, UpdateCheckConfig,
    UpdateError, UpdateManifest, check_manifest_for_update, compute_sha256_hex,
    generate_signing_keypair, sign_sbom_bytes, verify_sbom_and_package, write_verified_package,
};

fn build_fixture(format: SbomFormat, pkg_bytes: &[u8]) -> (PlatformPackage, Vec<u8>, TrustedKeySet) {
    let (priv_hex, pub_hex) = generate_signing_keypair();
    let pkg_sha = compute_sha256_hex(pkg_bytes);
    let sbom_json = match format {
        SbomFormat::CycloneDxJson => serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [{
                "type": "application",
                "name": "sotf",
                "hashes": [{ "alg": "SHA-256", "content": pkg_sha }]
            }]
        }),
        SbomFormat::SpdxJson => serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "packages": [{
                "name": "sotf",
                "checksums": [{ "algorithm": "SHA256", "checksumValue": pkg_sha }]
            }]
        }),
    };
    let sbom_bytes = serde_json::to_vec(&sbom_json).expect("serialize sbom");
    let signature = sign_sbom_bytes(&sbom_bytes, &priv_hex).expect("sign sbom");
    let mut keys = TrustedKeySet::new();
    keys.add_hex_key("spinorama-test", &pub_hex)
        .expect("add key");
    let meta = PlatformPackage {
        url: "https://github.com/pierreaubert/sotf/releases/download/v0.9.0/sotf.dmg".into(),
        sha256: pkg_sha,
        size_bytes: Some(pkg_bytes.len() as u64),
        sbom: SbomInfo {
            format,
            url: Some("https://github.com/pierreaubert/sotf/releases/download/v0.9.0/sotf.sbom.json".into()),
            inline: None,
            sha256: compute_sha256_hex(&sbom_bytes),
            signature,
            public_key_id: "spinorama-test".into(),
        },
    };
    (meta, sbom_bytes, keys)
}

#[test]
fn embedded_schema_is_valid_json() {
    let val: serde_json::Value =
        serde_json::from_str(MANIFEST_SCHEMA_JSON).expect("schema must be valid JSON");
    assert_eq!(val["type"], "object");
    assert_eq!(val["properties"]["schema_version"]["const"], 1);
}

#[test]
fn verifies_valid_cyclonedx_and_spdx_packages() {
    let pkg = b"authentic-installer-bytes-v0.9.0";
    for fmt in [SbomFormat::CycloneDxJson, SbomFormat::SpdxJson] {
        let (meta, sbom, keys) = build_fixture(fmt, pkg);
        let verified = verify_sbom_and_package(&meta, pkg, &sbom, &keys)
            .expect("valid signed SBOM and package should verify");
        assert_eq!(verified.key_id, "spinorama-test");

        let dir = tempfile::tempdir().expect("tempdir");
        let (pkg_path, sbom_path) =
            write_verified_package(&verified, dir.path(), "sotf.dmg").expect("stage");
        assert_eq!(std::fs::read(pkg_path).expect("read pkg"), pkg);
        assert_eq!(std::fs::read(sbom_path).expect("read sbom"), sbom);
    }
}

#[test]
fn rejects_tampered_package_bytes() {
    let pkg = b"authentic-installer-bytes";
    let (meta, sbom, keys) = build_fixture(SbomFormat::CycloneDxJson, pkg);
    let err = verify_sbom_and_package(&meta, b"authentic-installer-bytX!", &sbom, &keys)
        .expect_err("tampered package must fail");
    assert!(matches!(err, UpdateError::PackageDigestMismatch { .. }));
}

#[test]
fn rejects_wrong_package_size() {
    let pkg = b"authentic";
    let (meta, sbom, keys) = build_fixture(SbomFormat::CycloneDxJson, pkg);
    let err = verify_sbom_and_package(&meta, b"shorter", &sbom, &keys)
        .expect_err("size mismatch must fail");
    assert!(matches!(err, UpdateError::PackageSizeMismatch { .. }));
}

#[test]
fn rejects_tampered_sbom_even_if_rehashed() {
    let pkg = b"authentic";
    let (mut meta, mut sbom, keys) = build_fixture(SbomFormat::CycloneDxJson, pkg);
    sbom.push(b' ');
    // Attacker updates sha256 in manifest but cannot forge Ed25519 signature.
    meta.sbom.sha256 = compute_sha256_hex(&sbom);
    let err = verify_sbom_and_package(&meta, pkg, &sbom, &keys)
        .expect_err("forged SBOM must fail signature verification");
    assert!(matches!(err, UpdateError::InvalidSignature { .. }));
}

#[test]
fn rejects_untrusted_signing_key() {
    let pkg = b"authentic";
    let (meta, sbom, _keys) = build_fixture(SbomFormat::SpdxJson, pkg);
    let empty_keys = TrustedKeySet::new();
    let err = verify_sbom_and_package(&meta, pkg, &sbom, &empty_keys)
        .expect_err("unknown key must be rejected");
    assert!(matches!(err, UpdateError::UntrustedKey(_)));
}

#[test]
fn rejects_signed_sbom_from_different_package() {
    let (priv_hex, pub_hex) = generate_signing_keypair();
    let real_pkg = b"real-package";
    let other_sha = compute_sha256_hex(b"other-package");
    let sbom_bytes = serde_json::to_vec(&serde_json::json!({
        "bomFormat": "CycloneDX",
        "components": [{
            "name": "other",
            "hashes": [{ "alg": "SHA-256", "content": other_sha }]
        }]
    }))
    .expect("sbom");
    let sig = sign_sbom_bytes(&sbom_bytes, &priv_hex).expect("sign");
    let mut keys = TrustedKeySet::new();
    keys.add_hex_key("k1", &pub_hex).expect("key");
    let meta = PlatformPackage {
        url: "https://example.com/pkg".into(),
        sha256: compute_sha256_hex(real_pkg),
        size_bytes: None,
        sbom: SbomInfo {
            format: SbomFormat::CycloneDxJson,
            url: None,
            inline: None,
            sha256: compute_sha256_hex(&sbom_bytes),
            signature: sig,
            public_key_id: "k1".into(),
        },
    };
    let err = verify_sbom_and_package(&meta, real_pkg, &sbom_bytes, &keys)
        .expect_err("substituted SBOM must fail digest binding");
    assert!(matches!(err, UpdateError::SbomMissingPackageDigest(_)));
}

#[test]
fn manifest_check_handles_stable_upgrade_skip_and_prerelease() {
    let raw = r#"{
        "schema_version": 1,
        "default_source": "manifest",
        "apps": {
            "sotf": {
                "latest_version": "0.9.0",
                "channel": "stable",
                "platforms": {}
            },
            "sonium": {
                "latest_version": "1.0.0-beta.1",
                "channel": "stable",
                "platforms": {}
            }
        }
    }"#;
    let manifest = UpdateManifest::from_json_str(raw).expect("parse manifest");

    let cfg = UpdateCheckConfig::new("sotf", "0.8.1");
    let res = check_manifest_for_update(&manifest, &cfg).expect("check sotf");
    assert!(res.update_available);
    assert!(!res.skipped);
    assert_eq!(res.latest_version, "0.9.0");

    let cfg_skip = UpdateCheckConfig::new("sotf", "0.8.1").with_skipped_version(Some("v0.9.0".into()));
    let res_skip = check_manifest_for_update(&manifest, &cfg_skip).expect("check skip");
    assert!(res_skip.update_available);
    assert!(res_skip.skipped);

    let cfg_pre = UpdateCheckConfig::new("sonium", "0.9.0");
    let res_pre = check_manifest_for_update(&manifest, &cfg_pre).expect("check pre");
    assert!(!res_pre.update_available, "prereleases must not trigger stable update");
}

#[test]
fn rejects_unsupported_manifest_schema_version() {
    let raw = r#"{ "schema_version": 99, "apps": {} }"#;
    let err = UpdateManifest::from_json_str(raw).expect_err("bad schema version");
    assert!(matches!(
        err,
        UpdateError::UnsupportedSchemaVersion {
            expected: 1,
            found: 99
        }
    ));
}
