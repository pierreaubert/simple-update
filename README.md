# simple-update

Reusable, fail-closed update checker and SBOM-verified package verifier for `sotf`, `sotf-systemwide`, `spinorama`, and `sonium`.

## Features

- Centralized `updates.json` manifest schema (`schema/updates.schema.json`, default URL `https://www.spinorama.org/updates.json`) with per-app and per-platform packages.
- Flexible source switching (`manifest` or `github`) with automatic fallback to GitHub Releases (`/repos/{owner}/{repo}/releases/latest`).
- Fail-closed installation verification:
  1. Package size (when specified) and SHA-256 match the manifest.
  2. SBOM SHA-256 matches the manifest.
  3. Detached Ed25519 signature over the exact SBOM bytes verifies against a trusted key ID.
  4. Parsed SPDX or CycloneDX JSON explicitly records the exact package SHA-256 digest.
- Library API (`simple_update`) and CLI (`simple-update`) for CI signing and SwiftUI/shell callers.

## Example `updates.json`

```json
{
  "schema_version": 1,
  "default_source": "manifest",
  "apps": {
    "sotf": {
      "latest_version": "0.8.2",
      "channel": "stable",
      "github_repo": "pierreaubert/sotf",
      "release_notes_url": "https://github.com/pierreaubert/sotf/releases/tag/v0.8.2",
      "platforms": {
        "macos-aarch64": {
          "url": "https://github.com/pierreaubert/sotf/releases/download/v0.8.2/sotf-macos-aarch64.dmg",
          "sha256": "<64-hex-chars>",
          "size_bytes": 12345678,
          "sbom": {
            "format": "cyclonedx-json",
            "url": "https://github.com/pierreaubert/sotf/releases/download/v0.8.2/sotf-macos-aarch64.cdx.json",
            "sha256": "<64-hex-chars>",
            "signature": "<base64-ed25519-signature>",
            "public_key_id": "spinorama-2026"
          }
        }
      }
    }
  }
}
```
