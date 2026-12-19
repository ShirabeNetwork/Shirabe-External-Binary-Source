# Shirabe External Binary Source

Official trusted-build CLI template & external binary source for **Shirabe** / **Kirika Core** (`CliTemplateService`, `schema_version = 2`).

This public repository compiles external proxy CLI binaries directly from **pinned upstream source commits** on clean GitHub-hosted runners, computes per-platform SHA-256 pins (`[binary.sha256]`), emits GitHub Build Provenance Attestations (SLSA), and publishes a **Minisign-signed** Kirika CLI template manifest (`dist/manifest.json` + `dist/manifest.json.minisig`).

## Included Templates & Binaries

| Template ID | Binary | Upstream | Pinned Version / Commit | Protocols / Capabilities |
|---|---|---|---|---|
| `nowhere` | `nowhere` | [`NodePassProject/Nowhere`](https://github.com/NodePassProject/Nowhere) | `v3.6.2` (`00000cd55258`) | Local SOCKS5 Vector ingress · NW3 over TLS/QUIC · Optional Morph · `nowhere://` URI import |
| `tuic-client-pinned` | `tuic-client` | [`tuic-protocol/tuic`](https://github.com/tuic-protocol/tuic) | `tuic-client-1.0.0` (`a299ef02d9f4`) | Local SOCKS5 · TUIC v5 over QUIC · JSON `config_file` · `tuic://` URI import · SHA-256 pinned |

> **Note on `tuic-client-pinned`**: Kirika Core ships a built-in `tuic-client` template without binary SHA-256 pins, and rejects external sources overriding built-in template IDs. This source publishes `tuic-client-pinned` with full per-platform `[binary.sha256]` pins bound to the trusted builds published in [Releases](https://github.com/ShirabeNetwork/Shirabe-External-Binary-Source/releases).

## Supported Platforms (`{os}-{arch}`)

- `macos-aarch64` (Apple Silicon — built on `macos-latest`)
- `macos-x86_64` (Intel macOS — cross-built on `macos-latest`)
- `linux-x86_64` (built on `ubuntu-latest`)
- `linux-aarch64` (built on `ubuntu-24.04-arm`)
- `windows-x86_64` (built on `windows-latest`)

## Adding This Source in Shirabe

Open **Nodes › Manage Templates… › Manage Sources…** (or **Profiles & Sources › CLI Template Sources**) and add:

- **Source ID**: `shirabe-external-binary-source`
- **Name**: `Shirabe External Binary Source`
- **Manifest URL** *(direct non-redirecting HTTPS required by Kirika Core)*:
  ```text
  https://raw.githubusercontent.com/ShirabeNetwork/Shirabe-External-Binary-Source/main/dist/manifest.json
  ```
- **Minisign Public Key**:
  ```text
  RWQm4EuRe3EJLmxOT0KK1dSDF7NRdGM7iDqjM+f/UH1EG3iwuvkaAPON
  ```

## Signing Key & Fingerprints

See [`KEYS.md`](KEYS.md) for verification instructions and custody policy.

- **Key ID**: `2E09717B914BE026`
- **Raw Ed25519 Public Key SHA-256**: `edc7885d4f26d9026417e0a701767fcd859f48c138a56dae33d1fb97df061c36`
- **Minisign Public Key Line SHA-256**: `9557b9ae3b43140ff2643ead398c879bc6e4916e03fbd9fa32b5ddfdbd5b34bf`

## Security & Trust Model

1. **Pinned Upstream Commits**: CI checks out exact 40-character upstream Git commit SHAs defined in [`sources.json`](sources.json) and verifies `HEAD` before compilation.
2. **Clean GitHub-Hosted Builders + SLSA Provenance**: Every binary is built from source on ephemeral public GitHub-hosted runners and attested with `actions/attest-build-provenance`.
3. **Mandatory Binary Pinning**: Every template in `dist/manifest.json` embeds `[binary.sha256]` digests for all built `{os}-{arch}` targets. Kirika Core refuses to probe, verify, or execute any binary whose SHA-256 does not match the signed manifest pin (`BINARY_SHA256_MISMATCH`).
4. **Offline Ed25519 Minisign Manifest Signature**: `dist/manifest.json` is signed with prehashed Ed25519 Minisign (`ED`) and verified by Kirika Core before JSON/TOML parsing.
5. **Template Update Freeze**: Any change to `[binary.sha256]`, `start`/`probe` argv, `uri_import`, or `config_file` in a subsequent release automatically triggers Kirika Core's frozen-update review gate before activation.
