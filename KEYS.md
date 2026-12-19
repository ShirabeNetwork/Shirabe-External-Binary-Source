# Signing Key & Trust Verification

All published template manifests (`dist/manifest.json`) in this repository are signed with a dedicated **Ed25519 Minisign** key (`ED` prehashed BLAKE2b-512 + trusted comment global signature), matching Kirika Core's `script_guard::index::verify_minisign` verifier (`minisign -V -H`).

## Official Signing Public Key

- **Public Key File**: [`signing-key.minisign.pub`](signing-key.minisign.pub)
- **Minisign Public Key (paste into Shirabe → Manage Sources)**:
  ```text
  RWQm4EuRe3EJLmxOT0KK1dSDF7NRdGM7iDqjM+f/UH1EG3iwuvkaAPON
  ```
- **Minisign Key ID**: `2E09717B914BE026`
- **SHA-256 Fingerprint (raw 32-byte Ed25519 public key)**:
  ```text
  edc7885d4f26d9026417e0a701767fcd859f48c138a56dae33d1fb97df061c36
  ```
- **SHA-256 Fingerprint (canonical Minisign `RW...` line)**:
  ```text
  9557b9ae3b43140ff2643ead398c879bc6e4916e03fbd9fa32b5ddfdbd5b34bf
  ```

## Why Publish Both Public Key and Fingerprints?

1. **Minisign Public Key (`RW...`)** is what Kirika Core / Shirabe consumes directly to verify `dist/manifest.json.minisig` before parsing any template or binary hash.
2. **Key ID (`2E09717B914BE026`) and SHA-256 Fingerprints** allow independent out-of-band verification (across documentation, release notes, and future built-in pinning in Shirabe) so any unexpected key substitution is immediately visible.
3. **Never Trust Unsigned Manifests**: Kirika Core rejects any source manifest whose detached `.minisig` signature is missing, uses legacy non-prehashed `Ed` mode, or fails Ed25519 verification against the pinned public key.

## Independent Verification Commands

### 1. Verify the Public Key Fingerprint Locally

```bash
python3 - <<'PY'
import base64, hashlib, struct
lines = [l.strip() for l in open("signing-key.minisign.pub") if l.strip()]
raw = base64.b64decode(lines[1])
assert len(raw) == 42 and raw[:2] == b"Ed"
print("Key ID:           ", f"{struct.unpack('<Q', raw[2:10])[0]:016X}")
print("Raw Ed25519 SHA256:", hashlib.sha256(raw[10:]).hexdigest())
print("Line SHA256:       ", hashlib.sha256(lines[1].encode()).hexdigest())
PY
```

### 2. Verify `dist/manifest.json` Against `dist/manifest.json.minisig`

```bash
minisign -V -H -p signing-key.minisign.pub -m dist/manifest.json -x dist/manifest.json.minisig
```

### 3. Verify GitHub Artifact Build Provenance Attestations (SLSA)

Every binary archive published in GitHub Releases is attested directly by GitHub Actions via `actions/attest-build-provenance`:

```bash
gh attestation verify <downloaded-binary-archive> --repo ShirabeNetwork/Shirabe-External-Binary-Source
```

## Private Key Custody Policy

- The corresponding scrypt-encrypted private key is **never** committed to Git and **never** exposed to pull requests.
- By default, manifests are signed **offline** on the maintainer's signing workstation (key stored `0600` outside Git, passphrase in macOS Login Keychain) after inspecting the GitHub Actions trusted build run and its SLSA build provenance.
- If the signing key ever needs rotation, a signed rotation notice will be published and the new key ID + fingerprints documented here.
