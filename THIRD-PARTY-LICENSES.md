# Third-Party Licenses & Upstream Sources

This repository itself (templates, build scripts, workflows, and documentation) is licensed under the **Apache License 2.0** (see [`LICENSE`](LICENSE)).

The external CLI binaries compiled by this repository's GitHub Actions trusted build workflows are independent upstream open-source projects distributed unmodified from their pinned upstream Git commits, strictly as standalone external executables (never linked into Shirabe or Kirika):

| Template ID | Binary | Upstream Repository | Pinned Tag | Pinned Commit SHA | Upstream License |
|---|---|---|---|---|---|
| `nowhere` | `nowhere` | https://github.com/NodePassProject/Nowhere | `v3.6.2` | `00000cd5525853d820c7d1d720a073dae0157967` | **GPL-3.0-only** |
| `tuic-client-pinned` | `tuic-client` | https://github.com/tuic-protocol/tuic | `tuic-client-1.0.0` | `a299ef02d9f4ab5a0edbf58b9998f41bf768b332` | **GPL-3.0-or-later** |

## GPLv3 Corresponding Source Availability

For every binary built and published in GitHub Releases:

1. The exact upstream source commit SHA is recorded in `sources.json`, `dist/artifacts.json`, the GitHub Release notes, and the GitHub Build Provenance Attestation (`actions/attest-build-provenance`).
2. Each binary release archive bundles the upstream project's `LICENSE` file verbatim alongside the compiled binary.
3. Unmodified upstream source tarballs for the exact pinned commits are attached to the corresponding GitHub Release alongside the compiled binaries.
