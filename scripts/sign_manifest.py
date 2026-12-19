#!/usr/bin/env python3
"""Offline/trusted Ed25519 prehashed Minisign signer for dist/manifest.json."""

from __future__ import annotations

import argparse
import base64
import os
import pty
import select
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read_passphrase(keychain_service: str, passphrase_env: str) -> str:
    env_pw = os.environ.get(passphrase_env)
    if env_pw:
        return env_pw
    if sys.platform != "darwin":
        raise SystemExit(f"Set {passphrase_env} when signing outside macOS Keychain")
    user = os.environ["USER"]
    return subprocess.check_output(
        ["security", "find-generic-password", "-s", keychain_service, "-a", user, "-w"],
        text=True,
    ).rstrip("\r\n")


def run_minisign_pty(args: list[str], password: str) -> None:
    pid, master = pty.fork()
    if pid == 0:
        os.execvp(args[0], args)
    buf = b""
    sent = False
    deadline = time.time() + 20
    timed_out = True
    while time.time() < deadline:
        r, _, _ = select.select([master], [], [], 0.2)
        if r:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                timed_out = False
                break
            if not chunk:
                timed_out = False
                break
            buf += chunk
            if not sent and b":" in buf and b"password" in buf.lower():
                os.write(master, (password + "\n").encode())
                sent = True
        wpid, status = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            os.close(master)
            rc = os.waitstatus_to_exitcode(status)
            if rc != 0:
                raise SystemExit(f"minisign failed with exit code {rc}")
            return
    os.close(master)
    if timed_out:
        raise SystemExit("minisign signing timed out")
    _, status = os.waitpid(pid, 0)
    rc = os.waitstatus_to_exitcode(status)
    if rc != 0:
        raise SystemExit(f"minisign failed with exit code {rc}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=ROOT / "dist" / "manifest.json")
    parser.add_argument("--sig-out", type=Path, default=None)
    parser.add_argument("--secret-key", type=Path, default=Path.home() / ".kirika" / "secrets" / "cli-templates-source.key")
    parser.add_argument("--public-key", type=Path, default=ROOT / "signing-key.minisign.pub")
    parser.add_argument("--keychain-service", default="kirika-cli-templates-source")
    parser.add_argument("--passphrase-env", default="MINISIGN_PASSPHRASE")
    parser.add_argument("--release-tag", default="v1.0.0")
    args = parser.parse_args()

    manifest = args.manifest.resolve()
    sig_out = (args.sig_out or Path(f"{manifest}.minisig")).resolve()
    if not manifest.is_file():
        raise SystemExit(f"Manifest not found: {manifest}")
    if not args.secret_key.is_file():
        raise SystemExit(f"Secret key not found: {args.secret_key}")

    pw = read_passphrase(args.keychain_service, args.passphrase_env)
    trusted_comment = f"timestamp:{int(time.time())}\tfile:{manifest.name}\trelease:{args.release_tag}\thashed"
    run_minisign_pty(
        [
            "minisign",
            "-S",
            "-s",
            str(args.secret_key),
            "-m",
            str(manifest),
            "-x",
            str(sig_out),
            "-c",
            "signature from Shirabe External Binary Source signing key",
            "-t",
            trusted_comment,
        ],
        pw,
    )

    sig_lines = [l.strip() for l in sig_out.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(sig_lines) == 4, f"Unexpected signature lines: {len(sig_lines)}"
    sig_raw = base64.b64decode(sig_lines[1])
    assert len(sig_raw) == 74 and sig_raw[:2] == b"ED", "Signature is not prehashed Ed25519 (ED)"

    verify = subprocess.run(
        ["minisign", "-V", "-H", "-p", str(args.public_key), "-m", str(manifest), "-x", str(sig_out)],
        capture_output=True,
        text=True,
    )
    if verify.returncode != 0:
        raise SystemExit(f"minisign -V -H verification failed: {verify.stdout} {verify.stderr}")

    print(f"OK: Signed and verified {sig_out} (Ed25519 prehashed ED)")


if __name__ == "__main__":
    main()
