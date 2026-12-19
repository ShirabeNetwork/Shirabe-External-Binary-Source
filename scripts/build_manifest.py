#!/usr/bin/env python3
"""Validate Kirika v2 CLI templates and assemble dist/{manifest.json,artifacts.json,SHA256SUMS.txt}."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import struct
import subprocess
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

ALLOWED_ROOT_KEYS = {
    "schema_version",
    "template",
    "binary",
    "capabilities",
    "runtime",
    "params",
    "env_params",
    "i18n",
    "uri_import",
}
ALLOWED_TEMPLATE_KEYS = {
    "id",
    "version",
    "display_name",
    "description",
    "icon",
    "homepage",
    "docs_url",
}
ALLOWED_BINARY_KEYS = {
    "executable",
    "version_constraint",
    "installation_guide",
    "sha256",
}
ALLOWED_CAP_KEYS = {
    "listen_proto",
    "ip_stack",
    "udp_mode",
    "endpoint_mode",
    "accepts_custom_dns",
    "allow_chaining",
    "no_mitm",
    "reroute_system",
}
ALLOWED_RUNTIME_KEYS = {
    "start",
    "probe",
    "verify",
    "readiness",
    "stop_strategy",
    "keep_alive",
    "config_file",
}
ALLOWED_PARAM_KEYS = {
    "name",
    "type",
    "kind",
    "label",
    "description",
    "required",
    "default",
    "options",
    "min",
    "max",
    "allowed_schemes",
    "flag_when_true",
    "allow_leading_dash",
    "sensitive",
    "placeholder",
    "regex",
}
ALLOWED_PARAM_TYPES = {
    "enum",
    "bool",
    "hostname",
    "ip",
    "host_port",
    "port",
    "int",
    "url",
    "file_path",
    "dir_path",
    "secret",
    "string",
}
ALLOWED_URI_KEYS = {"schemes", "validation_mode", "regex", "name_from", "map"}
ALLOWED_URI_SOURCES = {
    "username",
    "password",
    "userinfo",
    "host",
    "port",
    "host_port",
    "path",
    "fragment",
}
FORBIDDEN_PROGRAMS = {
    "sh",
    "bash",
    "ksh",
    "tcsh",
    "ash",
    "csh",
    "dash",
    "zsh",
    "fish",
    "cmd",
    "powershell",
    "pwsh",
    "env",
    "busybox",
    "wscript",
    "cscript",
}
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
SEMVER_RE = re.compile(
    r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TOKEN_RE = re.compile(r"\{\{([^{}]+)\}\}")


def fail(msg: str) -> None:
    print(f"ERROR: {msg}", file=sys.stderr)
    raise SystemExit(1)


def is_https(url: str) -> bool:
    return (
        isinstance(url, str)
        and url.startswith("https://")
        and not any(c in url for c in "\\ \"<>")
        and not any(ord(c) < 32 for c in url)
    )


def validate_public_key(pub_path: Path, expected_key_id: str | None) -> dict[str, str]:
    text = pub_path.read_text(encoding="utf-8").strip()
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) != 2 or not lines[0].startswith("untrusted comment: "):
        fail(f"Malformed minisign public key file: {pub_path}")
    b64_line = lines[1]
    raw = base64.b64decode(b64_line)
    if len(raw) != 42 or raw[:2] != b"Ed":
        fail(f"Expected 42-byte Ed25519 minisign public key, got len={len(raw)} alg={raw[:2]!r}")
    key_id = f"{struct.unpack('<Q', raw[2:10])[0]:016X}"
    if expected_key_id and key_id != expected_key_id:
        fail(f"Key ID mismatch: {pub_path} has {key_id}, expected {expected_key_id}")
    return {
        "minisign_public_key": b64_line,
        "key_id": key_id,
        "ed25519_raw_sha256": hashlib.sha256(raw[10:]).hexdigest(),
        "minisign_line_sha256": hashlib.sha256(b64_line.encode("ascii")).hexdigest(),
    }


def validate_template_toml(toml_text: str, require_pins: bool) -> dict:
    if len(toml_text.encode("utf-8")) > 128 * 1024:
        fail("Template TOML exceeds 128 KiB limit")
    doc = tomllib.loads(toml_text)
    unknown_root = set(doc.keys()) - ALLOWED_ROOT_KEYS
    if unknown_root:
        fail(f"Unknown root keys: {sorted(unknown_root)}")
    if doc.get("schema_version") != 2:
        fail(f"Expected schema_version = 2, got {doc.get('schema_version')!r}")

    tmpl = doc.get("template")
    if not isinstance(tmpl, dict):
        fail("Missing [template] table")
    if set(tmpl.keys()) - ALLOWED_TEMPLATE_KEYS:
        fail(f"Unknown [template] keys: {sorted(set(tmpl.keys()) - ALLOWED_TEMPLATE_KEYS)}")
    tid = tmpl.get("id", "")
    ver = tmpl.get("version", "")
    if not ID_RE.match(tid):
        fail(f"Invalid template.id: {tid!r}")
    if not SEMVER_RE.match(ver):
        fail(f"Invalid template.version: {ver!r}")
    if "icon" in tmpl:
        fail("Template declares [template].icon but no PNG attachment pipeline is enabled")
    for link_key in ("homepage", "docs_url"):
        if link_key in tmpl and not is_https(tmpl[link_key]):
            fail(f"template.{link_key} must be https:// URL")

    if "i18n" in doc:
        for locale, row in doc["i18n"].items():
            if not re.match(r"^[A-Za-z0-9-]{1,32}$", locale):
                fail(f"Invalid i18n locale key: {locale!r}")
            if set(row.keys()) != {"display_name", "description"}:
                fail(f"i18n.{locale} must contain display_name and description")

    binary = doc.get("binary")
    if not isinstance(binary, dict):
        fail("Missing [binary] table")
    if set(binary.keys()) - ALLOWED_BINARY_KEYS:
        fail(f"Unknown [binary] keys: {sorted(set(binary.keys()) - ALLOWED_BINARY_KEYS)}")
    exe = binary.get("executable", "")
    if not exe or exe.lower().removesuffix(".exe") in FORBIDDEN_PROGRAMS:
        fail(f"Forbidden or empty executable: {exe!r}")
    if "installation_guide" in binary and not is_https(binary["installation_guide"]):
        fail("binary.installation_guide must be https:// URL")

    pins = binary.get("sha256")
    if require_pins:
        if not isinstance(pins, dict) or not pins:
            fail(f"Template {tid} is missing [binary.sha256] pins")
    if pins is not None:
        if not isinstance(pins, dict) or not pins:
            fail(f"Template {tid} has empty [binary.sha256] table")
        for plat, digest in pins.items():
            if not ID_RE.match(plat):
                fail(f"Invalid pin platform key {plat!r} in {tid}")
            if not isinstance(digest, str) or not SHA256_RE.match(digest):
                fail(f"Invalid lowercase 64-hex SHA-256 pin for {tid}/{plat}: {digest!r}")

    caps = doc.get("capabilities")
    if not isinstance(caps, dict):
        fail("Missing [capabilities] table")
    if set(caps.keys()) - ALLOWED_CAP_KEYS:
        fail(f"Unknown [capabilities] keys: {sorted(set(caps.keys()) - ALLOWED_CAP_KEYS)}")
    if caps.get("listen_proto") not in {"socks5", "http", "tcp_forward"}:
        fail("Invalid capabilities.listen_proto")
    if caps.get("ip_stack") not in {"ipv4", "ipv6", "dual"}:
        fail("Invalid capabilities.ip_stack")
    if caps.get("udp_mode") not in {
        "unsupported",
        "full_cone",
        "restricted_cone",
        "port_restricted_cone",
        "symmetric",
        "unknown",
    }:
        fail("Invalid capabilities.udp_mode")
    if caps.get("endpoint_mode") not in {"explicit", "managed"}:
        fail("Invalid capabilities.endpoint_mode")

    runtime = doc.get("runtime")
    if not isinstance(runtime, dict):
        fail("Missing [runtime] table")
    if set(runtime.keys()) - ALLOWED_RUNTIME_KEYS:
        fail(f"Unknown [runtime] keys: {sorted(set(runtime.keys()) - ALLOWED_RUNTIME_KEYS)}")
    if runtime.get("readiness") != "tcp_port" or runtime.get("stop_strategy") != "process_group":
        fail("runtime.readiness must be 'tcp_port' and stop_strategy must be 'process_group'")

    start = runtime.get("start")
    if not isinstance(start, list) or not start:
        fail("runtime.start must be a non-empty list")
    probe = runtime.get("probe", [])
    if any("{" in a or "}" in a for a in probe):
        fail("runtime.probe must not contain template tokens")

    params = doc.get("params", [])
    param_map: dict[str, dict] = {}
    for row in params:
        if set(row.keys()) - ALLOWED_PARAM_KEYS:
            fail(f"Unknown param keys in {tid}: {sorted(set(row.keys()) - ALLOWED_PARAM_KEYS)}")
        name = row.get("name", "")
        if not IDENT_RE.match(name) or name in {"allocated_port", "config_file"} or name in param_map:
            fail(f"Invalid or duplicate param name {name!r} in {tid}")
        ptype = row.get("type") or row.get("kind")
        if ptype not in ALLOWED_PARAM_TYPES:
            fail(f"Invalid param type {ptype!r} for {tid}.{name}")
        sensitive = bool(row.get("sensitive", False)) or ptype == "secret"
        if sensitive and "default" in row:
            fail(f"Sensitive param {tid}.{name} must not have a default value")
        if "regex" in row:
            re.compile(row["regex"])
        param_map[name] = row

    has_config_file = "config_file" in runtime
    uses_config = has_config_file and any("{{config_file}}" in a for a in start)
    uses_port = any("127.0.0.1:{{allocated_port}}" in a for a in start)
    if not (uses_config or uses_port):
        fail(f"Template {tid} runtime.start must reference 127.0.0.1:{{{{allocated_port}}}} or {{{{config_file}}}}")

    for arg in start + runtime.get("verify", []):
        for match in TOKEN_RE.finditer(arg):
            tok = match.group(1)
            if tok in {"allocated_port", "config_file"}:
                if tok == "config_file" and not has_config_file:
                    fail(f"Template {tid} references {{{{config_file}}}} without [runtime.config_file]")
                continue
            if tok not in param_map:
                fail(f"Template {tid} references unknown param {{{{{tok}}}}}")
            p = param_map[tok]
            optional_no_default = (p.get("required", True) is False) and ("default" not in p)
            if (optional_no_default or "flag_when_true" in p) and arg != f"{{{{{tok}}}}}":
                fail(f"Optional/flag param {{{{{tok}}}}} in {tid} cannot be embedded in compound arg {arg!r}")

    if "uri_import" in doc:
        uri = doc["uri_import"]
        if set(uri.keys()) - ALLOWED_URI_KEYS:
            fail(f"Unknown [uri_import] keys in {tid}")
        if "regex" in uri:
            re.compile(uri["regex"])
        if uri.get("name_from") not in {None, "fragment"}:
            fail(f"Invalid uri_import.name_from in {tid}")
        for pname, src in uri.get("map", {}).items():
            if pname not in param_map:
                fail(f"uri_import.map references unknown param {pname!r} in {tid}")
            if src not in ALLOWED_URI_SOURCES and not src.startswith("query."):
                fail(f"Invalid uri_import.map source {src!r} in {tid}")

    return doc


def inject_pins(toml_text: str, pins: dict[str, str]) -> str:
    """Append [binary.sha256] cleanly right after the [binary] section."""
    if "[binary.sha256]" in toml_text:
        fail("Source template.toml should not pre-define [binary.sha256]; pins are injected at build time")
    pin_lines = ["[binary.sha256]"]
    for plat in sorted(pins.keys()):
        pin_lines.append(f'{plat} = "{pins[plat].lower()}"')
    pin_block = "\n".join(pin_lines) + "\n"

    lines = toml_text.splitlines(keepends=True)
    out: list[str] = []
    in_binary = False
    inserted = False
    for line in lines:
        stripped = line.strip()
        if stripped == "[binary]":
            in_binary = True
            out.append(line)
            continue
        if in_binary and stripped.startswith("[") and not stripped.startswith("[["):
            out.append(pin_block)
            out.append("\n")
            in_binary = False
            inserted = True
        out.append(line)
    if not inserted:
        out.append("\n" + pin_block)
    return "".join(out)


def load_build_metadata(meta_dir: Path) -> dict[str, dict[str, dict]]:
    """Return {template_id: {platform: metadata_dict}}."""
    by_template: dict[str, dict[str, dict]] = {}
    for path in sorted(meta_dir.rglob("meta-*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        tid = data["template_id"]
        plat = data["platform"]
        if not SHA256_RE.match(data["binary_sha256"]):
            fail(f"Bad binary_sha256 in {path}")
        if not SHA256_RE.match(data["archive_sha256"]):
            fail(f"Bad archive_sha256 in {path}")
        by_template.setdefault(tid, {})[plat] = data
    return by_template


def verify_dist(dist_dir: Path, pub_path: Path, expected_key_id: str | None) -> None:
    validate_public_key(pub_path, expected_key_id)
    manifest_path = dist_dir / "manifest.json"
    sig_path = dist_dir / "manifest.json.minisig"
    if not manifest_path.is_file():
        fail(f"Missing {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1:
        fail("manifest.json schema_version must be 1")
    items = manifest.get("templates")
    if not isinstance(items, list) or not items or len(items) > 128:
        fail("manifest.json templates must be a non-empty list (<= 128)")
    seen_ids: set[str] = set()
    for item in items:
        if item.get("icon_png_base64") is not None:
            fail("Expected icon_png_base64 = null")
        doc = validate_template_toml(item["toml"], require_pins=True)
        tid = doc["template"]["id"]
        if tid in seen_ids:
            fail(f"Duplicate template id {tid} in manifest.json")
        seen_ids.add(tid)
    if sig_path.is_file():
        sig_lines = [l.strip() for l in sig_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        if len(sig_lines) != 4:
            fail(f"Unexpected minisig line count: {len(sig_lines)}")
        sig_raw = base64.b64decode(sig_lines[1])
        if len(sig_raw) != 74 or sig_raw[:2] != b"ED":
            fail(f"Signature must be prehashed ED (74 bytes), got len={len(sig_raw)} alg={sig_raw[:2]!r}")
        res = subprocess.run(
            ["minisign", "-V", "-H", "-p", str(pub_path), "-m", str(manifest_path), "-x", str(sig_path)],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            fail(f"minisign -V -H verification failed: {res.stdout} {res.stderr}")
        print(f"OK: Verified manifest.json ({len(items)} templates) + Ed25519 prehashed signature")
    else:
        print(f"OK: Verified unsigned manifest.json ({len(items)} templates); signature not present yet")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validate-only", action="store_true", help="Validate sources.json, templates, and public key")
    parser.add_argument("--verify-dist", type=Path, help="Verify an existing dist directory (and signature if present)")
    parser.add_argument("--build-metadata-dir", type=Path, help="Directory containing meta-*.json from CI build matrix")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "dist", help="Output directory for dist files")
    parser.add_argument("--release-tag", default="latest", help="GitHub Release tag for artifact download URLs")
    parser.add_argument("--run-url", default="", help="GitHub Actions run URL recorded in artifacts.json")
    parser.add_argument("--require-pins", action="store_true", help="Fail if any package lacks built platform SHA-256 pins")
    parser.add_argument("--bump-version", default="", help="Optional override template version (SemVer) for all templates")
    args = parser.parse_args()

    sources = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
    pub_path = ROOT / sources["signing_key_file"]
    key_info = validate_public_key(pub_path, sources.get("signing_key_id"))

    if args.verify_dist:
        verify_dist(args.verify_dist, pub_path, sources.get("signing_key_id"))
        return

    if args.validate_only:
        for pkg in sources["packages"]:
            tpath = ROOT / pkg["template_path"]
            doc = validate_template_toml(tpath.read_text(encoding="utf-8"), require_pins=False)
            if doc["template"]["id"] != pkg["template_id"]:
                fail(f"Template id mismatch: {tpath} vs sources.json")
            if doc["binary"]["executable"] != pkg["binary_name"]:
                fail(f"Executable mismatch: {tpath} vs sources.json")
        print(
            f"OK: Validated {len(sources['packages'])} templates and signing key "
            f"{key_info['key_id']} ({key_info['minisign_public_key']})"
        )
        return

    if not args.build_metadata_dir:
        fail("--build-metadata-dir is required unless --validate-only or --verify-dist is used")

    meta_by_template = load_build_metadata(args.build_metadata_dir)
    repo = sources["repository"]
    release_base = (
        f"https://github.com/{repo}/releases/download/{args.release_tag}"
        if args.release_tag != "latest"
        else f"https://github.com/{repo}/releases/latest/download"
    )

    manifest_templates = []
    artifacts_packages = []
    sha_lines: list[tuple[str, str]] = []

    for pkg in sources["packages"]:
        tid = pkg["template_id"]
        tpath = ROOT / pkg["template_path"]
        raw_toml = tpath.read_text(encoding="utf-8")
        if args.bump_version:
            if not SEMVER_RE.match(args.bump_version):
                fail(f"Invalid --bump-version SemVer: {args.bump_version}")
            raw_toml = re.sub(
                r'(?m)^version = "[^"]+"$',
                f'version = "{args.bump_version}"',
                raw_toml,
                count=1,
            )

        plat_map = meta_by_template.get(tid, {})
        if args.require_pins and not plat_map:
            fail(f"No build metadata found for template {tid}")
        pins = {plat: info["binary_sha256"] for plat, info in sorted(plat_map.items())}
        final_toml = inject_pins(raw_toml, pins) if pins else raw_toml
        doc = validate_template_toml(final_toml, require_pins=args.require_pins)

        manifest_templates.append({"toml": final_toml, "icon_png_base64": None})

        platforms_out = {}
        for plat, info in sorted(plat_map.items()):
            archive_name = info["archive_name"]
            platforms_out[plat] = {
                "rust_target": info["rust_target"],
                "binary_filename": info["binary_filename"],
                "binary_sha256": info["binary_sha256"],
                "binary_size_bytes": info["binary_size_bytes"],
                "archive_filename": archive_name,
                "archive_sha256": info["archive_sha256"],
                "archive_size_bytes": info["archive_size_bytes"],
                "download_url": f"{release_base}/{archive_name}",
                "version_output": info.get("version_output", ""),
            }
            sha_lines.append((info["archive_sha256"], archive_name))
            sha_lines.append((info["binary_sha256"], f"bin/{plat}/{info['binary_filename']}"))

        artifacts_packages.append(
            {
                "template_id": tid,
                "template_version": doc["template"]["version"],
                "executable": pkg["binary_name"],
                "upstream_repo": pkg["upstream_repo"],
                "upstream_tag": pkg["upstream_tag"],
                "upstream_commit": pkg["upstream_commit"],
                "upstream_license": pkg["upstream_license"],
                "platforms": platforms_out,
            }
        )

    args.out_dir.mkdir(parents=True, exist_ok=True)
    manifest_obj = {"schema_version": 1, "templates": manifest_templates}
    manifest_bytes = (json.dumps(manifest_obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    manifest_path = args.out_dir / "manifest.json"
    manifest_path.write_bytes(manifest_bytes)

    artifacts_obj = {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repository": repo,
        "release_tag": args.release_tag,
        "build_run_url": args.run_url,
        "signing_key": key_info,
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "packages": artifacts_packages,
    }
    artifacts_bytes = (json.dumps(artifacts_obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    artifacts_path = args.out_dir / "artifacts.json"
    artifacts_path.write_bytes(artifacts_bytes)

    sha_lines.append((hashlib.sha256(manifest_bytes).hexdigest(), "manifest.json"))
    sha_lines.append((hashlib.sha256(artifacts_bytes).hexdigest(), "artifacts.json"))
    sha_lines.sort(key=lambda item: item[1])
    (args.out_dir / "SHA256SUMS.txt").write_text(
        "".join(f"{digest}  {name}\n" for digest, name in sha_lines),
        encoding="utf-8",
    )

    print(
        f"OK: Assembled {manifest_path} ({len(manifest_templates)} templates, "
        f"{sum(len(p['platforms']) for p in artifacts_packages)} platform binaries)"
    )


if __name__ == "__main__":
    main()
