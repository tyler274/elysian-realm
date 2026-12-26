#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Idempotent ~5-crate burst publisher and OIDC checklist generator (DAB-1649).

Security guarantees:
- CARGO_REGISTRY_TOKEN is read strictly into memory from the environment and
  never written to disk, echoed, logged, or placed in argv.
- Full cargo stderr (up to 1 MiB) is scanned for HTTP 429 retry-after headers;
  diagnostic text is never truncated before parsing.
- Already-published (crate, version) pairs are skipped idempotently.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

DEFAULT_BURST_SIZE = 5
MAX_BURST_SIZE = 5
DEFAULT_RETRY_AFTER_SECS = 60
MAX_RETRY_AFTER_SECS = 3600
MAX_STDERR_SCAN_BYTES = 1_048_576
_CRATE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_SEMVER_RE = re.compile(
    r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
_HTTP_429_RE = re.compile(
    r"(?:\b(?:http(?:/\d(?:\.\d)?)?|status|code|retry-after[^\n]{0,32})\D{0,16}429\b"
    r"|\b429\b[^\n]{0,24}(?:too many requests|rate[\s_-]*limit)"
    r"|\btoo many requests\b"
    r"|\brate[\s_-]*limit\b)"
)


def validate_package_name(name: str) -> bool:
    return bool(_CRATE_NAME_RE.match(name)) and ".." not in name


def validate_version(version: str) -> bool:
    return len(version) <= 64 and bool(_SEMVER_RE.match(version)) and ".." not in version


def clamp_retry_after(raw: int) -> int:
    if raw <= 0:
        return DEFAULT_RETRY_AFTER_SECS
    return min(raw, MAX_RETRY_AFTER_SECS)


def parse_http_429_retry_after(full_stderr: str) -> int | None:
    scan = full_stderr[:MAX_STDERR_SCAN_BYTES]
    low = scan.lower()
    if not _HTTP_429_RE.search(low):
        return None
    for pat in (r"retry-after[:=\s]+(\d+)", r"retry in\s+(\d+)"):
        m = re.search(pat, low)
        if m:
            return clamp_retry_after(int(m.group(1)))
    return DEFAULT_RETRY_AFTER_SECS


def validate_token_in_memory(token: str) -> bool:
    return 8 <= len(token) <= 256 and all(0x21 <= ord(c) <= 0x7E for c in token)


def chunk_bursts(items: list[dict], burst_size: int) -> list[list[dict]]:
    if not (1 <= burst_size <= MAX_BURST_SIZE):
        raise ValueError(f"burst_size must be in 1..={MAX_BURST_SIZE}")
    ordered = sorted(items, key=lambda x: (int(x["tier"]), str(x["repository"]), str(x["name"])))
    return [ordered[i : i + burst_size] for i in range(0, len(ordered), burst_size)]


def build_oidc_checklist(items: list[dict]) -> list[dict]:
    ordered = sorted(items, key=lambda x: (int(x["tier"]), str(x["repository"]), str(x["name"])))
    return [
        {
            "crate_name": item["name"],
            "repository": item["repository"],
            "workflow": item.get("workflow", "release.yml"),
            "tier": int(item["tier"]),
            "tier_zero_bootstrap": int(item["tier"]) == 0,
        }
        for item in ordered
    ]


def is_already_published(name: str, version: str, timeout_secs: float = 10.0) -> bool:
    if not validate_package_name(name):
        raise ValueError(f"invalid crate name: {name!r}")
    if not validate_version(version):
        raise ValueError(f"invalid crate version: {version!r}")
    url = f"https://crates.io/api/v1/crates/{name}/{version}"
    req = urllib.request.Request(url, headers={"User-Agent": "elysian-burst-publish/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
            return resp.status == 200
    except urllib.error.HTTPError as err:
        if err.code == 404:
            return False
        raise


def publish_with_retry(
    manifest_path: pathlib.Path,
    package_name: str,
    version: str,
    token: str,
    max_retries: int = 3,
) -> str:
    if not validate_package_name(package_name):
        raise ValueError(f"invalid crate name: {package_name!r}")
    if not validate_version(version):
        raise ValueError(f"invalid crate version: {version!r}")
    if not validate_token_in_memory(token):
        raise RuntimeError("CARGO_REGISTRY_TOKEN missing or invalid (value not logged)")
    if is_already_published(package_name, version):
        return "skipped"

    env = dict(os.environ)
    env["CARGO_REGISTRY_TOKEN"] = token
    for attempt in range(max_retries + 1):
        proc = subprocess.run(
            ["cargo", "publish", "--manifest-path", str(manifest_path), "-p", package_name, "--locked"],
            env=env,
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            return "published"
        retry_after = parse_http_429_retry_after(proc.stderr)
        if retry_after is not None and attempt < max_retries:
            time.sleep(retry_after)
            continue
        if "already exists" in proc.stderr.lower() or "already uploaded" in proc.stderr.lower():
            return "skipped"
        raise RuntimeError(f"cargo publish failed for {package_name} (rc={proc.returncode})")
    raise RuntimeError(f"exhausted HTTP 429 retries for {package_name}")


def self_test() -> int:
    # Full stderr 429 parsing past 4 KiB prefix (no truncation).
    long_stderr = ("x" * 5000) + "\nerror: status 429 Too Many Requests\nretry-after: 95\n"
    assert parse_http_429_retry_after(long_stderr) == 95
    assert parse_http_429_retry_after("429 rate limit") == DEFAULT_RETRY_AFTER_SECS
    assert parse_http_429_retry_after("retry-after: 999999 429") == MAX_RETRY_AFTER_SECS
    assert parse_http_429_retry_after("Finished release") is None
    assert parse_http_429_retry_after("error[E0429]: spurious diagnostic") is None
    assert parse_http_429_retry_after("src/lib.rs:429:12 warning: unused") is None
    assert parse_http_429_retry_after("wrote 4290 bytes to archive") is None
    assert parse_http_429_retry_after("HTTP/2 429") == DEFAULT_RETRY_AFTER_SECS

    # Package name and version identifier allowlists reject traversal/flag injection.
    assert validate_package_name("elysian-cutover-preflight")
    assert not validate_package_name("-flag")
    assert not validate_package_name("../escape")
    assert not validate_package_name("a/b")
    assert not validate_package_name("")
    assert validate_version("0.1.0-alpha.1")
    assert not validate_version("../1.0.0")
    assert not validate_version("-1.0.0")
    assert not validate_version("1.0/2")
    assert not validate_version("1.0.0+bad..meta")

    # Token validation rejects bad chars/lengths without leaking values.
    assert validate_token_in_memory("synthetic-ok-token")
    assert not validate_token_in_memory("bad\ntoken")
    assert not validate_token_in_memory("short")

    # Burst chunking and OIDC checklist ordering across all 5 repos / 8 tiers.
    sample = [
        {"name": f"crate-{i}", "version": "0.1.0", "repository": "tyler274/Elysia", "tier": i % 8}
        for i in range(12)
    ] + [
        {"name": "elymalloc-core", "version": "3.8.3", "repository": "tyler274/ElyMalloc", "tier": 0},
        {"name": "philia093", "version": "0.0.31", "repository": "tyler274/PhiLia093", "tier": 0},
        {"name": "elyld", "version": "0.1.0", "repository": "tyler274/ElyLD", "tier": 0},
        {"name": "elysian-realm", "version": "0.1.0", "repository": "tyler274/elysian-realm", "tier": 0},
    ]
    bursts = chunk_bursts(sample, DEFAULT_BURST_SIZE)
    assert all(1 <= len(b) <= MAX_BURST_SIZE for b in bursts)
    assert sum(len(b) for b in bursts) == len(sample)
    oidc = build_oidc_checklist(sample)
    assert len(oidc) == len(sample)
    assert sum(1 for e in oidc if e["tier_zero_bootstrap"]) == 6
    print("SELF_TEST_OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--emit-oidc-checklist", type=pathlib.Path)
    ap.add_argument("--plan-json", type=pathlib.Path)
    ap.add_argument("--burst-size", type=int, default=DEFAULT_BURST_SIZE)
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if args.plan_json:
        items = json.loads(args.plan_json.read_text(encoding="utf-8"))
        bursts = chunk_bursts(items, args.burst_size)
        if args.emit_oidc_checklist:
            checklist = build_oidc_checklist(items)
            args.emit_oidc_checklist.write_text(json.dumps(checklist, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"burst_count": len(bursts), "total_crates": len(items)}))
        return 0
    ap.error("specify --self-test or --plan-json")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
