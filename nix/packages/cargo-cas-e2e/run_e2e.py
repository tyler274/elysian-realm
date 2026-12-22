#!/usr/bin/env python3
"""Live multi-worktree integration suite for elynix-cargo-cas and elynix-mcp.

Exercises:
  1. 3 real parallel Rust worktrees compiling a multi-crate Cargo workspace
     via RUSTC_WRAPPER=elynix-cargo-cas (cold wt1 -> parallel warm wt2 & wt3).
  2. Cache hit rate >= 90% across warm worktrees.
  3. Measured CoW/hardlink disk deduplication savings on seeded targets.
  4. Byte-identical compiled output binaries across all 3 worktrees.
  5. Poisoned-blob injection test (verifies fail-closed rejection and rebuild).
  6. Live MCP JSON-RPC 2.0 stdio roundtrip (initialize, notifications/initialized,
     tools/list, cas_stats, worktree_gc, traversal refusal, and lsp_diagnostics
     against a deterministic LSP JSON-RPC peer).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any

SCHEMA = "elynix-cargo-cas-e2e/v1"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def unique_inode_bytes(root: Path) -> tuple[int, int]:
    """Returns (logical_bytes, unique_physical_bytes_by_inode)."""
    logical = 0
    seen: dict[tuple[int, int], int] = {}
    for p in root.rglob("*"):
        if p.is_file() and not p.is_symlink():
            st = p.stat()
            logical += st.st_size
            key = (st.st_dev, st.st_ino)
            if key not in seen:
                seen[key] = st.st_size
    return logical, sum(seen.values())


def write_sample_workspace(root: Path) -> None:
    """Writes a 4-crate Cargo workspace (3 libraries + 1 binary) with zero deps."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "Cargo.toml").write_text(
        '[workspace]\nresolver = "3"\nmembers = ["math", "fmtutil", "codec", "app"]\n',
        encoding="utf-8",
    )
    (root / "math").mkdir()
    (root / "math" / "Cargo.toml").write_text(
        '[package]\nname = "math"\nversion = "0.1.0"\nedition = "2024"\n',
        encoding="utf-8",
    )
    (root / "math" / "src").mkdir()
    (root / "math" / "src" / "lib.rs").write_text(
        "pub fn fib(n: u32) -> u64 {\n"
        "    let (mut a, mut b) = (0u64, 1u64);\n"
        "    for _ in 0..n { let t = a + b; a = b; b = t; }\n"
        "    a\n"
        "}\n",
        encoding="utf-8",
    )

    (root / "fmtutil").mkdir()
    (root / "fmtutil" / "Cargo.toml").write_text(
        '[package]\nname = "fmtutil"\nversion = "0.1.0"\nedition = "2024"\n',
        encoding="utf-8",
    )
    (root / "fmtutil" / "src").mkdir()
    (root / "fmtutil" / "src" / "lib.rs").write_text(
        'pub fn tag(label: &str, v: u64) -> String { format!("{label}={v}") }\n',
        encoding="utf-8",
    )

    (root / "codec").mkdir()
    (root / "codec" / "Cargo.toml").write_text(
        '[package]\nname = "codec"\nversion = "0.1.0"\nedition = "2024"\n'
        '[dependencies]\nmath = { path = "../math" }\n',
        encoding="utf-8",
    )
    (root / "codec" / "src").mkdir()
    (root / "codec" / "src" / "lib.rs").write_text(
        "pub fn checksum(n: u32) -> u64 { math::fib(n).wrapping_mul(0x9e3779b97f4a7c15) }\n",
        encoding="utf-8",
    )

    (root / "app").mkdir()
    (root / "app" / "Cargo.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2024"\n'
        '[dependencies]\nfmtutil = { path = "../fmtutil" }\ncodec = { path = "../codec" }\n',
        encoding="utf-8",
    )
    (root / "app" / "src").mkdir()
    (root / "app" / "src" / "main.rs").write_text(
        'fn main() { println!("{}", fmtutil::tag("ck", codec::checksum(20))); }\n',
        encoding="utf-8",
    )


def write_fake_lsp(path: Path) -> None:
    """Deterministic JSON-RPC 2.0 LSP peer emitting pull + publish diagnostics."""
    path.write_text(
        """#!/usr/bin/env python3
import json, sys

def read_msg():
    cl = None
    while True:
        line = sys.stdin.buffer.readline()
        if not line:
            return None
        s = line.decode("utf-8").strip()
        if not s:
            break
        if s.lower().startswith("content-length:"):
            cl = int(s.split(":", 1)[1].strip())
    if cl is None:
        return None
    body = sys.stdin.buffer.read(cl)
    return json.loads(body.decode("utf-8"))

def send_msg(obj):
    raw = json.dumps(obj).encode("utf-8")
    sys.stdout.buffer.write(f"Content-Length: {len(raw)}\\r\\n\\r\\n".encode("ascii") + raw)
    sys.stdout.buffer.flush()

while True:
    msg = read_msg()
    if msg is None:
        break
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        send_msg({"jsonrpc": "2.0", "id": mid, "result": {"capabilities": {"diagnosticProvider": True, "hoverProvider": True}}})
    elif method == "textDocument/diagnostic":
        uri = msg["params"]["textDocument"]["uri"]
        send_msg({"jsonrpc": "2.0", "method": "textDocument/publishDiagnostics", "params": {"uri": uri, "diagnostics": []}})
        send_msg({"jsonrpc": "2.0", "id": mid, "result": {"kind": "full", "items": []}})
    elif method == "textDocument/hover":
        send_msg({"jsonrpc": "2.0", "id": mid, "result": {"contents": "pub fn fib(n: u32) -> u64"}})
    elif method == "shutdown":
        send_msg({"jsonrpc": "2.0", "id": mid, "result": None})
    elif method == "exit":
        break
""",
        encoding="utf-8",
    )
    path.chmod(0o755)


def run_cargo_build(wt: Path, cas_bin: Path, cas_dir: Path, cargo_bin: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["RUSTC_WRAPPER"] = str(cas_bin)
    env["ELYX_CAS_DIR"] = str(cas_dir)
    env["CARGO_INCREMENTAL"] = "0"
    return subprocess.run(
        [cargo_bin, "build", "--workspace", "--offline"],
        cwd=wt,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def cas_stats(cas_bin: Path, cas_dir: Path) -> dict[str, Any]:
    p = subprocess.run(
        [str(cas_bin), "stats", "--cas-dir", str(cas_dir)],
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(p.stdout)


def validate_report(rep: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    if rep.get("schema") != SCHEMA:
        errs.append("bad schema")
    if not rep.get("all_ok"):
        errs.append("all_ok is false")
    if rep.get("warm_hit_rate", 0.0) < 0.90:
        errs.append(f"warm_hit_rate below 0.90: {rep.get('warm_hit_rate')}")
    if not rep.get("outputs_identical"):
        errs.append("output binaries differ across worktrees")
    if not rep.get("poison_rejected"):
        errs.append("poisoned blob was not rejected")
    if not rep.get("mcp_ok"):
        errs.append("mcp roundtrip failed")
    return errs


def run_e2e(cas_bin: Path, mcp_bin: Path, cargo_bin: str) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="elynix-cas-e2e-") as td:
        base = Path(td)
        cas_dir = base / "cas"
        wts = [base / f"wt{i}" for i in (1, 2, 3)]
        for wt in wts:
            write_sample_workspace(wt)

        # 1. Cold build in wt1.
        r1 = run_cargo_build(wts[0], cas_bin, cas_dir, cargo_bin)
        if r1.returncode != 0:
            raise RuntimeError(f"wt1 cold build failed:\n{r1.stderr}")
        s_after_cold = cas_stats(cas_bin, cas_dir)

        # 2. Seed wt2 and wt3 target trees using CoW/reflink/hardlink backend.
        seed2 = json.loads(
            subprocess.check_output(
                [
                    str(cas_bin),
                    "seed-target",
                    "--source",
                    str(wts[0] / "target"),
                    "--dest",
                    str(base / "seeded-wt2-target"),
                    "--worktree",
                    "wt2",
                    "--cas-dir",
                    str(cas_dir),
                ],
                text=True,
            )
        )
        logical_b, physical_b = unique_inode_bytes(base / "seeded-wt2-target")
        # Include source tree so we measure actual dedup between wt1 target and seeded copy.
        total_logical, total_physical = unique_inode_bytes(base)
        seed_logical = logical_b * 2
        dedup_savings = max(0, total_logical - total_physical)

        # 3. Parallel warm builds in wt2 and wt3 (empty target dirs -> real CAS hits!).
        with ThreadPoolExecutor(max_workers=2) as pool:
            f2 = pool.submit(run_cargo_build, wts[1], cas_bin, cas_dir, cargo_bin)
            f3 = pool.submit(run_cargo_build, wts[2], cas_bin, cas_dir, cargo_bin)
            r2, r3 = f2.result(), f3.result()
        if r2.returncode != 0 or r3.returncode != 0:
            raise RuntimeError(f"parallel warm build failed:\nwt2={r2.stderr}\nwt3={r3.stderr}")

        s_after_warm = cas_stats(cas_bin, cas_dir)
        warm_hits = s_after_warm["hits"] - s_after_cold["hits"]
        warm_misses = s_after_warm["misses"] - s_after_cold["misses"]
        warm_total = warm_hits + warm_misses
        warm_hit_rate = (warm_hits / warm_total) if warm_total > 0 else 0.0

        # 4. Byte-identical compiled binaries across all 3 worktrees.
        bins = [wt / "target" / "debug" / "app" for wt in wts]
        digests = [sha256_file(b) for b in bins]
        outputs_identical = len(set(digests)) == 1
        app_out = subprocess.check_output([str(bins[0])], text=True).strip()

        # 5. Poisoned-blob rejection test: corrupt a real blob, run verify + rebuild wt4.
        blob_files = [
            p for p in (cas_dir / "blobs").rglob("*") if p.is_file() and not p.name.endswith(".tmp")
        ]
        if not blob_files:
            raise RuntimeError("expected CAS blobs after cold build")
        victim = blob_files[0]
        victim.write_bytes(b"POISONED-CORRUPT-DATA")
        verify_rc = subprocess.run(
            [str(cas_bin), "verify", "--cas-dir", str(cas_dir)],
            text=True,
            capture_output=True,
            check=False,
        )
        poison_rejected = verify_rc.returncode != 0

        # Clean wt4 build must still succeed by rejecting the poisoned blob and recompiling.
        wt4 = base / "wt4"
        write_sample_workspace(wt4)
        r4 = run_cargo_build(wt4, cas_bin, cas_dir, cargo_bin)
        if r4.returncode != 0:
            raise RuntimeError(f"wt4 recovery build after poisoned blob failed:\n{r4.stderr}")
        s_final = cas_stats(cas_bin, cas_dir)
        poison_hit_rejected = s_final["poisoned_rejected"] > s_after_warm["poisoned_rejected"]

        # 6. Live MCP JSON-RPC 2.0 stdio roundtrip + LSP diagnostics peer.
        fake_lsp = base / "fake_lsp.py"
        write_fake_lsp(fake_lsp)
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "cas_stats", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "worktree_gc", "arguments": {"apply": False}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "lsp_diagnostics", "arguments": {"path": "math/src/lib.rs"}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "lsp_diagnostics", "arguments": {"path": "../../etc/passwd"}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "lsp_hover", "arguments": {"path": "math/src/lib.rs", "line": 0, "character": 7}}},
        ]
        stdin_data = "\n".join(json.dumps(r) for r in requests) + "\n"
        mcp_proc = subprocess.run(
            [
                str(mcp_bin),
                "--workspace",
                str(wts[0]),
                "--cas-dir",
                str(cas_dir),
                "--lsp-bin",
                sys.executable,
                "--lsp-arg",
                str(fake_lsp),
            ],
            input=stdin_data,
            text=True,
            capture_output=True,
            check=True,
        )
        replies = [json.loads(line) for line in mcp_proc.stdout.splitlines() if line.strip()]
        by_id = {r["id"]: r for r in replies}
        mcp_ok = (
            len(replies) == 7
            and len(by_id[2]["result"]["tools"]) == 9
            and by_id[3]["result"]["isError"] is False
            and by_id[4]["result"]["isError"] is False
            and by_id[5]["result"]["isError"] is False
            and by_id[6]["result"]["isError"] is True
            and by_id[7]["result"]["isError"] is False
        )

        # Clean up unused variable note.
        _ = (physical_b, seed_logical)

        report = {
            "schema": SCHEMA,
            "cold_misses": s_after_cold["misses"],
            "warm_hits": warm_hits,
            "warm_misses": warm_misses,
            "warm_hit_rate": round(warm_hit_rate, 4),
            "seed_backend": seed2["backend"],
            "seed_zero_copy": seed2["zero_copy_used"],
            "dedup_savings_bytes": dedup_savings,
            "unique_blob_count": s_after_warm["unique_blob_count"],
            "unique_blob_bytes": s_after_warm["unique_blob_bytes"],
            "saved_bytes": s_after_warm["saved_bytes"],
            "outputs_identical": outputs_identical,
            "app_output": app_out,
            "poison_rejected": poison_rejected and poison_hit_rejected,
            "poisoned_rejected_count": s_final["poisoned_rejected"],
            "mcp_ok": mcp_ok,
            "mcp_tools": len(by_id[2]["result"]["tools"]),
            "all_ok": (
                warm_hit_rate >= 0.90
                and outputs_identical
                and poison_rejected
                and poison_hit_rejected
                and mcp_ok
            ),
        }
        return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Live E2E suite for elynix-cargo-cas and elynix-mcp")
    ap.add_argument("--cas-bin", required=True, type=Path)
    ap.add_argument("--mcp-bin", required=True, type=Path)
    ap.add_argument("--cargo-bin", default="cargo")
    args = ap.parse_args(argv)
    rep = run_e2e(args.cas_bin.resolve(), args.mcp_bin.resolve(), args.cargo_bin)
    print(json.dumps(rep, indent=2))
    errs = validate_report(rep)
    if errs:
        for e in errs:
            sys.stderr.write(f"E2E FAIL: {e}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
