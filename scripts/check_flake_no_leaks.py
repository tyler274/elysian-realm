#!/usr/bin/env python3
"""Zero-leak closure guard for exported elysian-realm NixOS modules and overlays.

Checks:
1. Zero hardcoded drive serials or `/dev/disk/by-id/*` literals across all
   `nix/modules/*.nix` and `nix/overlays/*.nix`.
2. Zero private keys, GitHub/API tokens, `/etc/zfs/keys/`, or `pat.token`
   literals across all `nix/modules/*.nix` and `nix/overlays/*.nix`.
3. Zero `/var/lib/sbctl` references in the newly consolidated modules
   (Wave 82A, DAB-1487). Pre-existing defensive blacklist entries in older
   sandboxing modules are not flagged here.
4. Zero `exposeHostNixDaemon` defaults set to `true`.
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from pathlib import Path

CONSOLIDATED_MODULES = (
    "nix/modules/elysian-agent-sandbox.nix",
    "nix/modules/elyos-github-runners.nix",
    "nix/modules/elysian-scheduler.nix",
    "nix/modules/rustc-elymalloc.nix",
    "nix/modules/agents-pool.nix",
    "nix/modules/world-rebuild.nix",
    "nix/modules/cyrene-live-iso-ai.nix",
    "nix/overlays/rustc-elymalloc.nix",
)

GLOBAL_FORBIDDEN: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("disk_by_id_serial", re.compile(r"/dev/disk/by-id/[^\s\"']+")),
    ("zfs_key_path", re.compile(r"/etc/zfs/keys/")),
    ("pat_token_path", re.compile(r"pat\.token")),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("github_token_literal", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("aws_key_literal", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("expose_daemon_default_true", re.compile(r"exposeHostNixDaemon\s*=.*?default\s*=\s*true\s*;", re.DOTALL)),
)

CONSOLIDATED_ONLY_FORBIDDEN: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sbctl_path", re.compile(r"/var/lib/sbctl")),
    ("hardcoded_personal_home", re.compile(r"/home/luluco")),
)

# Exact reviewed defensive denylist / usage placeholder lines (never real leaks).
ALLOWLISTED_LINES: frozenset[tuple[str, str, str]] = frozenset(
    {
        ("nix/modules/elysian-subhost-vm.nix", "pat_token_path", '"pat.token"'),
        (
            "nix/modules/live-usb.nix",
            "disk_by_id_serial",
            'echo "usage: elysian-install-nested-dev-env [--target-disk /dev/disk/by-id/...] [--state-dir DIR] [--key-path PATH] [--apply --confirm-erase]"',
        ),
    }
)


def _has_unallowlisted_match(rel: str, label: str, pattern: re.Pattern[str], text: str) -> bool:
    for line in text.splitlines():
        if pattern.search(line) and (rel, label, line.strip()) not in ALLOWLISTED_LINES:
            return True
    # Multi-line patterns (e.g., exposeHostNixDaemon = ... default = true;)
    if label == "expose_daemon_default_true" and pattern.search(text):
        return True
    return False


def scan_repo(repo_root: Path) -> list[str]:
    errors: list[str] = []
    targets: list[Path] = []
    for subdir in ("nix/modules", "nix/overlays"):
        d = repo_root / subdir
        if d.is_dir():
            targets.extend(sorted(d.rglob("*.nix")))

    for path in targets:
        rel = path.relative_to(repo_root).as_posix()
        text = path.read_text(encoding="utf-8")
        for label, pattern in GLOBAL_FORBIDDEN:
            if _has_unallowlisted_match(rel, label, pattern, text):
                errors.append(f"{rel}: forbidden pattern '{label}'")
        if rel in CONSOLIDATED_MODULES:
            for label, pattern in CONSOLIDATED_ONLY_FORBIDDEN:
                if _has_unallowlisted_match(rel, label, pattern, text):
                    errors.append(f"{rel}: forbidden consolidated-module pattern '{label}'")

    return errors


def self_test() -> int:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "nix" / "modules").mkdir(parents=True)
        (root / "nix" / "overlays").mkdir(parents=True)

        clean = root / "nix" / "modules" / "elysian-agent-sandbox.nix"
        clean.write_text('{ options.x = false; }\n', encoding="utf-8")
        assert scan_repo(root) == [], "expected clean fixture to pass"

        clean.write_text('disk = "/dev/disk/by-id/nvme-FAKE_TEST_0001";\n', encoding="utf-8")
        errs = scan_repo(root)
        assert any("disk_by_id_serial" in e for e in errs), errs

        clean.write_text('key = "/etc/zfs/keys/test.key";\n', encoding="utf-8")
        errs = scan_repo(root)
        assert any("zfs_key_path" in e for e in errs), errs

        clean.write_text('pki = "/var/lib/sbctl";\n', encoding="utf-8")
        errs = scan_repo(root)
        assert any("sbctl_path" in e for e in errs), errs

        clean.write_text('tok = "pat.token";\n', encoding="utf-8")
        errs = scan_repo(root)
        assert any("pat_token_path" in e for e in errs), errs

        clean.write_text(
            "exposeHostNixDaemon = lib.mkOption { default = true; };\n",
            encoding="utf-8",
        )
        errs = scan_repo(root)
        assert any("expose_daemon_default_true" in e for e in errs), errs

        # Exact allowlisted denylist line passes, while a real path still fails.
        clean.write_text("{ options.x = false; }\n", encoding="utf-8")
        subhost = root / "nix" / "modules" / "elysian-subhost-vm.nix"
        subhost.write_text('        "pat.token"\n', encoding="utf-8")
        assert scan_repo(root) == [], "expected exact allowlisted denylist line to pass"
        subhost.write_text('tok = "/run/secrets/pat.token";\n', encoding="utf-8")
        errs = scan_repo(root)
        assert any("pat_token_path" in e for e in errs), errs

    print("check_flake_no_leaks: self-test PASS")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    errors = scan_repo(args.root)
    if errors:
        for err in errors:
            print(f"LEAK: {err}", file=sys.stderr)
        print(f"check_flake_no_leaks: FAIL ({len(errors)} violation(s))", file=sys.stderr)
        return 1

    print(
        f"check_flake_no_leaks: PASS (0 violations across nix/modules and nix/overlays, "
        f"strict consolidated={len(CONSOLIDATED_MODULES)})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
