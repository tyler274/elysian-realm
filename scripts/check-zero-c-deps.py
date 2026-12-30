#!/usr/bin/env python3
"""Enforce zero C / ``*-sys`` / ``cc`` dependencies for ``elygit*`` crates.

Parses ``Cargo.lock`` (stdlib ``tomllib`` only) and walks the transitive
dependency closure of every package matching ``--prefix`` (default: ``elygit``).
Fails closed if any reachable package is a known C build-time / FFI crate
(``cc``, ``bindgen``, ``cmake``, ``pkg-config``, ``autotools``, ``nasm-rs``,
``libgit2*``, ``libz*``, ``zstd-sys``, ``openssl-sys``, ``sqlite3-sys``, or any
``*-sys`` crate).

When a workspace ``Cargo.toml`` sits alongside ``Cargo.lock`` (or
``--workspace-root`` is given), every workspace member's manifest is inspected
so that ``cfg(loom)`` verification-only ``dev-dependencies`` named ``loom`` do
not cause false positives on root or transitive workspace DPOR test harnesses,
while every runtime, build, and non-``loom`` dev dependency closure reachable
from ``--prefix`` is audited in full.
"""

from __future__ import annotations

import argparse
import sys
import tomllib
from collections import deque
from pathlib import Path

FORBIDDEN_EXACT: frozenset[str] = frozenset(
    {
        "autotools",
        "bindgen",
        "cc",
        "clang-sys",
        "cmake",
        "curl-sys",
        "git2",
        "libgit2-sys",
        "libssh2-sys",
        "libz-ng-sys",
        "libz-sys",
        "nasm-rs",
        "openssl",
        "openssl-sys",
        "pkg-config",
        "sqlite3-sys",
        "zstd-sys",
    }
)

# Host-only formal verification harnesses allowed strictly inside
# [target.'cfg(loom)'.dev-dependencies] without tainting the runtime closure.
TEST_ONLY_LOOM_ALLOWLIST: frozenset[str] = frozenset({"loom"})


def is_forbidden_dep(name: str) -> bool:
    """Return True if ``name`` indicates a C toolchain or native ``*-sys`` crate."""
    lower = name.lower()
    return lower in FORBIDDEN_EXACT or lower.endswith("-sys")


def _dep_name(raw_dep: str) -> str:
    """Extract package name from a Cargo.lock dependency string."""
    # Formats: "foo", "foo 1.2.3", "foo 1.2.3 (registry+...)"
    return raw_dep.split(" ", 1)[0].strip()


def _parse_lock_graph(lock_path: Path) -> tuple[dict[str, set[str]], list[str]]:
    if not lock_path.is_file():
        return {}, [f"lockfile not found: {lock_path}"]
    try:
        data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return {}, [f"failed to parse {lock_path}: {exc}"]

    packages = data.get("package", [])
    if not isinstance(packages, list):
        return {}, [f"invalid [[package]] section in {lock_path}"]

    graph: dict[str, set[str]] = {}
    for pkg in packages:
        if not isinstance(pkg, dict) or "name" not in pkg:
            continue
        name = str(pkg["name"])
        deps = pkg.get("dependencies", [])
        if not isinstance(deps, list):
            continue
        graph.setdefault(name, set()).update(_dep_name(str(d)) for d in deps)
    return graph, []


def _walk_closure(
    roots: list[str],
    graph: dict[str, set[str]],
    direct_overrides: dict[str, set[str]] | None = None,
    manifest_errors: dict[str, list[str]] | None = None,
) -> tuple[list[str], dict[str, int]]:
    errors: list[str] = []
    stats = {"roots": len(roots), "closure_packages": 0, "violations": 0}
    seen: set[str] = set()
    queue: deque[tuple[str, list[str]]] = deque((r, [r]) for r in roots)
    while queue:
        cur, chain = queue.popleft()
        if cur in seen:
            continue
        seen.add(cur)
        if manifest_errors is not None and cur in manifest_errors:
            for err in manifest_errors[cur]:
                stats["violations"] += 1
                errors.append(f"{cur}: {err}")
        if is_forbidden_dep(cur):
            stats["violations"] += 1
            errors.append(f"forbidden C/sys dependency '{cur}' via {' -> '.join(chain)}")
        if direct_overrides is not None and cur in direct_overrides:
            neighbors = direct_overrides[cur]
        else:
            neighbors = graph.get(cur, set())
        for nxt in sorted(neighbors):
            if nxt not in seen:
                queue.append((nxt, chain + [nxt]))
    stats["closure_packages"] = len(seen)
    return errors, stats


def check_lockfile(lock_path: Path, prefix: str = "elygit") -> tuple[list[str], dict[str, int]]:
    """Inspect ``lock_path`` for forbidden C/sys deps reachable from ``prefix*``."""
    graph, parse_errors = _parse_lock_graph(lock_path)
    if parse_errors:
        return parse_errors, {"roots": 0, "closure_packages": 0, "violations": 0}

    roots = sorted(name for name in graph if name.startswith(prefix))
    if not roots:
        return (
            [f"no package matching prefix '{prefix}*' found in {lock_path}"],
            {"roots": 0, "closure_packages": 0, "violations": 0},
        )
    return _walk_closure(roots, graph)


def _manifest_dep_key(dep_alias: str, spec: object) -> str:
    if isinstance(spec, dict) and isinstance(spec.get("package"), str):
        return spec["package"]
    return dep_alias


def _is_loom_cfg(cfg: str) -> bool:
    return cfg.replace(" ", "") == "cfg(loom)"


def _extract_manifest_deps(manifest: dict[str, object]) -> tuple[set[str], list[str]]:
    """Return audited direct dep names and any direct forbidden dev-dep errors."""
    audited: set[str] = set()
    errors: list[str] = []

    for section in ("dependencies", "build-dependencies"):
        table = manifest.get(section)
        if isinstance(table, dict):
            for alias, spec in table.items():
                audited.add(_manifest_dep_key(str(alias), spec))

    dev_table = manifest.get("dev-dependencies")
    if isinstance(dev_table, dict):
        for alias, spec in dev_table.items():
            dep = _manifest_dep_key(str(alias), spec)
            audited.add(dep)

    targets = manifest.get("target")
    if isinstance(targets, dict):
        for cfg, cfg_table in targets.items():
            if not isinstance(cfg_table, dict):
                continue
            for section in ("dependencies", "build-dependencies"):
                table = cfg_table.get(section)
                if isinstance(table, dict):
                    for alias, spec in table.items():
                        audited.add(_manifest_dep_key(str(alias), spec))
            t_dev = cfg_table.get("dev-dependencies")
            if isinstance(t_dev, dict):
                for alias, spec in t_dev.items():
                    dep = _manifest_dep_key(str(alias), spec)
                    if is_forbidden_dep(dep):
                        errors.append(
                            f"forbidden C/sys dev-dependency '{dep}' under target '{cfg}'"
                        )
                    elif _is_loom_cfg(str(cfg)) and dep in TEST_ONLY_LOOM_ALLOWLIST:
                        continue
                    else:
                        audited.add(dep)

    return audited, errors


def check_workspace(
    workspace_root: Path,
    lock_path: Path | None = None,
    prefix: str = "elygit",
) -> tuple[list[str], dict[str, int]]:
    """Audit ``prefix*`` workspace members using manifests plus ``Cargo.lock``."""
    resolved_lock = lock_path if lock_path is not None else workspace_root / "Cargo.lock"
    graph, parse_errors = _parse_lock_graph(resolved_lock)
    if parse_errors:
        return parse_errors, {"roots": 0, "closure_packages": 0, "violations": 0}

    root_toml = workspace_root / "Cargo.toml"
    if not root_toml.is_file():
        return (
            [f"workspace manifest not found: {root_toml}"],
            {"roots": 0, "closure_packages": 0, "violations": 0},
        )
    try:
        ws_data = tomllib.loads(root_toml.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return (
            [f"failed to parse {root_toml}: {exc}"],
            {"roots": 0, "closure_packages": 0, "violations": 0},
        )

    members = ws_data.get("workspace", {}).get("members", [])
    if not isinstance(members, list):
        return (
            [f"invalid [workspace].members in {root_toml}"],
            {"roots": 0, "closure_packages": 0, "violations": 0},
        )

    member_manifests: list[Path] = []
    for pattern in members:
        pat = str(pattern)
        if pat == ".":
            if (workspace_root / "Cargo.toml").is_file():
                member_manifests.append(workspace_root / "Cargo.toml")
            continue
        member_manifests.extend(
            p / "Cargo.toml"
            for p in sorted(workspace_root.glob(pat))
            if (p / "Cargo.toml").is_file()
        )

    direct_overrides: dict[str, set[str]] = {}
    manifest_errors: dict[str, list[str]] = {}
    roots: list[str] = []
    errors: list[str] = []
    for m_path in member_manifests:
        try:
            m_data = tomllib.loads(m_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"failed to parse {m_path}: {exc}")
            continue
        pkg = m_data.get("package", {})
        if not isinstance(pkg, dict) or "name" not in pkg:
            continue
        name = str(pkg["name"])
        is_root = name.startswith(prefix)
        if name not in graph:
            if is_root:
                errors.append(f"workspace crate '{name}' missing from {resolved_lock}")
            continue
        audited, dep_errors = _extract_manifest_deps(m_data)
        if dep_errors:
            manifest_errors[name] = dep_errors
        direct_overrides[name] = audited
        if is_root:
            roots.append(name)

    roots = sorted(roots)
    if not roots and not errors:
        return (
            [f"no workspace package matching prefix '{prefix}*' found in {workspace_root}"],
            {"roots": 0, "closure_packages": 0, "violations": 0},
        )
    walk_errors, stats = _walk_closure(
        roots,
        graph,
        direct_overrides=direct_overrides,
        manifest_errors=manifest_errors,
    )
    errors.extend(walk_errors)
    stats["violations"] = sum(1 for e in errors if "forbidden C/sys" in e)
    return errors, stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify zero C / *-sys / cc dependencies in elygit* Cargo.lock closure."
    )
    parser.add_argument(
        "--lockfile",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "Cargo.lock",
        help="Path to Cargo.lock.",
    )
    parser.add_argument(
        "--workspace-root",
        type=Path,
        default=None,
        help="Workspace root containing Cargo.toml (defaults to lockfile parent if present).",
    )
    parser.add_argument(
        "--lockfile-only",
        action="store_true",
        help="Walk Cargo.lock directly without filtering cfg(loom) dev-dependencies.",
    )
    parser.add_argument(
        "--prefix",
        default="elygit",
        help="Root crate name prefix to audit (default: elygit).",
    )
    args = parser.parse_args(argv)
    lock_path = args.lockfile.resolve()
    ws_root = args.workspace_root.resolve() if args.workspace_root else lock_path.parent
    if not args.lockfile_only and (ws_root / "Cargo.toml").is_file():
        errors, stats = check_workspace(ws_root, lock_path=lock_path, prefix=args.prefix)
    else:
        errors, stats = check_lockfile(lock_path, prefix=args.prefix)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(
            f"zero-c-deps: FAILED ({len(errors)} error(s), "
            f"roots={stats['roots']}, closure={stats['closure_packages']})",
            file=sys.stderr,
        )
        return 1
    print(
        f"zero-c-deps: OK (roots={stats['roots']}, "
        f"closure={stats['closure_packages']}, violations=0)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
