#!/usr/bin/env python3
"""Turnkey sandbox profile CLI and DX latency benchmark harness (DAB-1194).

Mirrors `crates/virt/elysian-hw-profiles/src/sandbox_profiles.rs` with zero
external dependencies. Default GPU mode is deterministic headless Lavapipe
with zero host X11/Wayland/nix-daemon socket exposure and no primary DRM card
node unless explicitly allowed.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

SANDBOX_CACHE_ROOT = "agents/elysian/cache"
BEVY_CACHE_SUBDIR = "agents/elysian/cache/bevy"
SHADER_CACHE_SUBDIR = "agents/elysian/cache/shaders"
SPIRV_CACHE_SUBDIR = "agents/elysian/cache/spirv"
CARGO_CACHE_SUBDIR = "agents/elysian/cache/cargo"
NIX_CACHE_SUBDIR = "agents/elysian/cache/nix"

MIN_SANDBOX_VCPUS = 1
MAX_SANDBOX_VCPUS = 64
MIN_SANDBOX_MEMORY_MIB = 256
MAX_SANDBOX_MEMORY_MIB = 131_072

SPAWN_TARGET_MS = 1_000
ROLLBACK_TARGET_MS = 200

VALID_GPU_MODES = ("lavapipe", "render-node", "venus", "primary-card")
PROFILE_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
REPO_SEG_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
UNSAFE_CACHE_CHARS = set("\\;|&$`<>()'\"")


class ProfileValidationError(ValueError):
    """Fail-closed sandbox profile validation error."""


@dataclasses.dataclass(frozen=True)
class HostSocketPolicy:
    allow_x11_socket: bool = False
    allow_wayland_socket: bool = False
    allow_primary_card: bool = False
    allow_nix_daemon: bool = False


@dataclasses.dataclass(frozen=True)
class SandboxCacheLayout:
    root: str = SANDBOX_CACHE_ROOT
    bevy: str = BEVY_CACHE_SUBDIR
    shaders: str = SHADER_CACHE_SUBDIR
    spirv: str = SPIRV_CACHE_SUBDIR
    cargo: str = CARGO_CACHE_SUBDIR
    nix: str = NIX_CACHE_SUBDIR

    def as_dict(self) -> Dict[str, str]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class SandboxProfile:
    id: str
    description: str
    repo: str
    gpu_mode: str
    sockets: HostSocketPolicy
    vcpus: int
    memory_mib: int
    caches: SandboxCacheLayout
    components: Tuple[str, ...]
    spawn_target_ms: int
    rollback_target_ms: int
    supports_render_node_opt_in: bool


CANONICAL_PROFILES: Tuple[SandboxProfile, ...] = (
    SandboxProfile(
        id="elysian-fields",
        description="Turnkey Bevy 0.20.1 + AccessKit, hsr_by_brando, and Voicebox sandbox",
        repo="tyler274/ElysianFields",
        gpu_mode="lavapipe",
        sockets=HostSocketPolicy(),
        vcpus=8,
        memory_mib=16_384,
        caches=SandboxCacheLayout(),
        components=(
            "ElysianFields (Bevy 0.20.1 + AccessKit)",
            "hsr-catalog-*",
            "hsr-compiler",
            "hsr-render",
            "hsr-audio-mcp",
            "Voicebox",
        ),
        spawn_target_ms=SPAWN_TARGET_MS,
        rollback_target_ms=ROLLBACK_TARGET_MS,
        supports_render_node_opt_in=True,
    ),
    SandboxProfile(
        id="elysia-kernel",
        description="Elysia Rust kernel build, formal proof, and Firecracker/QEMU harness",
        repo="tyler274/Elysia",
        gpu_mode="lavapipe",
        sockets=HostSocketPolicy(),
        vcpus=8,
        memory_mib=16_384,
        caches=SandboxCacheLayout(),
        components=("elysia-kernel", "sched", "vfs", "zfs", "zswap", "bpf"),
        spawn_target_ms=SPAWN_TARGET_MS,
        rollback_target_ms=ROLLBACK_TARGET_MS,
        supports_render_node_opt_in=False,
    ),
    SandboxProfile(
        id="philia093-uefi",
        description="PhiLia093 UEFI bootloader dual-arch build and headless OVMF + swtpm",
        repo="tyler274/PhiLia093",
        gpu_mode="lavapipe",
        sockets=HostSocketPolicy(),
        vcpus=4,
        memory_mib=8_192,
        caches=SandboxCacheLayout(),
        components=("philia093-boot", "bls", "eficore", "zfs", "ovmf-swtpm"),
        spawn_target_ms=SPAWN_TARGET_MS,
        rollback_target_ms=ROLLBACK_TARGET_MS,
        supports_render_node_opt_in=False,
    ),
    SandboxProfile(
        id="elyld-elymalloc",
        description="ElyLD linker and ElyMalloc allocator test, Miri, Loom, and Kani sandbox",
        repo="tyler274/ElyLD",
        gpu_mode="lavapipe",
        sockets=HostSocketPolicy(),
        vcpus=8,
        memory_mib=16_384,
        caches=SandboxCacheLayout(),
        components=("elyld", "libelyld", "elymalloc", "vma-core"),
        spawn_target_ms=SPAWN_TARGET_MS,
        rollback_target_ms=ROLLBACK_TARGET_MS,
        supports_render_node_opt_in=False,
    ),
    SandboxProfile(
        id="elysian-realm",
        description="Elysian Realm crates, CUDA-over-Vulkan compute, and Nix integration tests",
        repo="tyler274/elysian-realm",
        gpu_mode="lavapipe",
        sockets=HostSocketPolicy(),
        vcpus=8,
        memory_mib=16_384,
        caches=SandboxCacheLayout(),
        components=("elysian-cuda-vk", "elygit", "elysian-hw-profiles"),
        spawn_target_ms=SPAWN_TARGET_MS,
        rollback_target_ms=ROLLBACK_TARGET_MS,
        supports_render_node_opt_in=True,
    ),
    SandboxProfile(
        id="irontomb",
        description="Irontomb forge core, SQLite store, and shadow parity audit sandbox",
        repo="tyler274/irontomb",
        gpu_mode="lavapipe",
        sockets=HostSocketPolicy(),
        vcpus=4,
        memory_mib=8_192,
        caches=SandboxCacheLayout(),
        components=("irontomb-core", "irontomb-store", "irontomb-service"),
        spawn_target_ms=SPAWN_TARGET_MS,
        rollback_target_ms=ROLLBACK_TARGET_MS,
        supports_render_node_opt_in=False,
    ),
    SandboxProfile(
        id="calibre-voicebox",
        description="Calibre Voicebox TTS and audio pipeline sandbox",
        repo="tyler274/calibre-voicebox",
        gpu_mode="lavapipe",
        sockets=HostSocketPolicy(),
        vcpus=4,
        memory_mib=8_192,
        caches=SandboxCacheLayout(),
        components=("calibre-voicebox", "audio-pipeline", "tts-harness"),
        spawn_target_ms=SPAWN_TARGET_MS,
        rollback_target_ms=ROLLBACK_TARGET_MS,
        supports_render_node_opt_in=True,
    ),
    SandboxProfile(
        id="elysian-studio",
        description="Elysian Studio slicer and headless Vulkan Lavapipe UI parity sandbox",
        repo="tyler274/elysian-studio",
        gpu_mode="lavapipe",
        sockets=HostSocketPolicy(),
        vcpus=8,
        memory_mib=16_384,
        caches=SandboxCacheLayout(),
        components=("elysian-ui", "elysian-gpu", "elysian-slicer", "elysian-cli"),
        spawn_target_ms=SPAWN_TARGET_MS,
        rollback_target_ms=ROLLBACK_TARGET_MS,
        supports_render_node_opt_in=True,
    ),
    SandboxProfile(
        id="dabney-moe-website",
        description="DabneyMoeWebsite Leptos SSR/hydrate and WASM build sandbox",
        repo="tyler274/DabneyMoeWebsite",
        gpu_mode="lavapipe",
        sockets=HostSocketPolicy(),
        vcpus=4,
        memory_mib=8_192,
        caches=SandboxCacheLayout(),
        components=("ui", "web", "elysian-book-route", "wasm-hydrate"),
        spawn_target_ms=SPAWN_TARGET_MS,
        rollback_target_ms=ROLLBACK_TARGET_MS,
        supports_render_node_opt_in=False,
    ),
)

PROFILE_BY_ID: Dict[str, SandboxProfile] = {p.id: p for p in CANONICAL_PROFILES}


def is_valid_profile_id(profile_id: str) -> bool:
    return bool(PROFILE_ID_RE.match(profile_id))


def is_valid_repo(repo: str) -> bool:
    if "\x00" in repo or "\\" in repo:
        return False
    parts = repo.split("/")
    if len(parts) != 2:
        return False
    for seg in parts:
        if (
            not seg
            or seg in (".", "..")
            or seg.startswith(".")
            or seg.endswith(".")
            or ".." in seg
            or not REPO_SEG_RE.match(seg)
        ):
            return False
    return True


def is_safe_rel_cache_path(path: str, expected_prefix: str = SANDBOX_CACHE_ROOT) -> bool:
    if not path or len(path) > 256 or path.startswith("/") or path.endswith("/"):
        return False
    if path != expected_prefix and not path.startswith(expected_prefix + "/"):
        return False
    for seg in path.split("/"):
        if not seg or seg in (".", "..") or seg.lower() == ".zfs":
            return False
    for ch in path:
        if ord(ch) <= 0x20 or ord(ch) == 0x7F or ch in UNSAFE_CACHE_CHARS:
            return False
    return True


def validate_cache_layout(caches: SandboxCacheLayout) -> None:
    for field_name, val in caches.as_dict().items():
        if not is_safe_rel_cache_path(val, SANDBOX_CACHE_ROOT):
            raise ProfileValidationError(f"invalid cache path for {field_name}: {val!r}")


def resolve_gpu_mode(profile: SandboxProfile, requested: str) -> str:
    if requested not in VALID_GPU_MODES:
        raise ProfileValidationError(f"unknown gpu mode: {requested!r}")
    if requested == "lavapipe":
        return "lavapipe"
    if requested in ("render-node", "venus"):
        if not profile.supports_render_node_opt_in:
            raise ProfileValidationError(
                f"gpu mode {requested!r} is disallowed on profile {profile.id!r}"
            )
        return requested
    if not profile.sockets.allow_primary_card:
        raise ProfileValidationError(
            f"primary DRM card node denied on profile {profile.id!r}"
        )
    return "primary-card"


def validate_profile(profile: SandboxProfile) -> None:
    if not is_valid_profile_id(profile.id):
        raise ProfileValidationError(f"invalid profile id: {profile.id!r}")
    if not is_valid_repo(profile.repo):
        raise ProfileValidationError(f"invalid repo slug: {profile.repo!r}")
    if profile.sockets.allow_x11_socket or profile.sockets.allow_wayland_socket:
        raise ProfileValidationError("host X11/Wayland socket exposure is forbidden")
    if profile.sockets.allow_nix_daemon:
        raise ProfileValidationError("host nix-daemon socket exposure is forbidden")
    if profile.gpu_mode not in VALID_GPU_MODES:
        raise ProfileValidationError(f"unknown gpu mode: {profile.gpu_mode!r}")
    if profile.gpu_mode == "primary-card" and not profile.sockets.allow_primary_card:
        raise ProfileValidationError("primary DRM card node denied")
    if profile.gpu_mode in ("render-node", "venus") and not profile.supports_render_node_opt_in:
        raise ProfileValidationError("render-node/venus opt-in disallowed")
    if not (MIN_SANDBOX_VCPUS <= profile.vcpus <= MAX_SANDBOX_VCPUS):
        raise ProfileValidationError(f"vcpus out of bounds: {profile.vcpus}")
    if not (MIN_SANDBOX_MEMORY_MIB <= profile.memory_mib <= MAX_SANDBOX_MEMORY_MIB):
        raise ProfileValidationError(f"memory_mib out of bounds: {profile.memory_mib}")
    if not profile.components:
        raise ProfileValidationError("profile components must be non-empty")
    validate_cache_layout(profile.caches)


def gpu_runtime_plan(mode: str) -> Dict[str, object]:
    """Return declarative environment/device isolation plan for a validated GPU mode."""
    if mode == "lavapipe":
        return {
            "mode": "lavapipe",
            "vulkan_icd": "lvp_icd.json",
            "devices": [],
            "host_display_sockets": [],
            "deterministic_software_vulkan": True,
            "env": {
                "WGPU_BACKEND": "vulkan",
                "MESA_LOADER_DRIVER_OVERRIDE": "llvmpipe",
                "DISPLAY": "",
                "WAYLAND_DISPLAY": "",
            },
        }
    if mode == "render-node":
        return {
            "mode": "render-node",
            "vulkan_icd": "isolated-render-node",
            "devices": ["/dev/dri/renderD128"],
            "host_display_sockets": [],
            "deterministic_software_vulkan": False,
            "env": {
                "WGPU_BACKEND": "vulkan",
                "DISPLAY": "",
                "WAYLAND_DISPLAY": "",
            },
        }
    if mode == "venus":
        return {
            "mode": "venus",
            "vulkan_icd": "virtio_icd.json",
            "devices": ["/dev/dri/renderD128"],
            "host_display_sockets": [],
            "deterministic_software_vulkan": False,
            "env": {
                "WGPU_BACKEND": "vulkan",
                "VN_DEBUG": "",
                "DISPLAY": "",
                "WAYLAND_DISPLAY": "",
            },
        }
    raise ProfileValidationError(f"unsupported unprivileged gpu mode: {mode!r}")


def evaluate_dx_budget(
    spawn_target_ms: int,
    rollback_target_ms: int,
    measured_spawn_ms: Optional[float],
    measured_rollback_ms: Optional[float],
) -> Dict[str, str]:
    def check(target: int, measured: Optional[float]) -> str:
        if measured is None:
            return "unmeasured"
        return "pass" if target > 0 and measured < target else "fail"

    return {
        "spawn": check(spawn_target_ms, measured_spawn_ms),
        "rollback": check(rollback_target_ms, measured_rollback_ms),
    }


def materialize_cache_dirs(base_root: Path, layout: SandboxCacheLayout) -> List[str]:
    """Create canonical cache subdirectories inside base_root without escaping it.

    Walks every relative path segment without following symlinks and rejects any
    symlink segment or target resolving outside base_root or into `audit/`.
    """
    validate_cache_layout(layout)
    resolved_root = base_root.resolve()
    forbidden_audit = (resolved_root / "agents" / "elysian" / "audit").resolve()
    created: List[str] = []
    for rel in layout.as_dict().values():
        cur = resolved_root
        for seg in rel.split("/"):
            if seg.lower() == ".zfs" or seg in ("", ".", ".."):
                raise ProfileValidationError(f"unsafe cache path segment: {seg!r}")
            cur = cur / seg
            if cur.is_symlink():
                raise ProfileValidationError(f"symlink segment forbidden in cache path: {rel!r}")
            if cur.exists() and not cur.is_dir():
                raise ProfileValidationError(f"non-directory segment in cache path: {rel!r}")
            resolved_cur = cur.resolve()
            if resolved_cur != resolved_root and resolved_root not in resolved_cur.parents:
                raise ProfileValidationError(f"cache path escapes base root: {rel!r}")
            if resolved_cur == forbidden_audit or forbidden_audit in resolved_cur.parents:
                raise ProfileValidationError(f"cache path targets protected audit dir: {rel!r}")
            cur.mkdir(exist_ok=True)
        created.append(rel)
    return created


def run_dx_latency_bench(profile: SandboxProfile, iterations: int = 5) -> Dict[str, object]:
    """Measure local temp-dir clone (spawn) and snapshot restore (rollback) latency.

    This benchmark uses a local tempdir simulation to validate the harness and
    warm cache layout without requiring bare-metal ZFS microVM hardware.
    """
    iters = max(1, min(iterations, 50))
    spawn_samples_ms: List[float] = []
    rollback_samples_ms: List[float] = []

    with tempfile.TemporaryDirectory(prefix=f"elysian-dx-{profile.id}-") as tmp:
        root = Path(tmp)
        seed_ws = root / "seed"
        seed_ws.mkdir()
        (seed_ws / "Cargo.toml").write_text(
            f'[package]\nname = "{profile.id}"\nversion = "0.1.0"\n',
            encoding="utf-8",
        )
        for comp in profile.components:
            safe_name = re.sub(r"[^a-zA-Z0-9_-]+", "_", comp).strip("_") or "component"
            comp_dir = seed_ws / safe_name
            comp_dir.mkdir(exist_ok=True)
            (comp_dir / "state.txt").write_text("clean\n", encoding="utf-8")
        materialize_cache_dirs(seed_ws, profile.caches)

        snapshot = root / "snapshot"
        shutil.copytree(seed_ws, snapshot)

        for i in range(iters):
            live_ws = root / f"sandbox-{i}"
            t0 = time.perf_counter()
            shutil.copytree(snapshot, live_ws)
            spawn_samples_ms.append((time.perf_counter() - t0) * 1000.0)

            # Mutate the sandbox workspace, then roll back from the clean snapshot.
            (live_ws / "dirty-marker.txt").write_text(f"iter-{i}\n", encoding="utf-8")
            t1 = time.perf_counter()
            shutil.rmtree(live_ws)
            shutil.copytree(snapshot, live_ws)
            rollback_samples_ms.append((time.perf_counter() - t1) * 1000.0)
            shutil.rmtree(live_ws)

    spawn_median = round(statistics.median(spawn_samples_ms), 3)
    rollback_median = round(statistics.median(rollback_samples_ms), 3)
    budget = evaluate_dx_budget(
        profile.spawn_target_ms,
        profile.rollback_target_ms,
        spawn_median,
        rollback_median,
    )
    return {
        "profile": profile.id,
        "iterations": iters,
        "measurement_scope": "local_tempdir_sim",
        "hardware_note": (
            "[hardware-blocked: DAB-638] bare-metal ZFS microVM latency requires physical ElyOS boot"
        ),
        "spawn_target_ms": profile.spawn_target_ms,
        "rollback_target_ms": profile.rollback_target_ms,
        "spawn_median_ms": spawn_median,
        "spawn_max_ms": round(max(spawn_samples_ms), 3),
        "rollback_median_ms": rollback_median,
        "rollback_max_ms": round(max(rollback_samples_ms), 3),
        "budget_status": budget,
    }


def render_profile(profile: SandboxProfile, gpu_mode: str) -> Dict[str, object]:
    validate_profile(profile)
    resolved_gpu = resolve_gpu_mode(profile, gpu_mode)
    return {
        "id": profile.id,
        "description": profile.description,
        "repo": profile.repo,
        "gpu_mode": resolved_gpu,
        "gpu_plan": gpu_runtime_plan(resolved_gpu),
        "sockets": dataclasses.asdict(profile.sockets),
        "vcpus": profile.vcpus,
        "memory_mib": profile.memory_mib,
        "caches": profile.caches.as_dict(),
        "components": list(profile.components),
        "supports_render_node_opt_in": profile.supports_render_node_opt_in,
        "dx_budget": {
            "spawn_target_ms": profile.spawn_target_ms,
            "rollback_target_ms": profile.rollback_target_ms,
        },
    }


def _cross_check_rust_source() -> Optional[str]:
    script_dir = Path(__file__).resolve().parent
    rust_path = script_dir.parents[1] / "crates" / "elysian-hw-profiles" / "src" / "sandbox_profiles.rs"
    if not rust_path.is_file():
        return None
    text = rust_path.read_text(encoding="utf-8")
    rust_ids = re.findall(r'id:\s*"([a-z0-9-]+)"', text)
    py_ids = [p.id for p in CANONICAL_PROFILES]
    if rust_ids != py_ids:
        raise ProfileValidationError(
            f"profile ID mismatch between Python {py_ids} and Rust {rust_ids}"
        )
    return str(rust_path)


def run_self_check() -> Dict[str, object]:
    for profile in CANONICAL_PROFILES:
        validate_profile(profile)
        assert profile.gpu_mode == "lavapipe"
        assert not profile.sockets.allow_x11_socket
        assert not profile.sockets.allow_wayland_socket
        assert not profile.sockets.allow_primary_card
        assert not profile.sockets.allow_nix_daemon

    # Verify fail-closed rejection cases.
    base = PROFILE_BY_ID["elysia-kernel"]
    negative_cases = (
        dataclasses.replace(base, sockets=HostSocketPolicy(allow_x11_socket=True)),
        dataclasses.replace(base, sockets=HostSocketPolicy(allow_wayland_socket=True)),
        dataclasses.replace(base, sockets=HostSocketPolicy(allow_nix_daemon=True)),
        dataclasses.replace(base, gpu_mode="primary-card"),
        dataclasses.replace(base, gpu_mode="render-node"),
        dataclasses.replace(
            base,
            caches=SandboxCacheLayout(shaders="agents/elysian/cache/../escape"),
        ),
    )
    for bad in negative_cases:
        try:
            validate_profile(bad)
        except ProfileValidationError:
            pass
        else:
            raise ProfileValidationError(f"negative case unexpectedly passed: {bad!r}")

    checked_rust = _cross_check_rust_source()
    return {
        "status": "ok",
        "canonical_profile_count": len(CANONICAL_PROFILES),
        "negative_cases_rejected": len(negative_cases),
        "rust_source_cross_checked": checked_rust,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Elysian Realm sandbox profiles CLI (DAB-1194)")
    parser.add_argument("--list", action="store_true", help="List all canonical sandbox profiles")
    parser.add_argument("--profile", type=str, help="Inspect or benchmark a specific profile ID")
    parser.add_argument(
        "--gpu-mode",
        type=str,
        default="lavapipe",
        choices=VALID_GPU_MODES,
        help="GPU access mode (default: lavapipe)",
    )
    parser.add_argument(
        "--bench",
        action="store_true",
        help="Run DX spawn/rollback latency benchmark (local tempdir simulation)",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=5,
        help="Benchmark iterations (1..=50, default: 5)",
    )
    parser.add_argument(
        "--create-cache-dir",
        type=str,
        help="Materialize agents/elysian/cache/* inside this directory",
    )
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="Validate all canonical profiles, negative cases, and Rust source parity",
    )
    args = parser.parse_args(argv)

    try:
        if args.self_check:
            print(json.dumps(run_self_check(), indent=2, sort_keys=True))
            return 0
        if args.list:
            payload = {
                "count": len(CANONICAL_PROFILES),
                "profiles": [
                    {
                        "id": p.id,
                        "repo": p.repo,
                        "default_gpu_mode": p.gpu_mode,
                        "supports_render_node_opt_in": p.supports_render_node_opt_in,
                    }
                    for p in CANONICAL_PROFILES
                ],
            }
            print(json.dumps(payload, indent=2, sort_keys=True))
            return 0
        if not args.profile:
            parser.error("one of --list, --profile, or --self-check is required")
        profile = PROFILE_BY_ID.get(args.profile)
        if profile is None:
            raise ProfileValidationError(f"unknown profile: {args.profile!r}")

        result: Dict[str, object] = {"profile": render_profile(profile, args.gpu_mode)}
        if args.create_cache_dir:
            created = materialize_cache_dirs(Path(args.create_cache_dir), profile.caches)
            result["created_caches"] = created
        if args.bench:
            result["benchmark"] = run_dx_latency_bench(profile, iterations=args.iterations)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except ProfileValidationError as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
