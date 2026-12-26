# Chapter 21. Hardened Gaming Stack (`elysian.gaming.vodka`)

> **Status:** `[In Progress]` (`elysian-vodka-check` policy and launcher); physical anti-cheat/GPU runs remain `[hardware-blocked: DAB-638]`.

Wave 41 Track `41G.1` (`DAB-748`, `Refs DAB-740`, `Refs DAB-741`) adds an
opt-in, clean-room NixOS module, pure-safe readiness and integrity verifier, and
sandboxed launcher oracle supporting user-supplied `skuza-oss/vodka` game
titles.

## 21.1. Clean-Room and Asset Policy

- **License:** All files in `nix/modules/vodka.nix`,
  `crates/elysian-vodka-check/`, and `nix/packages/vodka-oracle/` are
  dual-licensed `MIT OR Apache-2.0`.
- **Zero GPL-3.0 code:** No source code is copied from `skuza-oss/vodka`.
- **User-supplied title policy:** This repository ships zero game assets, zero
  save files, zero shader caches, and zero proprietary SDK binaries. Users
  supply their own game installation directory (`gameDir`) and optional
  `SHA256SUMS.txt` integrity manifest.

## 21.2. Architecture

| Artifact | Purpose |
| --- | --- |
| `nix/modules/vodka.nix` | Opt-in `elysian.gaming.vodka.*` NixOS module (`enable = false` default) configuring kernel limits, `/dev/ntsync`, PipeWire low latency, HID/uinput rules, GPU presets, Tauri Linux deps, and the `elysian-vodka-run` bubblewrap wrapper |
| `crates/elysian-vodka-check/` | Standalone `#![forbid(unsafe_code)]`, zero-dependency Rust crate providing GPU/Vulkan/system readiness checks, FIPS 180-4 SHA-256 + fail-closed `SHA256SUMS.txt` verification, and bubblewrap mount policy validation |
| `nix/packages/vodka-oracle/` | Headless verification oracle exercising `self-test`, live unprivileged `bubblewrap` confinement, and live `vulkaninfo` parsing |

## 21.3. Hardened Runtime Defaults

- **Kernel and limits:** `vm.max_map_count = 2147483642`, `nofile` soft/hard
  `524288`, `ntsync` and `uinput` kernel modules loaded.
- **Audio and input:** PipeWire low-latency quantum (`256/48000`), `SDL3`
  Wayland-first video driver (`SDL_VIDEODRIVER=wayland,x11`), and `uaccess`
  udev rules for `/dev/ntsync`, `/dev/uinput`, Sony PlayStation (`054c`), and
  Microsoft Xbox (`045e`) `hidraw` devices.
- **GPU presets:**
  - **NVIDIA:** `DXVK_ENABLE_NVAPI=1`, `PROTON_ENABLE_NVAPI=1`, persistent
    shader cache, and optional `VKD3D_CONFIG=dxr,dxr11` when `enableDxr = true`.
  - **AMD RDNA 2/3/4:** `LARP_AMD_GLASS_PREPASS=1` guardrail and
    `RADV_PERFTEST=gpl`.
- **Sandboxed launcher (`elysian-vodka-run`):**
  - Verifies `SHA256SUMS.txt` fail-closed before launch (rejecting absolute
    paths, `..` traversal, backslashes, duplicate paths, and digest
    mismatches).
  - Mounts `gameDir` strictly read-only (`--ro-bind`) inside an unprivileged
    `bubblewrap` namespace (`--unshare-all --die-with-parent --new-session`).
  - Never exposes `~/.ssh`, `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`,
    `/var/lib/sbctl`, `/boot`, `/root`, or `/proc/kcore`.
  - Supports an optional timestamped ZFS snapshot of `saveDir`'s dataset prior
    to launch.

## 21.4. `Elysia` Kernel Roadmap Hook

Future bare-metal `Elysia` kernel integration will expose native `/dev/ntsync`
wait-multiple semantics alongside the `drm*` / Vulkan compute stack so
sandboxed Wine/Proton workloads can execute without falling back to slower
userspace synchronization or CPU software rasterizers. Bare-metal NVIDIA/AMD
hardware gaming validation remains blocked on physical GPU bring-up
(`DAB-638`).

## 21.5. Verification Scope

- `crates/elysian-vodka-check`: `#![forbid(unsafe_code)]`, zero external deps,
  unit tests, Miri strict-provenance Tree Borrows with leak detection enabled,
  and zero-`kani::assume` Kani proofs covering readiness gating, mount policy
  confinement, `SHA256SUMS.txt` path safety, and constant-time digest
  comparison.
- `nix/modules/vodka.nix`: evaluated against pinned `nixos-unstable` with
  `allowUnfree = false` across `default-off`, `enabled-nvidia`, `enabled-amd`,
  `sandbox-bwrap`, and negative assertion cases.
- `nix/packages/vodka-oracle`: exercises `elysian-vodka-check self-test`, live
  unprivileged `bubblewrap` confinement (read-only game dir + blocked sensitive
  host paths), and live `vulkaninfo` parsing (honestly rejecting CPU
  `llvmpipe`).
- Note: this chapter is standalone documentation and is not yet linked from
  `docs/book/src/SUMMARY.md` to avoid cross-track merge conflicts.
