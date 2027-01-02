# M67.5 Desktop, Font, Media Codec, and Wayland/Keyboard Adoption Spec

- **Ticket**: `DAB-3674` (`M67.5`, Wave 34 Track `34D`)
- **Overlay module**: `nix/modules/elysian-rust-media-parsers.nix` (default `enable = false`)
- **Offline validation tests**: `scripts/test_m67_overlays.py`
- **Census mapping**: `scripts/audit-c-closures.py` (`RUST_PORT_REGISTRY`, lines 121-168 and 188-198)
- **Parent plan**: `docs/architecture/c-library-closure-reimplementation-plan.md` (lines 55-62)
- **Status**: **Spec and opt-in overlay ready; live C-ABI drop-in oracle and benchmarks `PendingLive`**

## 1. Purpose and Policy

This document defines the adopt-and-extend rollout specification for replacing
high-exposure desktop, font-shaping, image/video codec, and Wayland/keyboard C
shared libraries in NixOS closures without introducing bespoke unsafe parsers.

No runtime throughput, memory, latency, or per-package closure byte reductions
are claimed in this document. Baseline closure counts from
`docs/architecture/c-library-closure-reimplementation-plan.md` lines 12-15 remain:

- Cyrene L0 workstation host: `5,466` store paths (`1,065` `.so`-providing packages)
- Elysian L1 sub-host VM: `1,084` store paths (`401` `.so`-providing packages)

Per-SONAME blast-radius rankings and before/after delta measurements are
**`PendingLive`** via `scripts/audit-c-closures.py --system-path /run/current-system`.

## 2. Target Family Matrix (`M67.5` / `M66`)

| Family Key | Target SONAMEs | Strategy | Upstream / In-Tree Port | Nix Option Pair | C-ABI Oracle Status |
| --- | --- | --- | --- | --- | --- |
| `fontations` | `libfreetype.so.6`, `libfontconfig.so.1` | Adopt and extend | `fontations` (`skrifa` / `read-fonts`) | `enableFontations` / `fontationsPackage` | `PendingLive` |
| `harfrust` | `libharfbuzz.so.0` | Adopt and extend | `harfrust` | `enableHarfrust` / `harfrustPackage` | `PendingLive` |
| `rav1d` | `libdav1d.so.7`, `libavif.so.16` | Adopt and extend | `rav1d` | `enableRav1d` / `rav1dPackage` | `PendingLive` |
| `zune-jpeg` | `libjpeg.so.62`, `libjpeg.so.8` | Adopt and extend | `zune-jpeg` (C-ABI shim) | `enableZuneJpeg` / `zuneJpegPackage` | `PendingLive` |
| `png` | `libpng16.so.16` | Adopt and extend | `png` crate (C-ABI shim) | `enablePng` / `pngPackage` | `PendingLive` |
| `elysian-wayland-core` | `libwayland-client.so.0`, `libwayland-server.so.0` | In-tree build (`M66`, `DAB-3666`) | `crates/desktop/elysian-wayland-core` | `enableWaylandCore` / `waylandCorePackage` | `PendingLive` |
| `xkbcommon` | `libxkbcommon.so.0` | Adopt and extend / In-tree | `elysian-wayland-core` / `xkbcommon-rs` | `enableXkbcommon` / `xkbcommonPackage` | `PendingLive` |

### In-tree foundation reference

`crates/desktop/elysian-wayland-core/src/lib.rs` (lines 1-13) establishes the
zero-C-dependency `#![forbid(unsafe_code)]` foundation with bounded wire limits
(`WL_HEADER_BYTES = 8`, `MAX_WL_MSG_BYTES = 65536`, `MAX_WL_FDS_PER_MSG = 16`,
`MAX_WL_OBJECTS = 1024`). C-ABI `.so` export shims and `libwayland-*` symbol
version scripts remain follow-up work under `M66` (`DAB-3666`) and `M67.5`
(`DAB-3674`).

## 3. Staged NixOS Module Usage

The module defaults to `elysian.rustMediaParsers.enable = false`, ensuring zero
assertions, tmpfiles, `/etc` entries, packages, or environment changes when
imported alone.

```nix
{
  imports = [ ./nix/modules/elysian-rust-media-parsers.nix ];

  elysian.rustMediaParsers = {
    enable = true;
    overlayDir = "/run/elysian-media-overlay";
    exposeLdLibraryPath = false; # keep global loader unchanged during staged tests

    enableWaylandCore = true;
    waylandCorePackage = pkgs.elysian-wayland-core-cdylib;
  };
}
```

When enabled, the module emits:

- `systemd.tmpfiles.rules`: `d /run/elysian-media-overlay 0755 root root -`
- `/etc/elysian/rust-media-parsers.json`: deterministic manifest listing schema
  version, ticket (`DAB-3674`), milestone (`M67.5`), enabled families, and SONAMEs
- `ELYSIAN_MEDIA_OVERLAY_DIR` and per-family `ELYSIAN_MEDIA_*` flags (`"1"`/`"0"`)
- Optional `LD_LIBRARY_PATH` entry strictly when `exposeLdLibraryPath = true`

## 4. Security and Hardening Controls

1. **Path boundary denylist**: `isSafeAbsPath` in
   `nix/modules/elysian-rust-media-parsers.nix` enforces absolute non-root paths
   without `..`, `//`, `/./`, trailing `/`, or unsafe characters, and blocks
   `/dev`, `/etc`, `/boot`, `/proc`, `/sys`, `/tmp`, `/var/tmp`, `/home`,
   `/root`, `/nix/store`, `/rpool`, and `/var/lib/sbctl` case-insensitively on
   prefix boundaries.
2. **Allowlisted SONAME symlinking only**: `overlayPkg` links only the exact
   declared SONAMEs per enabled family and refuses symlink sources inside
   `<pkg>/lib/<soname>`.
3. **Fail-closed option assertions**: enabling any family without providing its
   matching `*Package` fails evaluation immediately.
4. **No silent global loader override**: `exposeLdLibraryPath` defaults to
   `false` so enabling the module never alters unrelated setuid or system
   binaries' dynamic library resolution.

## 5. Acceptance Gates Before Enabling Any Family by Default

All gates below are **`PendingLive`** for every family in Section 2:

1. **Symbol & SONAME parity**: ELF `DT_SONAME`, exported symbols, and version
   script match the replaced C library (following the `libsystemd.map` and
   `libpipewire-0.3.map` pattern).
2. **Differential corpus oracle**: bit-identical or spec-equivalent decoding
   and shaping against reference C libraries across valid, boundary, and
   malformed/fuzzed inputs (fonts, AV1/AVIF, JPEG, PNG, Wayland wire frames,
   XKB keymaps).
3. **Memory-safety & fuzzing**: `#![forbid(unsafe_code)]` core parsers with
   bounded allocations and zero crashes/hangs under malformed input corpora.
4. **Closure delta proof**: before/after `scripts/audit-c-closures.py` JSON
   comparison on both Cyrene L0 and Elysian L1 confirming real closure reduction
   and zero unexpected C-library regressions.
5. **Static zero-C check**: confirm `cargo run --offline -p xtask -- audit-zero-c-elf` and
   `scripts/check-zero-c-deps.py` stay green for workspace Rust targets.
