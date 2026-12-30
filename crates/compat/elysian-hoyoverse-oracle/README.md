# elysian-hoyoverse-oracle

Clean-room, pure-safe `#![no_std]` (with `alloc`) compatibility oracle for
Cyrene's 6 HoYoverse / AAGL Windows launcher profiles (`MIT OR Apache-2.0`,
`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, zero external/C runtime
dependencies).

## Integrity and License Firewall

- Zero anti-cheat bypass, evasion, patching, spoofing, or tampering.
- Zero GPL-3.0 AAGL source code copied.
- Zero copyrighted game assets, credentials, tokens, or proprietary binaries.
- Enforces authentic `M7.15` Lockdown, `/proc`, `sysfs`, and `uname` visibility.

## Launcher Profiles

- `anime-game-launcher`
- `anime-games-launcher`
- `honkers-railway-launcher`
- `honkers-launcher`
- `sleepy-launcher`
- `wavey-launcher`

## Modes

- **Mode 1 (`synthetic`)**: always-run CI and L1 synthetic suite validating 9
  subsystem contracts across all 6 profiles: `elysia-ntsync` Unity JobSystem
  wait ordering, `Fast-VEH` / `Dual-GS` TEB / `MEM_WRITE_WATCH` bounds,
  confined `VK_EXT_graphics_pipeline_library` disk cache under
  `/agents/elysian/host/cache/`, `elysia-drm` HDR10/VRR/pointer-lock pacing,
  Media Foundation to `elysian-libpipewire-abi` zero-xrun quantum bounds,
  DualSense/XInput RT `hidraw` hotplug, `elysia-zfs` case-insensitive prefix
  datasets, GTK4/TLS 1.3/HTTP2 launcher networking, and authentic `M7.15`
  visibility.
- **Mode 2 (`external`)**: opt-in confined black-box policy for user-owned
  local AAGL prefixes inside ZFS-cloned L1/L2 sandboxes. Skips cleanly when
  absent or not opted in, fails closed on integrity/path violations, and marks
  bare-metal RTX 4090 / DualSense silicon checks `[hardware-blocked: DAB-638]`.

## Verification

- Verus standalone model: `formal/verus/w101b_hoyoverse_oracle.rs` (`0`
  escapes) and manifest `formal/proof-manifest.d/w101b-hoyoverse-oracle.toml`.
- Kani bounded harnesses (`src/kani_proofs.rs`, `0` `kani::assume`).
- Loom DPOR concurrency tests (`src/loom_tests.rs`) and non-test `--cfg loom`.
- Miri Tree Borrows strict-provenance leak-ON checks.
- Dual-arch `no_std` builds (`x86_64-unknown-none`,
  `aarch64-unknown-none-softfloat`).
