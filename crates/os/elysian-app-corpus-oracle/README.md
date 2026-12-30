# elysian-app-corpus-oracle

Clean-room, pure-Rust, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`
cross-OS binary corpus and automated L1/L2 app integration oracle (`DAB-3411`,
Milestone M49.4). Zero GPL/LGPL source code, copyrighted binaries, or vendor
blobs are committed in Git.

## Modes

- **Mode 1 (always-run CI)**: Deterministic, overflow-safe ELF64 (Linux:
  `uutils`, `git`, `rustc`, `PipeWire`, `systemd` clients), PE64 (Windows:
  DX12, DirectStorage, VEH, Wine/Proton, AAGL launcher prefix case-insensitivity
  and anti-tamper compatibility checks, `larp-more-better` black-box hook), and
  Mach-O 64 / Fat32 (macOS: `dyld4`, Darwin IPC, Metal-over-Vulkan) parsers with
  strict W^X segment/section validation.
- **Mode 2 (opt-in confined external release runner)**: Policy gate requiring
  explicit `opt_in = true`, separator-bounded sandbox path confinement
  (rejecting bare `"/"`, traversal, double slashes, control/DEL bytes, and
  protected host mounts case-insensitively), bounded runtime/memory/args, and
  honest `HardwareBlocked` reporting for unattached GPU silicon.

## Baseline

Current Mode 1 coverage and pending Mode 2 external / L1/L2 sandbox items are
recorded honestly in `tests/cross-os-app-corpus-baseline.json`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
