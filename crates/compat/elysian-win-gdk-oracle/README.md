# elysian-win-gdk-oracle

Clean-room, pure-Rust, `#![cfg_attr(not(any(test, loom)), no_std)]` (`+ alloc`),
`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` Windows/GDK differential
oracle crate (`DAB-1720`, Milestone M39.5). Licensed `MIT OR Apache-2.0` with
zero GPL-3.0 code, zero binaries, zero vendor blobs, and zero external runtime
or C dependencies.

## Modes

- **Mode 1 (`mode1`)**: Always-run deterministic synthetic oracle exercising
  `elysian-win-abi`, `elysian-dx12-runtime`, and `elysian-win-io-haptics`
  end-to-end (PE64 header, Fast-VEH, Dual-GS TEB, `VirtualAlloc2`+WriteWatch,
  `ntsync`+IOCP, DX12 VRR/HDR/shader-cache, DirectStorage + denylist,
  WASAPI/DualSense haptics, `hidraw` triggers/rumble, Wayland pointer lock &
  XDG Portal).
- **Mode 2 (`mode2`)**: Confined opt-in external black-box runner policy for
  user-supplied unmodified upstream release binaries (strict SHA-256 check,
  read-only bind, isolated prefix under `/agents/elysian/host/tmp`, zero
  network or host-disk escape). Skips cleanly with `external_oracle_skipped`
  when absent.

## Modules

- `pe64`: Bounds-checked synthetic PE64 header parser/validator.
- `mode1`: Always-run synthetic end-to-end oracle suite.
- `mode2`: Confined Mode-2 black-box policy & SHA-256 validator.
- `latch`: Single-word lock-free absorbing `AtomicOracleLatch`
  (`#[cfg(all(test, loom))]`).
