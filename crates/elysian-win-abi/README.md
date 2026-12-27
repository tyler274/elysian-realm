# elysian-win-abi

Clean-room pure-safe (`#![forbid(unsafe_code)]`, `#![no_std]` + `alloc`) capability probe, `#[repr(C)]` ABI layout contracts, and automatic upstream Linux fallback router for Elysia's six native Windows/GDK primitives (`DAB-1717`, Milestone M39.2).

## Contents

- `src/caps.rs`: `WinAbiDescriptor`, `TebBasePair`, `WriteWatchRange`, and `ScanoutTimingDesc` (`#[repr(C)]` with compile-time `size_of`/`align_of`/`offset_of` checks), capability bitmasks (`CAP_*`), `negotiate_descriptor` routing table across `Elysia`, `Linux`, and `Unknown` hosts, plus bounded validators for VEH nesting depth, `VirtualAlloc2` placeholder ranges, and RT `hidraw` queue depth.
- `src/latch.rs`: single-word lock-free absorbing `AtomicWinAbiLatch` (`Acquire`/`AcqRel` CAS, Loom DPOR tested).
- `nix/modules/win-compat-runtime.nix`: opt-in zero-IFD NixOS module wiring Wine/Proton prefixes onto `elysia-ntsync`/IOCP, `elysia-zfs` `casesensitivity=insensitive` datasets, `elysian-libpipewire-abi` (`M38`), RT `hidraw`, and optional `ElyMalloc` with strict path and dataset assertions.

## Safety

- `#![forbid(unsafe_code)]` across the entire crate (`0` `unsafe` blocks, zero `unsafe-ratchet.json` changes).
- Clean-room `MIT OR Apache-2.0`; zero GPL/LGPL source or vendor blobs copied.
- Fail-closed negotiation: unknown hosts never select `ElysiaNative`, and invalid magic, ABI version, or unbounded depths/ranges are rejected.

## Status

- `[hardware-blocked]` End-to-end bare-metal DualSense RT `hidraw`, NVMe-to-VRAM P2P DirectStorage, and GPU HDR10/VRR direct-scanout verification track `DAB-638`.
- Formal verification: standalone Verus model `formal/verus/w98b_elysian_win_abi.rs`, Kani bounded model checking, Loom DPOR, and Miri Tree Borrows strict-provenance leak-ON tests.
