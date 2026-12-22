# elysian-browser-compat-oracle

Standalone, zero-runtime-dependency (`#![forbid(unsafe_code)]`) Rust oracle for
Windows and macOS compiled browser and Electron usability predicates (`DAB-262`,
`DAB-257`).

## Modules

- `windows_pe`: PE/COFF header validation (`MZ`, `PE\0\0`, `e_lfanew` bounds,
  x86_64/ARM64 machine IDs, section alignment/non-overflow) and
  Wine/`ntsync`/SUD/DXVK capability gating (`DAB-262`).
- `macos_macho`: Mach-O 64-bit / universal header validation (`0xFEEDFACF`,
  `0xCAFEBABE`, CPU type, load-command bounds) and Darwin/Mach IPC,
  Metal-over-Vulkan, and ARM64<->x86_64 translation readiness (`DAB-257`).
- `ipc_gate`: GPU sandbox IPC bounds, differential browser/Electron usability
  verdicts, and epoch-tagged credit coordinator verified under Loom DPOR
  (`cfg(loom)`).

## Verification

- Host tests: `cargo test --target x86_64-unknown-linux-gnu`
- Loom DPOR: `LOOM_MAX_PREEMPTIONS=2 RUSTFLAGS="--cfg loom" cargo test --release --lib`
- Miri Tree Borrows (leak-ON): `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --lib`
- Kani (zero `kani::assume`): `cargo kani --solver cadical`
- Verus: `verus/browser_compat_invariants.rs`

## License

Dual-licensed under `MIT OR Apache-2.0`.
Repository: <https://github.com/tyler274/elysian-realm>
