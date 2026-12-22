# elysian-compat-vbs

Pure-safe `#![no_std]` (`#![forbid(unsafe_code)]`) VBS/HVCI security-vs-performance profile matrix, VTL0/VTL1 NPT `W^X` red-team policy validator, and cross-OS/cross-arch binary header compatibility oracle (`DAB-304`, `DAB-406`).

## Features

- **VBS/HVCI profiles**: `Strict`, `Balanced`, `Gaming`, and `RtDeterministic` with explicit HVCI, VTL1 isolation, DMA IOMMU, signed-code, and JIT policy flags.
- **VTL0/VTL1 NPT `W^X` red-team validator**: rejects any simultaneous `write && execute` mapping, VTL1 privilege downgrades, unsigned kernel modules under HVCI, and unisolated DMA windows.
- **Cross-OS / cross-arch binary parsers**: bounded, overflow-safe header parsers for ELF64 (`x86_64`, `aarch64`, `riscv64`), PE32/PE32+ (`i386` WoW64, `x86_64`, `aarch64`, `ARM64EC`), and Mach-O 64 / Fat universal binaries (`x86_64`, `arm64`).
- **Compatibility matrix**: maps `(BinaryFormat, BinaryArch, HostArch, VbsProfile)` to execution/translation path and VBS allow/deny decisions.

## Verification

- `cargo fmt --all -- --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test`
- `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test`
- `cargo kani --solver cadical` (zero `kani::assume`)
- `formal/verus/vbs_compat_profile_invariants.rs` via `./scripts/run-verus.sh`

## License

Dual-licensed under `MIT OR Apache-2.0`.
