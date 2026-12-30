# elysian-bt-macho

Pure-safe, `#![no_std]`, zero-dependency crate providing:

- `macho`: bounds-checked Mach-O 64 (`MH_MAGIC_64`) and Universal `FAT_MAGIC` /
  `FAT_MAGIC_64` slice parser with checked overlap and load-command validation.
- `dyld_commpage`: `dyld` shared-cache mapping table validator and Darwin
  64-bit commpage layout checks (`x86_64` and `arm64`).
- `bt_planner`: bidirectional `x86_64 <-> ARM64` translation planner covering
  `PR_SET_MEM_MODEL` TSO ordering, `4K <-> 16K` page-alignment emulation,
  Zen 5 AVX-512 <-> NEON/SVE2 vector width lowering, and LSE atomic lowering.

## Verification

- `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`.
- Host unit tests, Miri strict-provenance Tree Borrows with leak detection on,
  bounded zero-`kani::assume` Kani proofs, and unbounded Verus SMT proofs under
  `formal/verus/bt_macho_invariants.rs`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
