# elysian-cubin-elf

Pure-safe `#![no_std]` (`alloc`), `#![forbid(unsafe_code)]` CUDA fatbin
container, bounded LZ4/Zstd framing, ELF64 CUBIN parser, `.nv.info` /
`.nv.constant*` inspector, and 3-tier artifact router (`DAB-1603`, `M33`).

## Components

- `compress`: decompression-bomb budget guard (`MAX_DECOMPRESSED_BYTES`,
  `MAX_COMPRESSION_RATIO`), pure-safe LZ4 block decoder, and RFC 8878 Zstd
  frame header validator.
- `fatbin`: `0xBA55_ED50` fatbin container header and bounded entry table
  parser (PTX, ELF, LTO, SM arch, compression flags).
- `elf64`: bounds-checked ELF64 `EM_CUDA` (`190`) section parser extracting
  `.text.<kernel>`, `.nv.constant*`, and `.nv.info` EIATTR TLV records.
- `router`: deterministic 3-tier router (`NativeLibFastPath -> FatbinPtx ->
  StrippedSass`) plus lock-free absorbing `AtomicCubinCacheLatch`.

## Verification

- Standalone Verus proof: `formal/verus/w90a_cubin_elf.rs` (`fn main() {}`).
- Drop-in proof manifest: `formal/proof-manifest.d/w90a-cubin-elf.toml`.
- Bounded Kani harnesses (`src/kani_proofs.rs`, zero `kani::assume`).
- Exhaustive Loom DPOR tests (`src/loom_tests.rs`).

## License

Dual-licensed under `MIT OR Apache-2.0`. Clean-room implementation with zero
proprietary vendor blobs, opcode tables, or external runtime dependencies.
