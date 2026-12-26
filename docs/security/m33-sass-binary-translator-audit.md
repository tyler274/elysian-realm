# Milestone M33 Independent Purple-Team Security & Clean-Room IP Audit

`Refs DAB-1609`, `Refs DAB-1213`.

Strict separation-of-duties adversarial security and clean-room IP audit of the
merged Milestone M33 SASS binary translator stack on `tyler274/elysian-realm`
`main` (`f6f9a291`), paired with the pure-safe `#![no_std]` (`+ alloc`),
`#![forbid(unsafe_code)]` auditor crate `crates/elysian-sass-audit/` and
standalone Verus proof `formal/verus/sass_translator_security.rs`.

## 1. Audited Crates & Clean-Room IP Scan

| Crate | LOC (`src/*.rs`) | `unsafe` Hits | Vendor Blobs / Decrypted Tables |
| --- | ---: | ---: | ---: |
| `elysian-cubin-elf` | bounds-checked `no_std` | `0` | `0` |
| `elysian-sass-ir` | pure IR `no_std` | `0` | `0` |
| `elysian-sass-decode` | synthetic tags `0x0010..=0x0060` | `0` | `0` |
| `elysian-sass-lift` | CFG/SSA/SPIR-V 1.6 `no_std` | `0` | `0` |
| `elysian-sass-opt` | 4 passes `no_std` | `0` | `0` |
| `elysian-cuda-ml-libs` | Tier-1 ML + NCCL | `0` | `0` |

Total scanned across all six crates: **`11,079` lines**, **`0` `unsafe`**, **`0`
GPL/LGPL/CDDL licenses**, **`0` vendor binary blobs**, **`0` decrypted opcode
tables**, **`0` `kani::assume(` calls**, **`0` em dashes**. The 4 regex hits
for license/proprietary words were all doc-comment disclaimers asserting the
absence of proprietary vendor headers/blobs.

## 2. Adversarial Security Surface Checks

1. **ELF64 / Fatbin Truncation & Integer Overflow (`elysian-cubin-elf`)**:
   - `parse_cubin_elf64` verifies `ELF64_HEADER_LEN = 64`, `ELF_CLASS_64`,
     `ELF_DATA_LSB`, `EM_CUDA = 190`, `e_shnum <= MAX_ELF_SECTIONS (1024)`,
     `e_shstrndx < e_shnum`, `checked_mul`/`checked_add` on section tables and
     section bodies, and bounded NUL-terminated section names (`<= 256`).
   - `parse_fatbin` enforces `FATBIN_MAGIC`, `FATBIN_VERSION = 1`,
     `MAX_FATBIN_ENTRIES = 128`, `FATBIN_ENTRY_MIN_HEADER_LEN = 64`, rejects
     simultaneous LZ4 + Zstd flags, and bounds `compressed_size <= padded_payload_len`.
2. **LZ4 / Zstd Compression Bombs (`elysian-cubin-elf/src/compress.rs`)**:
   - `check_decompression_budget` enforces `MAX_COMPRESSED_BYTES = 4 MiB`,
     `MAX_DECOMPRESSED_BYTES = 16 MiB`, and `MAX_COMPRESSION_RATIO = 64` with
     `checked_mul`.
   - `parse_zstd_frame_header` checks `window_size <= 64 MiB` and rejects
     `reserved != 0` and truncated headers before returning
     `UnsupportedCompression`.
3. **`.nv.info` & Constant-Bank Bounds (`elysian-cubin-elf/src/elf64.rs`)**:
   - `parse_nv_info` caps total records at `MAX_NV_INFO_RECORDS = 4096`, rejects
     unknown `EIFMT_*` tags outside `1..=4`, and uses `checked_add` on `SVAL`
     payload slices.
4. **Malformed Opcodes & Stream Alignment (`elysian-sass-decode`)**:
   - `decode_stream` enforces 16-byte alignment (`SASS_INST_BYTES = 16`) and
     `MAX_DECODE_INSTS = 65_536`. Unknown opcode tags outside the clean-room
     synthetic namespace fail closed.
5. **BSSY/BSYNC CFG Nesting & Memory Bounds (`elysian-sass-lift`, `elysian-sass-opt`)**:
   - `check_structured_depth_push` caps nesting at `MAX_STRUCTURED_CFG_DEPTH = 64`
     and rejects unmatched/mismatched `BSSY`/`BSYNC` (`IrreducibleCfg`).
   - `check_workgroup_mem_safe` and `check_bda_mem_safe` enforce 4-byte alignment
     and overflow-safe `checked_add(4)` bounds; `WMMA` fails closed
     (`UnsupportedTensorOp`).
   - `elysian-sass-opt` caps input at `MAX_OPT_INSTRS = 16_384` and validates
     `inst.is_valid()` prior to running any rewrite pass.
6. **NCCL Collectives (`elysian-cuda-ml-libs/src/nccl.rs`)**:
   - Enforces `NCCL_MAX_RANKS = 64`, `NCCL_MAX_ELEMENTS = 1_048_576`,
     `root < num_ranks`, `checked_mul`, and `ReduceScatter` divisibility.

## 3. Non-Blocking Hardening Findings (`M33-1`..`M33-5`)

Zero blocking defects were found. Five concrete non-blocking hardening items
are recorded for follow-up:

- **`M33-1` (`elysian-cubin-elf/src/elf64.rs:239,284`)**: `e_shnum == 0` is
  accepted without checking `e_shoff == 0` (benign; returns empty module).
  Section iteration does not reject overlapping `.text.*` / `.nv.constant*` /
  `.nv.info` file ranges or `SHT_NULL` entries with non-zero `sh_size`.
- **`M33-2` (`elysian-cubin-elf/src/compress.rs:210-215,249`)**:
  `1u64.checked_shl(10 + exponent)` is safe (`10 + 31 = 41 < 64`) and capped at
  `64 MiB`. However, `content_size == 0` is accepted in single-segment Zstd
  headers, and `fatbin.rs` skips `uncompressed_size` sanity checks when
  `compression == CompressionKind::None`.
- **`M33-3` (`elysian-sass-decode/src/lib.rs:295-350`)**: `decode_inst_128`
  masks control bits to `[20:0]` without rejecting non-zero reserved bits
  `[31:21]` or `lo` bits `[63:60]`, and relies on callers checking
  `inst.is_valid()` to reject non-GPR `dst` operands.
- **`M33-4` (`elysian-cubin-elf/src/fatbin.rs:174-213`)**: `compressed_size`
  is decoded as `u32`; 64-bit fatbins exceeding `u32::MAX` are outside the
  4 MiB budget anyway, but Zstd frames lacking a Content Size field
  (`content_size == None`) skip verifying `uncompressed_size` against
  `MAX_DECOMPRESSED_BYTES` inside `decode_payload`.
- **`M33-5` (Cross-crate `elysian-sass-lift` + `elysian-cuda-ml-libs`)**:
  Host Vulkan dispatchers launching `PhysicalStorageBuffer64` shaders must
  validate `base_va != 0`, `base_va % 4 == 0`, and
  `base_va.checked_add(bound_bytes).is_some()` prior to dispatch.

## 4. Honestly Blocked Gates

| Gate | Status | Reason |
| --- | --- | --- |
| Live RTX 4090 / multi-GPU NCCL collectives | `[hardware-blocked]` | Physical GPU passthrough / NVLink fabric not attached |
| Upstream NVIDIA binary CUBIN/CUDA Samples corpus | `[env-blocked]` | External proprietary binaries excluded from clean-room repo |
