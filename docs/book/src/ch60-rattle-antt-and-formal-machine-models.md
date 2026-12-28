# Chapter 60. Rattle, AnTT, and Formal Machine Models (`M50`)

Milestone M50 establishes a clean-room, `#![forbid(unsafe_code)]`,
`MIT OR Apache-2.0` foundation connecting reproducible Rattle `no_std`
compilation targets, AnTT Core-only axiom enforcement, and formal hardware and
firmware models for `x86_64`, `aarch64`, and UEFI 2.10+.

## 60.1 Milestone M50 Architecture (`M50.1`-`M50.7`)

| Track | Crate / Module | Highlight |
| --- | --- | --- |
| `M50.1` (`DAB-3414`) | `elysian-antt-bridge`, `nix/modules/elysian-antt.nix` | Clean-cache `antt-core --show` Core-only axiom gate and LSP framing |
| `M50.2` (`DAB-3418`) | `elynix/elynix-rattle` | Bounded `.rt` parser, linear token accounting, ghost erasure |
| `M50.3` (`DAB-3415`) | `elysian-x86-model-oracle` | `IA32_PAT`, BAR/MMIO, IOMMU DMA, SVM/VMCB, canonical VA/W^X oracle |
| `M50.4` (`DAB-3416`) | `elysian-aarch64-model` | `EL0`-`EL3`, Stage-1/2 MMU, GICv3, PAC/BTI/MTE, relaxed memory model |
| `M50.5` (`DAB-3417`) | `elysian-uefi-model` | Secure Boot `PK`/`KEK`/`dbx`/SBAT, PE32+/UKI W^X, `ExitBootServices`, TPM2 PCR |
| `M50.6` (`DAB-3419`) | `elysian-rattle-target`, `nix/modules/elysian-rattle.nix` | Freestanding dual-arch `no_std` targets and `ElyMalloc`/scrubber pilots |
| `M50.7` (`DAB-3420`) | `elysian-m50-audit` | Independent Purple-Team audit, zero-GPL/LGPL check, Zen 5 benchmarks |

## 60.2 Audit Summary (`M50.7`)

The independent audit (`docs/security/m50-rattle-antt-machine-models-audit.md`)
confirmed zero `CRITICAL`/`HIGH` findings and zero GPL/LGPL contamination across
all six M50 crates, recording five non-blocking `LOW` hardening notes:

1. `M50-01`: optional GOP non-zero `width`/`height` check (`#6450`).
2. `M50-02`: 32-bit BAR check testing `end_excl - 1 <= 0xFFFF_FFFF` (`#6456`).
3. `M50-03`: x86 oracle latch epoch wrap at `0x7FFF_FFFF` (`#6456`).
4. `M50-04`: optional implicit `PXN` for user-mapped `EL1` pages (`#6458`).
5. `M50-05`: Rattle ghost/non-ghost name shadowing and `rpool` dataset note (`#6473`).

## 60.3 Zen 5 `--release` Highlights

Measured on `AMD Ryzen 9 9950X3D` (`iters = 100000`, `VmHWM = 2984 KiB`, see
`docs/benchmarks/m50-rattle-antt-vs-rustc-lean.md`):

- `elysian_antt_bridge::validate_isolated_cache_dir`: `76.92 ns` warm.
- `elysian_antt_bridge::parse_show_output`: `17.50 ns` warm.
- `elysian_rattle_target::validate_target_spec`: `3.80 ns` (`x86_64`), `3.60 ns` (`aarch64`).
- `elysian_x86_model_oracle::validate_confined_path`: `26.92 ns` warm.
- `elysian_aarch64_model::mmu::translate_stage1`: `2.65 ns` warm.
- `elysian_uefi_model::tpm::sha256` (64 B): `348.61 ns` warm.
