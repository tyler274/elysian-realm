# Milestone M50 Independent Soundness & Purple-Team Audit

- **Ticket**: `DAB-3420` (`M50.7`)
- **Separation of duties (`DAB-1213`)**: audited independently of the authors of `M50.1`-`M50.6` (`DAB-3414`..`DAB-3419`).
- **Base commit**: `9c12bc7268dc7ab93e0aaba0334b3b88360d85ce`
- **Harness**: `crates/elysian-m50-audit/` (`#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`)
- **Result**: **PASS** (0 `CRITICAL`/`HIGH` findings, 0 GPL/LGPL/vendor-blob contamination, 5 non-blocking `LOW` hardening notes, 1 `INFO` note).

## Audited Scope

All six M50 crates declare `MIT OR Apache-2.0` licensing (with `elynix-rattle`
inheriting `license.workspace = true` from `crates/elynix/Cargo.toml:25`),
`#![forbid(unsafe_code)]`, and zero external C or copyleft dependencies:

- `elysian-antt-bridge` (`M50.1`)
- `elynix/elynix-rattle` (`M50.2`)
- `elysian-x86-model-oracle` (`M50.3`)
- `elysian-aarch64-model` (`M50.4`)
- `elysian-uefi-model` (`M50.5`)
- `elysian-rattle-target` (`M50.6`)

## Findings Register

| ID | Severity | Location | Finding & Evidence |
| --- | --- | --- | --- |
| `M50-01` | `LOW` | `crates/elysian-uefi-model/src/handover.rs:112-118` | GOP framebuffer descriptor check validates `base != 0`, page alignment, and `fb.byte_len().is_some()`, but can optionally reject `width == 0 || height == 0` (`#6450`). |
| `M50-02` | `LOW` | `crates/elysian-x86-model-oracle/src/memory_bus.rs:175` | 32-bit PCI BAR check tests `bar.base > 0xFFFF_FFFF` rather than `end_excl - 1 > 0xFFFF_FFFF` (only reachable if `base == 0` and `size >= 8 GiB`, `#6456`). |
| `M50-03` | `LOW` | `crates/elysian-x86-model-oracle/src/latch.rs:89` | `epoch.saturating_add(1) & X86_ORACLE_EPOCH_MASK` wraps `0x7FFF_FFFF -> 0` without affecting absorbing `X86_ORACLE_FAULT_BIT` (`#6456`). |
| `M50-04` | `LOW` | `crates/elysian-aarch64-model/src/mmu.rs:236` | `EL1` execute check inspects explicit `pte.pxn` without implicit `PXN` when `pte.user` is set (optional ARMv8-A refinement, `#6458`). |
| `M50-05` | `LOW` | `crates/elynix/elynix-rattle/src/{parser,checker}.rs` | Ghost and non-ghost fields may share a name (ghost value remains erased in `lowering.rs`); `validate_zfs_dataset` does not block `rpool` if later passed to host mutators (`#6473`). |
| `M50-06` | `INFO` | `crates/elysian-rattle-target/src/lib.rs` | Freestanding `no_std` target specs, clean-cache `antt-core` binding, and Loom complementarity hold with zero `unsafe`. |

## Trust Boundaries Reviewed

1. **Clean-cache `antt-core` gate (`elysian-antt-bridge`, `elysian-rattle-target`)**:
   `validate_isolated_cache_dir` rejects non-isolated paths (such as `/tmp/*`);
   `verify_show_policy` enforces Core-only axioms and rejects `sorryAx` or
   non-Core axioms; `nix/modules/elysian-rattle.nix` defaults to `enable = false`
   with `offlineOnly = true` and `noBazelisk = true`.
2. **Rattle frontend-to-MIR boundary (`elynix-rattle`, `elysian-rattle-target`)**:
   bans partiality/escape tokens, enforces exact-once linear token accounting,
   erases ghost fields before lowering, and documents why stack/heap OOM runtime
   oracles and Loom relaxed-memory model checking remain necessary complements
   to static verification.
3. **Hardware/firmware models (`x86`, `aarch64`, `uefi`)**:
   enforces `IA32_PAT` UC-dominance, `M28.6` PCI denylist (`144d:a80a`/`144d:a80c`),
   IOMMU-domain DMA isolation, SVM VMCB/canonical VA/W^X checks, ARMv8-A
   `EL0`-`EL3` non-escalating `ERET`, `WXN`/`UXN`/`PXN`/`PAN`/`MTE`/`BTI`, and
   one-way UEFI `ExitBootServices(map_key)` + TPM2 PCR event-log verification.

## Unverified

- Cold 4-6h upstream Rattle bootstrap build from source (`elysian-rattle.nix`).
- Live external `antt-core` binary execution and live hardware execution of
  emitted AVX-512/NEON/SVE scrubbing assembly.
- Live `x86` reference simulator and `aarch64` silicon execution of the formal
  models (validated via pure-safe Rust + 5-tool formal gate in this PR).
