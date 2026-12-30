# elysian-aarch64-model

Clean-room pure-safe formal AArch64 machine model (`EL0`-`EL3`, Stage-1/2 MMU, GICv3, PAC/BTI/MTE, ARMv8-A relaxed memory ordering) and Rattle AArch64 proving/backend specification (`DAB-3416`, Milestone M50.4).

## Contents

- `src/error.rs`: typed `ModelError` enum with fail-closed rejection categories.
- `src/exception.rs`: `EL0`-`EL3` privilege levels, `ESR_ELx` / `SPSR_ELx` encoding, `SVC`/`HVC`/`SMC` routing, and non-escalating `ERET` validation.
- `src/mmu.rs`: Stage-1 (`TTBR0_EL1`, `TTBR1_EL1`) and Stage-2 (`VTTBR_EL2`) translation validation for 4 KiB, 16 KiB, and 64 KiB granules with `WXN`, `UXN`, `PXN`, `S2AP`, `AF`, `T0SZ`/`T1SZ`, and PA width enforcement.
- `src/gicv3.rs`: GICv3 distributor/redistributor/CPU-interface (`GICD`/`GICR`/`ICC`) interrupt classes, priority masking, affinity validation, acknowledge (`IAR`), and `EOIR` lifecycle.
- `src/security.rs`: PAC pointer-authentication tag check model, ARMv8.5-BTI landing-pad matrix, and ARMv8.5-MTE 4-bit tag verification with `TCO` support.
- `src/memory_model.rs`: ARMv8-A relaxed memory barriers (`DMB`, `DSB`, `ISB`), `LDAR`/`STLR` ordering predicates, context-synchronization requirements, and `LDXR`/`STXR` exclusive pair checks.
- `src/rattle_backend.rs`: clean-room A64 32-bit instruction encoder and subset validator for Rattle MIR to A64 (`IsBuiltFromAArch64`), AAPCS64 stack/register contracts, and NEON/SVE `asm fn` contract validation.
- `src/latch.rs`: single-word lock-free absorbing `AtomicAArch64Latch` (`#[cfg(all(test, loom))]`).

## Safety

- `#![cfg_attr(not(any(test, loom)), no_std)]`, `#![forbid(unsafe_code)]`, zero runtime dependencies, zero `libc` or C dependencies.
- Clean-room `MIT OR Apache-2.0`; zero GPL/LGPL source copied.
- Note: PAC mixing in `src/security.rs` is a deterministic formal-model check, not a cryptographic QARMA implementation.

## Verification

- Standalone Verus model: `formal/verus/m50_4_aarch64_model.rs`.
- Core Lean 4 certificate: `formal/lean/M50_4AArch64Model.lean`.
- Assume-free Kani harnesses, Loom DPOR concurrency test, Miri Tree Borrows strict-provenance leak-ON tests, and baseline contract file `tests/aarch64-model-baseline.json`.
