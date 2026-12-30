# elysian-riscv64-model

Clean-room pure-safe formal RISC-V 64 machine model (`RV64GC`, `RVV 1.0`, `Sv39`/`Sv48`/`Sv57`, `PMP`, S-mode trap delegation, `SBI v2.0`, and `riscv_hwprobe`) for Elysia (`DAB-3442`, Milestone M51.4).

## Contents

- `src/error.rs`: typed `ModelError` enum with fail-closed rejection categories.
- `src/isa.rs`: executable RV64GC subset, 32-bit instruction encoders/classifiers, register state (`x0` hardwired to `0`), and bounded single-step execution.
- `src/rvv.rs`: RVV 1.0 `vtype`/`VLMAX`/`vsetvl` calculation, `mstatus.VS` state machine, and vector context-switch validation.
- `src/mmu.rs`: `Sv39`, `Sv48`, and `Sv57` canonical VA checks, `satp` encoding, leaf/superpage PTE validation, `A`/`D`, `U`/`SUM`, `MXR`, and `W^X` enforcement.
- `src/pmp.rs`: Physical Memory Protection (`OFF`, `TOR`, `NA4`, `NAPOT`) address decoding, first-match precedence, M-mode lock rules, and S/U-mode default-deny enforcement.
- `src/trap.rs`: `U`/`S`/`M` privilege levels, `scause` encoding, `medeleg`/`mideleg` S-mode trap delegation, and non-escalating `sret`/`mret` return validation.
- `src/sbi.rs`: SBI v2.0 extension IDs, error codes, `BASE` probing, `TIME`, `IPI`, `RFENCE`, `HSM` hart state machine, and `SRST` dispatch.
- `src/hwprobe.rs`: `riscv_hwprobe` key/bitmask contract and bounded pair evaluation.
- `src/latch.rs`: single-word lock-free absorbing `AtomicRiscv64Latch` (`#[cfg(all(test, loom))]`).

## Safety

- `#![cfg_attr(not(any(test, loom)), no_std)]`, `#![forbid(unsafe_code)]`, zero runtime dependencies, zero `libc` or C dependencies.
- Clean-room `MIT OR Apache-2.0`; zero GPL/LGPL source copied.

## Verification

- Standalone Verus model: `formal/verus/m51_4_riscv64_model.rs`.
- Core Lean 4 certificate: `formal/lean/M51_4Riscv64Model.lean`.
- Assume-free Kani harnesses, Loom DPOR concurrency test, Miri Tree Borrows strict-provenance leak-ON tests, and baseline contract file `tests/riscv64-model-baseline.json`.
