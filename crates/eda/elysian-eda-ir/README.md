# elysian-eda-ir

Pure-safe `#![no_std]` (`+ alloc`, `#![forbid(unsafe_code)]`) unified typed
RTL intermediate representation (RTLIR) for Elysia's clean-room EDA frontends
(`MIT OR Apache-2.0`).

Zero external runtime dependencies (`loom` is dev-only under `cfg(loom)`).

## Modules

- **`limits`:** fail-closed DoS, recursion-depth, bitvector-width, and
  allocation caps shared across `elysian-sv`, `elysian-vhdl`, and downstream
  synthesis passes.
- **`diag`:** source spans, severity tags, language origin, and bounded
  `DiagnosticSink`.
- **`ir`:** typed modules/entities, ports, signals, clock domains, 4-state
  literals, expressions, combinational/sequential processes, structural
  `Design::validate`, deterministic `format_canonical`, and lock-free
  `AtomicIrSessionGate`.

## Verification

- `#![cfg_attr(not(any(test, loom)), no_std)]`, `#![forbid(unsafe_code)]`,
  `#![warn(missing_docs)]`.
- Host unit tests, Miri Tree Borrows strict-provenance leak-ON checks,
  Loom DPOR (`#[cfg(all(test, loom))]`), zero-`kani::assume` Kani harnesses,
  and standalone Verus SMT invariants in
  `formal/verus/w84d_eda_ir_frontends.rs`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
