# elysian-journald

Clean-room pure-safe Rust (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`)
structured journal ring core for ElyOS (`DAB-2002`, `M47.2`). Zero external
dependencies and zero copied LGPL/C code.

## Scope

- Structured append-only ring with monotonic sequence numbers.
- Bounded entry count, aggregate byte budget, message length, field count, and
  rotated segment archive.
- Control-byte sanitization on log messages and field values.
- Severity (`0..=7`), unit name, and structured key/value filtering.

## Formal verification

Covered by Verus (`formal/verus/m47_2_systemd_daemons.rs`), Lean 4
(`formal/lean/M47_2SystemdDaemons.lean`), zero-`kani::assume` Kani harnesses
(`src/kani_proofs.rs`), Loom `--cfg loom` check, and Miri Tree Borrows.
