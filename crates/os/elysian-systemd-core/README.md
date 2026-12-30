# elysian-systemd-core

Clean-room pure-safe Rust (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`) core
library for ElyOS service management (`DAB-2001`, `M47.1`). Zero external
dependencies and zero copied LGPL/C code.

## Scope

- **Unit parser (`parser`)**: strict bounded parser for `.service`, `.socket`,
  `.target`, `.mount`, `.swap`, `.timer`, `.path`, `.slice`, and `.scope` unit
  files, including line continuations, comments, and empty-value reset rules.
- **Drop-in merger (`parser`)**: deterministic lexicographic `.d/*.conf` merge
  with count, byte-budget, and filename traversal guards.
- **Specifier expansion (`specifier`)**: bounded `%` specifier expansion
  rejecting unknown specifiers, control/NUL bytes, and `..` path traversal.
- **DAG transaction solver (`dag`)**: deterministic Kahn topological sort with
  `Requires`/`Wants`/`BindsTo`/`Conflicts`/`Before`/`After` semantics and
  explicit cycle/conflict reporting.
- **State machines (`state`)**: checked `ActiveState`, `SubState`, and
  `JobState` transitions.

## Formal verification

Covered by Verus (`formal/verus/m47_1_systemd_core_init.rs`), Lean 4
(`formal/lean/M47_1SystemdCoreInit.lean`), zero-`kani::assume` Kani harnesses
(`src/kani_proofs.rs`), Loom `--cfg loom` check, and Miri Tree Borrows.
