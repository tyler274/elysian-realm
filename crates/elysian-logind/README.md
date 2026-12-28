# elysian-logind

Clean-room pure-safe Rust (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`)
seat, session, and inhibitor state machine for ElyOS (`DAB-2002`, `M47.2`).
Zero external dependencies and zero copied LGPL/C code.

## Scope

- Bounded seats (`MAX_SEATS`), sessions (`MAX_SESSIONS`), and inhibitors
  (`MAX_INHIBITORS`).
- Pure `next_session_state` transition kernel (`Opening`, `Active`, `Online`,
  `Closing`) with terminal `Closing` absorption.
- Seat ownership and active-session switching, lock/unlock, and owner-checked
  session termination and inhibitor release.
- `InhibitWhat` bitmask queries (`SHUTDOWN`, `SLEEP`, `IDLE`,
  `HANDLE_POWER_KEY`).

## Formal verification

Covered by Verus (`formal/verus/m47_2_systemd_daemons.rs`), Lean 4
(`formal/lean/M47_2SystemdDaemons.lean`), zero-`kani::assume` Kani harnesses
(`src/kani_proofs.rs`), Loom `--cfg loom` check, and Miri Tree Borrows.
