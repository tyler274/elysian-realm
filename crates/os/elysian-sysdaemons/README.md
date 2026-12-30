# elysian-sysdaemons

Clean-room pure-safe Rust (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`) core
logic for ElyOS early-boot system helper daemons (`DAB-2002`, `M47.2`). Zero
external dependencies and zero copied LGPL/C code.

## Scope

- **`tmpfiles`**: bounded parser and validator for `d`, `D`, `f`, `w`, `L`, `r`,
  and `z` entries rejecting traversal, NUL, control bytes, and relative paths.
- **`sysusers`**: bounded parser and deterministic UID/GID allocator (`u`, `g`,
  `m`) within configured system ID ranges.
- **`hostnamed`**: RFC-1123 hostname validator and chassis/metadata state.
- **`timedated`**: safe IANA timezone validator, NTP sync, and RTC-local policy.
- **`resolved`**: RFC-1035 DNS name validator, split-DNS domain matching, and
  bounded DNS cache with checked TTL expiry.

## Formal verification

Covered by Verus (`formal/verus/m47_2_systemd_daemons.rs`), Lean 4
(`formal/lean/M47_2SystemdDaemons.lean`), zero-`kani::assume` Kani harnesses
(`src/kani_proofs.rs`), Loom `--cfg loom` check, and Miri Tree Borrows.
