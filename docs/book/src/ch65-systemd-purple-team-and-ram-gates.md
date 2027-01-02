# Chapter 65. Pure-Rust Systemd Purple-Team Audit & Constrained-RAM Gates (`M55.3`)

Milestone `M55.3` (`DAB-3464`) follows up on the twelve-crate Milestone M47
stack (`ch58-pure-rust-systemd-stack.md`) with a focused Purple-Team audit
(`DAB-1213`) across `crates/os/elysian-systemd-*` and
`nix/modules/elysian-systemd.nix`, plus pure-safe constrained-RAM budget gates
for `128 / 256 / 512 MiB` guests.

## 65.1 Purple-Team Audit Summary

Full findings are recorded in `docs/security/m55-systemd-purple-team-audit.md`.
Zero Critical or High vulnerabilities were found. Three concrete defects were
fixed:

1. **`M55-1` (Medium)**: `audit_provenance_and_source_hygiene` in
   `crates/os/elysian-systemd-audit/src/audit.rs` still looked up
   `crates/<name>` instead of `crates/os/<name>` after the domain directory
   migration, causing the repository-backed integration test to panic. Fixed to
   resolve `crates/os/<name>` across all 12 M47 crates.
2. **`M55-2` (Medium)**: `isSafeAbsPath` in `nix/modules/elysian-systemd.nix`
   did not reject `/tmp`, `/var/tmp`, `/home`, or `/root` even though
   `cfg.libDir` is exported as `LD_LIBRARY_PATH` and written into
   `/etc/pam.d/elysian-*`. All four prefixes are now denied case-insensitively
   and checked by `audit_provenance_and_source_hygiene`.
3. **`M55-3` (Low)**: `expand_specifiers` in
   `crates/os/elysian-systemd-core/src/specifier.rs` rejected `\0` in format
   strings but allowed other C0/DEL control bytes (`0x01..=0x1f`, `0x7f`). All
   C0/DEL control bytes in `input` are now rejected before expansion.

Two non-blocking observations remain documented: `M55-4`
(`_nss_systemd_get{pw,gr}nam_r` returning `NSS_STATUS_NOTFOUND` with
`ERRNO_INVAL` on malformed input) and `M55-5` (`close_one` ordering before
`terminate_session`, protected by the absorbing fault latch).

## 65.2 Constrained-RAM PID-1 Budget Gates (`128 / 256 / 512 MiB`)

`crates/os/elysian-systemd-audit/src/ram_gate.rs` defines a pure-safe
`#![forbid(unsafe_code)]` budget-gate evaluator with explicit provenance tags
(`MeasuredHost`, `ModeledBudget`, `PendingLive`):

| Tier | Total RAM | Modeled Ceiling (12.5%) | Effective Limit (90% reserve) | Live `elysian-init` vs `systemd 262.2` |
| --- | ---: | ---: | ---: | --- |
| `128MiB` | `131,072 KiB` | `16,384 KiB` | `14,745 KiB` | `PendingLive` |
| `256MiB` | `262,144 KiB` | `32,768 KiB` | `29,491 KiB` | `PendingLive` |
| `512MiB` | `524,288 KiB` | `65,536 KiB` | `58,982 KiB` | `PendingLive` |

The M47 Zen 5 measured cumulative in-process benchmark peak
(`5,980 KiB`, `docs/benchmarks/m47-rust-systemd-vs-c-systemd.md`) sits well
below all three modeled effective limits, but is **not** a live Stage-2 boot
RSS measurement. Full live `elysian-init` vs `systemd 262.2` RSS, OOM-margin,
and IPC captures remain tracked as `PendingLive` in
`docs/benchmarks/m55-constrained-ram-pid1-gates.md`.

## 65.3 Verification

- `kani_ram_budget_gate_exact` (zero `kani::assume`) proves `evaluate_ram_budget`
  fails closed on zero RSS or `reserve_pct >= 100` and preserves exact
  `headroom_kib` / `excess_kib` arithmetic across all three tiers.
- Unit tests in `crates/os/elysian-systemd-audit/tests/systemd_audit_tests.rs`
  and `crates/os/elysian-systemd-core/tests/systemd_core_tests.rs` cover
  `M55-1`, `M55-2`, `M55-3`, and the constrained-RAM tier table.
