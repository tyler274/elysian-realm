# Milestone M55.3 Constrained-RAM PID-1 Budget Gates (`128 / 256 / 512 MiB`)

- **Ticket**: `DAB-3464` (`M55.3`)
- **Executable gate module**: `crates/os/elysian-systemd-audit/src/ram_gate.rs` (`#![forbid(unsafe_code)]`)
- **Formal proof**: `kani_ram_budget_gate_exact` (zero `kani::assume`) in `crates/os/elysian-systemd-audit/src/kani_proofs.rs`
- **Source baseline**: `docs/benchmarks/m47-rust-systemd-vs-c-systemd.md` (`AMD Ryzen 9 9950X3D`, `systemd 262 (262.2)`)

## Provenance Separation: Measured vs Modeled vs Pending Live

No fabricated live VM RSS figures are recorded here. Each row declares its exact
evidence source (`EvidenceSource`):

| Metric | Value | Source Tag | Notes |
| --- | ---: | --- | --- |
| Pure-Rust in-process benchmark cumulative `VmHWM` | `5,980 KiB` | `MeasuredHost` | Measured on Zen 5 (`m47-rust-systemd-vs-c-systemd.md`); covers parsing, DAG, journal ring, udevd rules, CLI dispatch, and oracle diff in one process (not a live Stage-2 boot). |
| C `systemd 262.2` `systemctl --version` warm latency | `2,771.1 us` | `MeasuredHost` | Read-only host CLI probe including fork/exec and dynamic linking (`m47-rust-systemd-vs-c-systemd.md`). |
| C `systemd 262.2` `systemd-analyze --version` warm latency | `3,320.3 us` | `MeasuredHost` | Read-only host CLI probe (`m47-rust-systemd-vs-c-systemd.md`). |
| C `systemd 262.2` `udevadm --version` warm latency | `2,479.2 us` | `MeasuredHost` | Read-only host CLI probe (`m47-rust-systemd-vs-c-systemd.md`). |
| Live `elysian-init` PID-1 RSS (`128 / 256 / 512 MiB`) | Unmeasured | `PendingLive` | Requires constrained-RAM VM boot capture. |
| Live `systemd 262.2` PID-1 RSS (`128 / 256 / 512 MiB`) | Unmeasured | `PendingLive` | Requires constrained-RAM VM boot capture with identical unit graph. |

## Constrained-RAM Tier Ceilings (`ModeledBudget`)

Each tier reserves `12.5%` (`total_kib / 8`) for PID 1, then holds back
`DEFAULT_RESERVE_PCT = 10%` safety headroom via `effective_ceiling_kib`:

| Tier | Total RAM (KiB) | Raw Ceiling (12.5%, KiB) | Effective Ceiling (90%, KiB) | M47 `VmHWM` vs Effective Ceiling | Live `elysian-init` vs `systemd 262.2` |
| --- | ---: | ---: | ---: | --- | --- |
| `128MiB` | `131,072` | `16,384` | `14,745` | `Pass` (`headroom_kib = 8,765`, modeled comparison only) | `PendingLive` |
| `256MiB` | `262,144` | `32,768` | `29,491` | `Pass` (`headroom_kib = 23,511`, modeled comparison only) | `PendingLive` |
| `512MiB` | `524,288` | `65,536` | `58,982` | `Pass` (`headroom_kib = 53,002`, modeled comparison only) | `PendingLive` |

## Gate Semantics

`evaluate_ram_budget(tier, pid1_rss_kib, reserve_pct)` is a pure `const fn` that
fails closed:

- Returns `RamGateDecision::InvalidInput` when `pid1_rss_kib == 0` or `reserve_pct >= 100`.
- Returns `RamGateDecision::Pass { headroom_kib }` when `pid1_rss_kib <= limit` with exact `pid1_rss_kib + headroom_kib == limit`.
- Returns `RamGateDecision::ExceedsBudget { excess_kib }` when `pid1_rss_kib > limit` with exact `limit + excess_kib == pid1_rss_kib`.

These checks are intended to gate real guest `/proc/1/status` `VmRSS`/`VmHWM`
measurements once `128 / 256 / 512 MiB` Stage-2 boot runs are captured on L1.
