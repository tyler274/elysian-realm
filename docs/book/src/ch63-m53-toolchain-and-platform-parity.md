# Chapter 63. Developer QA, Conformance, and Platform Parity (`M53`)

Milestone `M53` (`DAB-3454`, `DAB-3460`) bridges offline CI validation with
live SSH/QEMU L1/L2 developer-experience verification via the clean-room
`#![forbid(unsafe_code)]` crate `crates/os/elysian-dev-qa/`.

## 63.1 Six Declarative Probe Suites

Defined in `crates/os/elysian-dev-qa/README.md`:

1. `shell_uutils_ux`: interactive shell and `uutils` parity checks.
2. `dev_loop`: `git`, `cargo`, and `nix` developer workflow checks.
3. `ssh_mux_latency`: `ControlMaster`/`ControlPersist` warm SSH latency checks.
4. `proc_statfs_fidelity`: `/proc`, `statfs`, `df`, and `nproc` fidelity checks.
5. `service_health`: active systemd units, zero zombies, zero dropped stdout.
6. `boot_reboot_durability`: ESP preservation, rollback entry, and clean reboot.

## 63.2 Dual Execution Modes

- **Mode 1 (offline CI, `no_std`-compatible)**: validates probe specifications,
  parses strict flat-JSON reports (`parse_qa_report_json`) and baselines
  (`parse_baseline_json`), compares samples against non-regressing budgets
  (`compare_against_baseline`), and computes deterministic basis-point scores
  (`score_bp` in `0..=10_000`).
- **Mode 2 (`std` feature, live SSH/QEMU L1/L2 runner)**: validates an
  allowlisted non-symlink executable path, clears the child environment,
  enforces host/user/port/argument confinement without shell interpolation,
  enforces wall-clock timeouts with child reaping, and bounds stdout/stderr
  reads before scoring the strict flat-JSON result.

## 63.3 Formal & Orchestration Links

- Formal proofs: `crates/os/elysian-dev-qa/proofs/lean/M53_2DevQa.lean` and
  `crates/os/elysian-dev-qa/proofs/verus/m53_2_dev_qa.rs` (registered in
  `crates/os/elysian-dev-qa/proofs/manifest.toml`).
- Unified conformance runner: `scripts/run-m62-conformance.py`
  ([Chapter 71](ch71-m62-conformance-nested-virt-and-assurance.md)).
- Live Mode 2 SSH/QEMU developer-loop measurements on real L1/L2 guests remain
  `PendingLive` (no fabricated numbers recorded).
