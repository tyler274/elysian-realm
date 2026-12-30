# elysian-dev-qa

Clean-room `#![forbid(unsafe_code)]` declarative user/developer QA probe suite,
strict flat-JSON output parser, non-regressing baseline scorer, and confined
Mode 2 live SSH/QEMU L1/L2 runner (`DAB-3454`, Milestone `M53.2`).

## Probe suites

1. `shell_uutils_ux`: interactive shell and uutils parity checks.
2. `dev_loop`: `git`, `cargo`, and `nix` developer workflow checks.
3. `ssh_mux_latency`: `ControlMaster`/`ControlPersist` warm SSH latency checks.
4. `proc_statfs_fidelity`: `/proc`, `statfs`, `df`, and `nproc` fidelity checks.
5. `service_health`: active systemd units, zero zombies, zero dropped stdout.
6. `boot_reboot_durability`: ESP preservation, rollback entry, and clean reboot check.

## Modes

- **Mode 1 (offline CI, `no_std`-compatible)**: validates probe specs, parses
  strict flat-JSON probe output (`parse_qa_report_json`), parses baseline files
  (`parse_baseline_json`), compares samples against non-regressing budgets
  (`compare_against_baseline`), and computes deterministic basis-point scores
  (`score_bp` in `0..=10_000`).
- **Mode 2 (`std` feature, live SSH/QEMU L1/L2 runner)**: validates an
  allowlisted non-symlink executable path, clears the environment, enforces
  host/user/port/argument confinement without shell interpolation, enforces
  wall-clock timeouts with child reaping, bounds stdout/stderr reads, and
  scores the resulting strict flat-JSON payload against the baseline.

## License

Dual-licensed under `MIT OR Apache-2.0`.
