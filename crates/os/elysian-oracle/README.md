# elysian-oracle

Unified zero-external-dependency, `#![forbid(unsafe_code)]` CLI binary wrapping
the core `elysian-realm` oracle, harness, and milestone-audit library crates
(`DAB-3494`, Milestone `M63.2`).

## Commands

- `elysian-oracle list [--json]`
  Lists all registered oracles and milestone audits.
- `elysian-oracle run <oracle> [--json]`
  Executes one oracle self-verification suite (`dev-qa`, `nfs-rdma`,
  `nested-virt`, `cutover-gate`, `assurance-gate`, `simpipe-oracle`).
- `elysian-oracle audit <milestone> [--json]`
  Executes one milestone audit suite (`m38`, `m49`, `m50`, `m51`).
- `elysian-oracle run-all [--json]`
  Executes every registered oracle and milestone audit and exits non-zero if
  any check fails.

## Currently excluded crates

To keep `elysian-oracle` compact, offline-buildable, and zero-external-dependency,
the following crates remain outside this initial wrapper and can be added in
follow-up slices:

- `elysian-oci-oracle`, `elysian-relibc-verify` (currently declare their own
  standalone `[workspace]` tables outside the root workspace).
- `elysian-libc-oracle`, `elysian-bpf-oracle` (model-only suites awaiting dedicated
  self-check helper entry points).
- `elysian-milestone-audits` (`m32`..`m37` modules), domain-specific GPU/EDA/game oracles
  (wrapped separately when their live runners land).
- Guest-side `elysian-dev-qa-probe` collector binary (runs inside L1/L2 guests).

## License

Dual-licensed under `MIT OR Apache-2.0`.
