# Proof Totals Reporting Guide

Standard reporting convention across all five Elysian Realm OS Stack repositories (`Elysia`, `elysian-realm`, `PhiLia093`, `ElyLD`, `ElyMalloc`).

## 1. Exact Verus Format

Always report Verus verification results as:

```text
N verified (0 errors)
```

Never write `N/0`, which ambiguously reads like a fraction or skipped denominator.

## 2. Four-Tool Verification Matrix

| Tool | Scope | Pass Criterion |
| --- | --- | --- |
| **Verus** | Unbounded inductive/SMT invariants (`crates/<domain>/<crate>/proofs/verus/*.rs`; `0` detached `formal/verus/*.rs` files remain) | `N verified (0 errors)`, zero `assume`/`admit`/`external_body` |
| **Kani / CBMC** | Bounded bit-precise model checking (`src/kani_proofs.rs`) | `0` failures, zero `kani::assume` calls |
| **Loom DPOR** | Concurrent `Atomic*` / `Ordering::*` interleavings (`src/loom_tests.rs`) | `100%` pass under `LOOM_MAX_PREEMPTIONS=2 --release` |
| **Miri** | Memory safety, provenance, and leak detection | Tree Borrows + strict-provenance, leak checking **ON**, `0` leaks |

## 3. Proof-Ratchet Files

Each repository tracks monotonic proof counts in `formal/proof-ratchet.json` and validates drift with `scripts/check-proof-drift.py` (per-crate manifests live under `crates/<domain>/<crate>/proofs/manifest.toml` alongside legacy drop-in fragments in `formal/proof-manifest.d/*.toml`, with `unbound=0`).

At the Wave 53 sync (`Elysia@fb957b24`, `elysian-realm@0493e28b`), all 5 stack repositories hold `0` detached `formal/verus/*.rs` files and `0` `kani::assume(` escapes locked (`Elysia@2a152e42` ratchet baseline: `verus=1,610`, `kani=1,444`, `loom=246`, `miri=2,227` + `24` doctests, `forbid=140/148` = `94.5%` crates / `78.2%` LOC; `elysian-realm@0493e28b`: `verus=1,495`, `kani=1,095`, `loom=303`, `manifest_d=172`, `verus_escapes=0`, `kani_assumes=0`; `xtask` Batch 4-9 reduced `non_test_scripts` `45 -> 27`, `28` commands in `crates/xtask/src/main.rs`).

For live runtime verification, virtualized / nested L1 metrics at `Elysia@c9434aba` measured `c_getpid=60.9 ns` (`-99.2%` vs `7,489.5 ns` at `1fa93d6b`; `125.4x` vs fast-path baseline), `c_raw_getpid=76.3 ns` (`100.1x` vs fast-path baseline), `c_stat_proc_self_stat=19,106.1 ns` (`-50.2%` / `2.01x` vs `38,370.8 ns`), and `openat2("/run/../run/resolvconf")` `OK` (prior `5edbf152` boot: `16.079s`, `-42.7%` vs `28.056s`). Completed on `Elysia@fb957b24`: `fs-xfs` decomposition (`DAB-3707`, all **11/11** PRs merged: `#395`, `#403`, `#420`, `#421`, `#425`, `#426`, `#427`, `#430`, `#429`, `#399`, `#401`) and `#424` (`21cfb330`) fast-path extension (`getpgrp`, `getpgid(0)`, `getsid(0)`, `sched_getscheduler(0)`). See [`docs/guides/nested-dev-environment.md`](../guides/nested-dev-environment.md).

For stack-wide cumulative totals across all five repositories (once `DAB-1276` lands), run:

```sh
python3 -B scripts/proof-ratchet.py --stack-summary
```

## 4. Telemetry Feed Gate

Public telemetry feeds (for example `DabneyMoeWebsite`) are validated by `elysian_companion_oracle::website::validate_proof_telemetry`, which fails closed unless:

- `verus_verified > 0 && verus_errors == 0`
- `kani_verified > 0 && kani_assumes == 0`
- `miri_leaks == 0`
