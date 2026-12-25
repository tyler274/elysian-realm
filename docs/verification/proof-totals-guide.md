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
| **Verus** | Unbounded inductive/SMT invariants (`formal/verus/*.rs`) | `N verified (0 errors)`, zero `assume`/`admit`/`external_body` |
| **Kani / CBMC** | Bounded bit-precise model checking (`src/kani_proofs.rs`) | `0` failures, zero `kani::assume` calls |
| **Loom DPOR** | Concurrent `Atomic*` / `Ordering::*` interleavings (`src/loom_tests.rs`) | `100%` pass under `LOOM_MAX_PREEMPTIONS=2 --release` |
| **Miri** | Memory safety, provenance, and leak detection | Tree Borrows + strict-provenance, leak checking **ON**, `0` leaks |

## 3. Proof-Ratchet Files

Each repository tracks monotonic proof counts in `formal/proof-ratchet.json` and validates drift with `scripts/check-proof-drift.py` (drop-in manifests live under `formal/proof-manifest.d/*.toml` with `unbound=0`).

For stack-wide cumulative totals across all five repositories (once `DAB-1276` lands), run:

```sh
python3 -B scripts/proof-ratchet.py --stack-summary
```

## 4. Telemetry Feed Gate

Public telemetry feeds (for example `DabneyMoeWebsite`) are validated by `elysian_companion_oracle::website::validate_proof_telemetry`, which fails closed unless:

- `verus_verified > 0 && verus_errors == 0`
- `kani_verified > 0 && kani_assumes == 0`
- `miri_leaks == 0`
