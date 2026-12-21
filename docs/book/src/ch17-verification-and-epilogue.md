# Chapter 17. Formal Verification, Oracles & Metrics

Elysia treats verification as a continuously enforced engineering contract
rather than a one-time audit {{cite:hawblitzel2015ironfleet}}.

## Proof-Carrying & Ratcheted Assurance

Drawing on proof-carrying code {{cite:necula1997pcc}}, finite-dimensional
static complexity and placement certificates are checked by small pure-safe
verifiers outside the kernel TCB. Every merge is gated against monotonic
ratchet floors covering Verus, Kani, Loom, Miri Tree Borrows, and
`#![forbid(unsafe_code)]` coverage.

| Assurance Layer | Recorded Count |
| --- | --- |
| Verus proof functions | <!-- METRIC:verus_proof_fns -->382<!-- /METRIC:verus_proof_fns --> |
| Kani bounded harnesses | <!-- METRIC:kani_harnesses -->596<!-- /METRIC:kani_harnesses --> |
| Loom concurrency tests | <!-- METRIC:loom_tests -->45<!-- /METRIC:loom_tests --> |
| Miri Tree Borrows tests | <!-- METRIC:miri_tests -->1381<!-- /METRIC:miri_tests --> |
| Miri doctests | <!-- METRIC:miri_doctests -->24<!-- /METRIC:miri_doctests --> |
| Pure-safe crate share | <!-- METRIC:forbid_crate_pct -->92.7%<!-- /METRIC:forbid_crate_pct --> |
| Pure-safe LOC share | <!-- METRIC:forbid_loc_pct -->70.2%<!-- /METRIC:forbid_loc_pct --> |

Reproduce this snapshot with `python3 -B scripts/sync-metrics.py --check`.
