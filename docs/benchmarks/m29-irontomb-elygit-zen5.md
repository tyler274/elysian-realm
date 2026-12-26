# Milestone M29 IronTomb and `elygit` Zen 5 Differential Benchmarks

> **Track:** Wave 81 `81F` (`DAB-1486`, `[M29.6]` Independent Zen 5 Benchmarks, Cutover Scorecard & Living Book `ch38`)
> **Status:** `[In Progress]` - paired `elygit` vs upstream C `git` loose-object CLI benchmarks measured live on `Cyrene`; large packed porcelain commands (`81A`), live IronTomb shadow sync (`81B`/`81C`), and Purple-Team sign-off (`81E`) remain pending.
> **Authoritative Policy:** Linear, GitHub, and upstream C `git` remain 100% authoritative (`ready_for_cutover: false` in `tests/irontomb-elygit-cutover-gate.json`).
> **License:** `MIT OR Apache-2.0`

## 1. Test Environment (`Cyrene`, Live)

| Property | Measured Value |
| --- | --- |
| CPU | `AMD Ryzen 9 9950X3D 16-Core Processor` (`16` cores / `32` logical CPUs) |
| Host kernel | Linux `7.3.8` |
| `elygit` binary | `elygit 0.1.0` (`rustc 1.100.1`, `--release`, `x86_64-unknown-linux-gnu`) |
| Zero-C gate | `scripts/check-zero-c-deps.py`: `OK (roots=5, closure=70, violations=0)` |
| Baseline C `git` | `git version 2.56.1` |
| Workload repo | Scratch repo under `/agents/elysian/host/tmp/w81f-bench/repo` seeded from `elysian-realm` `README.md`, `Cargo.toml`, and `Cargo.lock` (`10` commits, loose objects) |
| Methodology | `5` warmup runs + `31` timed subprocess rounds per command (`time.perf_counter_ns()`) |

## 2. Paired Differential Benchmark: `elygit 0.1.0` vs C `git 2.56.1`

| Command | `elygit` p50 (ms) | `elygit` p95 (ms) | `elygit` p99 (ms) | `git` p50 (ms) | `git` p95 (ms) | `git` p99 (ms) | Ratio (`elygit/git`) | Speedup (`git/elygit`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `rev-parse HEAD` | `2.194` | `3.767` | `4.280` | `4.307` | `6.032` | `6.158` | `0.51x` | `1.96x` |
| `show-ref` | `2.206` | `4.245` | `4.715` | `4.441` | `6.633` | `7.188` | `0.50x` | `2.01x` |
| `cat-file -t HEAD` | `2.344` | `3.920` | `4.225` | `4.806` | `5.402` | `5.655` | `0.49x` | `2.05x` |
| `ls-tree HEAD` | `2.631` | `3.476` | `4.293` | `4.572` | `7.001` | `7.650` | `0.58x` | `1.74x` |
| `log -n 10` | `2.659` | `3.446` | `4.357` | `5.407` | `7.300` | `8.074` | `0.49x` | `2.03x` |
| `status` | `3.137` | `4.621` | `5.117` | `5.527` | `7.284` | `7.751` | `0.57x` | `1.76x` |
| `hash-object Cargo.lock` | `2.074` | `2.984` | `3.141` | `4.348` | `6.071` | `6.119` | `0.48x` | `2.10x` |

**Interpretation & honest scope limits:**

- On this 10-commit loose-object workload, `elygit 0.1.0` completes in
  `2.07-3.14 ms` median wall-clock time versus `4.31-5.53 ms` for C `git 2.56.1`
  (`1.74x-2.10x` faster, largely reflecting lean static Rust startup and zero
  dynamic library overhead).
- These numbers do **not** yet cover packed multi-thousand-commit `Elysia` or
  `elysian-realm` clones, delta resolution, or `rebase`/`merge`/`cherry-pick`.
  Re-run this paired comparison after Track `81A` (`DAB-1481`) lands.

## 3. Pending `M29` Benchmarks (Honestly Scoped)

| Workload | Status | Blocking Dependency |
| --- | --- | --- |
| `elygit` principal-dev porcelain (`clone`, `fetch`, `pull`, `push`, `branch`, `switch`, `merge`, `rebase`, `cherry-pick`, `diff`, `reset`, `stash`, `tag`, `worktree`, `remote`, `rev-list`, `show`) | `[env-blocked]` | Track `81A` (`DAB-1481`) |
| Upstream Git `t/*.sh` POSIX TAP suite ratchet (`> 0 bps`) | `[env-blocked]` | Track `81A` (`DAB-1481`) |
| Packed `Elysia` / `elysian-realm` clone & delta traversal vs C `git` | `[env-blocked]` | Track `81A` (`DAB-1481`) |
| Live `IronTomb` shadow-sync API, SQLite/FTS5, & MCP latency (`p50`/`p95`/`p99`) | `[env-blocked]` | Track `81B` (`DAB-1482`) & Track `81C` (`DAB-1483`) |
| 7-day zero-drift shadow parity & rollback drill | `[env-blocked]` | Track `81C` (`DAB-1483`) |

## 4. `#4318` Four-Point Security-Invariant Preservation Audit

Track `81F` adds documentation, a read-only benchmark report, and a fail-closed
JSON cutover gate only (zero production Rust or locking changes):

1. **Guard equivalence:** verified `elygit` passes `scripts/check-zero-c-deps.py`
   (`roots=5, closure=70, violations=0`) and operates strictly on a disposable
   scratch repository under `/agents/elysian/host/tmp/w81f-bench/repo`. No
   authoritative repo ref was modified.
2. **Happens-before / Loom:** zero atomic/lock code modified.
3. **Bounded buffers / ABA:** all benchmark commands run with fixed bounded
   iteration counts (`5` warmup, `31` timed); `tests/irontomb-elygit-cutover-gate.json`
   fails closed (`ready_for_cutover: false`) until every hard exit gate records
   explicit passing evidence.
4. **In-place reuse hygiene:** temporary build directory
   `/agents/elysian/host/cache/target-w81f` and scratch repo
   `/agents/elysian/host/tmp/w81f-bench` were deleted immediately after
   measurement (zero `/tmp` or `rpool` usage).
