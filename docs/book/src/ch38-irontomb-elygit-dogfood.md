# Chapter 38. IronTomb and `elygit` Shadow Dogfooding (`M29`)

> **Status:** `[In Progress]` across Milestone `M29` (`DAB-1481` through `DAB-1486`).
> **Authoritative sources:** Linear, GitHub, and upstream C `git` remain 100%
> authoritative until every hard exit gate in
> `tests/irontomb-elygit-cutover-gate.json` passes and a human operator grants
> explicit sign-off.
>
> **Book wiring note:** `docs/book/src/SUMMARY.md` and `tests/test_m12_docs.py`
> are intentionally left untouched in this PR to stay conflict-free with open
> `80E-Perf` PR `#269` (`DAB-1479`). Link `ch38` into `SUMMARY.md` and bump
> `tests/test_m12_docs.py` (`38 -> 39`) once `#269` merges.

## 38.1. The Shadow Dogfood Protocol

Milestone `M29` dogfoods our pure-Rust forge (`IronTomb` + `elysian-forge-*`)
and zero-C Git implementation (`elygit`) alongside production tools without
risking authoritative state:

1. **Authoritative boundary:** Linear owns issue state, GitHub owns canonical
   repositories and CI verdicts, and upstream C `git` executes authoritative
   ref updates.
2. **Fail-closed `shadow_mode = true`:** outbound writes are hard-blocked at
   both the policy layer and the transport layer. `elygit-shadow` runs read-only
   or disposable-clone differential checks and never mutates authoritative refs.
3. **Storage isolation:** all `M29` clones, build caches, and forge state live
   strictly under `/agents/elysian/host/{work,cache,tmp}` and
   `/agents/elysian/forge` (never `/tmp` or `rpool`).

## 38.2. Track Breakdown

| Track | Ticket | Scope | Primary Artifacts |
| --- | --- | --- | --- |
| `81A` | `DAB-1481` | Pure-Rust zero-C porcelain, `elygit-shadow`, upstream `t/*.sh` TAP ratchet | `crates/elygit*`, `scripts/elygit_tap_ratchet.py`, `formal/elygit-tap-ratchet.json` |
| `81B` | `DAB-1482` | `IronTomb` PR cleanup, flake packages, `/agents/elysian/forge` NixOS module | `irontomb#65-#68`, `modules/nixos/elyos-forge.nix`, `nix/subhost-forge-profile.nix` |
| `81C` | `DAB-1483` | Inbound-only shadow sync, drift reporter, automated rollback drill | `crates/elysian-forge-mirror/`, `tests/shadow-dogfood-parity.json` |
| `81D` | `DAB-1484` | Secret-scrubbed dogfood telemetry, dual-protocol MCP, skill docs | `crates/elysian-dogfood-telemetry/`, `crates/elysian-acp-agent/` |
| `81E` | `DAB-1485` | Independent Purple-Team audit of `elygit`, `shadow_mode`, and `IronTomb` | `crates/elysian-forge-audit/`, `docs/security/m29-irontomb-elygit-audit.md` |
| `81F` | `DAB-1486` | Independent Zen 5 benchmarks, cutover gate scorecard, this chapter | `docs/benchmarks/m29-irontomb-elygit-zen5.md`, `tests/irontomb-elygit-cutover-gate.json` |

## 38.3. Zen 5 Differential Baseline (`elygit 0.1.0` vs C `git 2.56.1`)

Measured on `Cyrene` (`AMD Ryzen 9 9950X3D`, Linux `7.3.8`, `--release`,
`31` timed runs after `5` warmup runs, loose-object 10-commit repo seeded from
`elysian-realm` manifests; full table in
[`docs/benchmarks/m29-irontomb-elygit-zen5.md`](../../benchmarks/m29-irontomb-elygit-zen5.md)):

- `scripts/check-zero-c-deps.py`: `OK (roots=5, closure=70, violations=0)`.
- `hash-object Cargo.lock`: `elygit` `2.074 ms` vs `git` `4.348 ms` (`2.10x` faster).
- `cat-file -t HEAD`: `elygit` `2.344 ms` vs `git` `4.806 ms` (`2.05x` faster).
- `log -n 10`: `elygit` `2.659 ms` vs `git` `5.407 ms` (`2.03x` faster).
- `show-ref`: `elygit` `2.206 ms` vs `git` `4.441 ms` (`2.01x` faster).
- `rev-parse HEAD`: `elygit` `2.194 ms` vs `git` `4.307 ms` (`1.96x` faster).
- `status`: `elygit` `3.137 ms` vs `git` `5.527 ms` (`1.76x` faster).
- `ls-tree HEAD`: `elygit` `2.631 ms` vs `git` `4.572 ms` (`1.74x` faster).

Large packed porcelain benchmarks (`clone`, `fetch`, `rebase`, `merge`) and
live `IronTomb` shadow latencies remain `[env-blocked]` pending Tracks `81A`,
`81B`, and `81C`.

## 38.4. Hard Cutover Exit Gates

`tests/irontomb-elygit-cutover-gate.json` (`ready_for_cutover: false`) encodes
six mandatory, fail-closed exit gates:

1. **100% principal-dev porcelain parity** (`81A`, `DAB-1481`).
2. **Upstream Git `t/*.sh` POSIX TAP ratchet `> 0 bps`** (`81A`, `DAB-1481`).
3. **7-day zero-drift inbound shadow parity** (`81C`, `DAB-1483`).
4. **Zero open P0/P1 Purple-Team findings** (`81E`, `DAB-1485`).
5. **Verified automated rollback drill** (`81C`, `DAB-1483`).
6. **Explicit human UX/DevEx sign-off** (`operator`, `DAB-1486`).

No gate may be flipped to `passed: true` without attaching reproducible command
or artifact evidence.
