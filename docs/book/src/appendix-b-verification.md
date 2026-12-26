# Appendix B. Verification Playbook, Hardware Gates, and Open Follow-Ups

This appendix consolidates the reproducible offline verification commands used
across `tyler274/elysian-realm`, `tyler274/Elysia`, `tyler274/PhiLia093`,
`tyler274/ElyLD`, and `tyler274/ElyMalloc`, and candidly lists open hardware
and follow-up gates.

## B.1. Four-Tool Formal Assurance Stack

Every new or modified concurrent, memory-safety-critical, or mathematical
component follows the four-tool assurance policy:

1. **Verus** (unbounded SMT invariants, zero `assume`/`admit`/`external_body`/`unsafe`, `snake_case` modules):
   ```sh
   ./scripts/run-verus.sh
   ```
2. **Kani `0.68.0` / CBMC `6.11.0`** (bounded bit-exact Rust, zero `kani::assume`):
   ```sh
   cargo kani --manifest-path <crate>/Cargo.toml --solver cadical --output-format terse
   ```
3. **Loom DPOR** (exhaustive memory-ordering model checking for `Atomic*`, locks, and lock-free rings):
   ```sh
   RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 \
     cargo test --release --manifest-path <crate>/Cargo.toml --lib loom_tests
   ```
4. **Miri strict-provenance Tree Borrows** (leak detection enabled; no `--ignore-leaks`):
   ```sh
   MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
     cargo +nightly miri test --manifest-path <crate>/Cargo.toml
   ```

Deep algebraic, scheduling, and acyclicity theorems are additionally checked in
**Lean `4.35.0`** via the unified `elyos-formal` flake input
(`nix/formal-toolchain/`) and exported as NDJSON `3.1.0` certificates for
independent verification by `crates/elysian-proof-referee`.

## B.2. Book and Companion Paper Checks

```sh
python3 -W error -B scripts/sync-metrics.py --check
python3 -W error -B scripts/sync-citations.py
python3 -W error -B scripts/mdbook-cite.py --check
python3 -W error -B -m unittest -v tests/test_m12_docs.py
mdbook build docs/book
# Run both repository legacy-name strict guard scripts under scripts/ on docs/

# Package every companion paper P1-P8 deterministically (shell-escape-free)
for p in docs/papers/p*; do
    ./docs/papers/arxiv-package.sh "$p" "/tmp/$(basename "$p").tar.gz"
done
```

Note on TeX compilation: `arxiv-package.sh` verifies shell-escape freedom,
citation key resolution against `docs/references/references.bib`, and
deterministic tarball reproducibility offline without requiring a local
`pdflatex` installation. Full PDF typesetting requires a TeX Live environment
with `pdflatex` and `bibtex`.

## B.3. Wave 53-67 Verified Snapshot (Measured PR Evidence)

The baseline `metrics-snapshot.md` file remains synchronized with
`docs/references/metrics.json` (kernel commit `06461b07`) so
`scripts/sync-metrics.py --check` stays clean. The table below records verified
Wave 53 through Wave 67 milestones directly from merged commits and reviewed
PR evidence (open PRs are marked `in flight`):

| Surface / PR | Status | Verified Result |
| --- | --- | --- |
| `Elysia#102` + `Elysia#113` (`DAB-807`/`808`/`809`/`1011`) | Merged (`a3265bf6`, `cf41de1d`) | `SYS_splice`, `PR_SET_MM`, `SYS_time`, `SYS_getrusage`, `proc-vm` `GNU_RELRO` merge fix, `fs-tmpfs` inode IDs, `pipe2` access modes, `execve`/`xattr` `task.cwd` resolution. |
| `elysian-realm#208` (`DAB-1151`, 66F) | In flight | Live Cyrene KVM self-hosting ladder `0/9 -> 1/9` (`cc_hello` pass); `selfhost-core` non-`ElyLD` ELFs `131 -> 125` (`87.876%` `ElyLD` coverage). |
| `elysian-realm#206` (`DAB-1150`, 66E) | In flight | 3-ICD CUDA-VK: RADV `gemm_512` `3.05x` (`6.437 -> 2.108 ms`), `gemm_256` `1.75x`/`1.79x`, Lavapipe `gemm_256` `2.38x`/`2.30x`, `desc_update_skips` `58/64` (`90.6%`), ER-1/ER-2 fixed; Verus `138 verified (0 errors)`, Kani `7/7`, Loom `6/6`, Miri `3/3` + `22/22`, `spirv-val` `21/21`. |
| `Elysia#119` (`DAB-1147`, 66B) | In flight | `mglru_4096x128` `19,761 -> 3,064 us` (**`6.45x`**), `classic_lru_4096x128` `2.48x`, `block_arc_overwrite_inval_32k` `50,404 -> 4,455 us` (**`11.31x`**), `gds_p2p_50k` control `50-60 ns` p50; Verus `70 verified (0 errors)`, `proof-drift` `136/136` (`unbound=0`). |
| `ElyLD#29` (`DAB-1149`, `v1.1.1`) & `ElyLD#30` (`DAB-1162`, PT-3) | Merged (`64e044b2`, `8b498f3d`) | `mono_kernel --emit-relocs` `458.53 -> 50.48 ms`; `SHF_COMPRESSED`/`VERDEF` caps, recursion guards, archive/WASM bounds. |
| `ElyMalloc#29` (`DAB-1179`, `v3.8.2`, M21.5) | Merged (`9b10c174`) | EM-1 3-state `AtomicU8` `options::init()` (`CWE-362`), EM-2 `Acquire` load in `maybe_retire()`, Loom DPOR coverage, crates.io OIDC release. |
| `PhiLia093#46` (`DAB-1162`, PT-3) | Merged (`8be81dea`) | FDT `mem_rsvmap` 16-byte terminator half-open disjointness (`is_region_triple_disjoint`), TUF digestless same-version equivocation rejection. |
| `irontomb#74` (`DAB-1163`, PT-4) | Merged (`a5fe4fb5`) | `CWE-863` cross-PR merge-gate scoping, `CWE-345` rollback SHA-256 consistency, `CWE-200` admin-before-invite auth ordering. |
| `elysian-realm#209`–`#212` (`M22`) | In flight | `elysian-oci-oracle` 8-vector escape audit (`#209`), `elysian-agent-sandbox` (`#210`), `elysian-token-broker` (`#211`), `elysian-fields` + 8 core repo profiles (`#212`). |

## B.4. Live `unsafe-ratchet.json` Baseline & `elysian-realm` Proof Ratchet

Synchronized with `formal/unsafe-ratchet.json` (`elysian-unsafe-ratchet/v1`),
`docs/rfcs/w78g-unsafe-audit-and-elysia-ostd-hoisting.md` (`DAB-1452`), and
`formal/proof-ratchet.json` on `main`. (`metrics-snapshot.md` remains
byte-locked to `scripts/sync-metrics.py`.)

### Five-Repository `unsafe-ratchet.json` Baseline

| Repository | Measured Commit | Crates | All-Target `forbid` | Blocks | `unsafe fn` | `unsafe impl` | `unsafe trait` | `unsafe extern` | Unsafe Lines | Missing `SAFETY:` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Elysia` | `d6de8e44afca` | 134 | 120 | 1201 | 166 | 125 | 2 | 21 | 11242 | 844 |
| `PhiLia093` | `4dde0e1d9488` | 17 | 13 | 87 | 10 | 1 | 0 | 0 | 466 | 8 |
| `ElyLD` | `59c403d74b6d` | 22 | 13 | 72 | 8 | 7 | 0 | 3 | 283 | 80 |
| `ElyMalloc` | `169b24eb9680` | 12 | 1 | 357 | 1063 | 35 | 3 | 7 | 16676 | 1307 |
| `elysian-realm` | `f95cb7c03029` | 77 | 71 | 496 | 155 | 4 | 0 | 3 | 4371 | 230 |

### Current `elysian-realm` Proof Ratchet (`formal/proof-ratchet.json`)

| Metric | Value |
| --- | --- |
| Verus proof functions | `456 verified (0 errors)` |
| Kani harnesses | `490` |
| Loom concurrency tests | `106` |
| `proof-manifest.d` entries | `59` |
| `max_verus_escapes` / `max_kani_assumes` | `0` / `0` |

## B.5. Honest Limitations & Open Gates

| Gate | Status | Description |
| --- | --- | --- |
| **`DAB-638`** | Hardware-blocked | Physical workstation/laptop bring-up on Cyrene (AMD Zen 5 + Radeon 610M + RTX 5090), ThinkPad P16 Gen 2, and Surface Pro 11 (`X1E80100`): live DMA-BUF P2P, DRM/KMS/HDCP, MT7925/btmtk, USB4/UAC2, nested SVM/Hyper-V, and ON-vs-OFF mitigation WCET measurements. |
| **`DAB-717`** | Open | End-to-end bare-metal validation and follow-up hardening beyond headless Firecracker/QEMU harnesses. |
| **`DAB-762`** | Open | Kernel repository hygiene/debt paydown (pre-existing clippy/rustdoc links, Kani harness tuning, and crate README normalization in `tyler274/Elysia`). |
| **`DAB-766`** | Open | Cross-repo formal/CI follow-ups and remaining hardware-dependent oracle integrations. |

These gates are intentionally tracked openly rather than inferred from headless
unit tests, simulators, or bounded model checking alone.
