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
./scripts/check-no-moss-refs.sh
# Also run the repository legacy-name strict guard script under scripts/ on docs/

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

## B.3. Honest Limitations & Open Gates

| Gate | Status | Description |
| --- | --- | --- |
| **`DAB-638`** | Hardware-blocked | Physical workstation/laptop bring-up on Cyrene (AMD Zen 5 + Radeon 610M + RTX 5090), ThinkPad P16 Gen 2, and Surface Pro 11 (`X1E80100`): live DMA-BUF P2P, DRM/KMS/HDCP, MT7925/btmtk, USB4/UAC2, nested SVM/Hyper-V, and ON-vs-OFF mitigation WCET measurements. |
| **`DAB-717`** | Open | End-to-end bare-metal validation and follow-up hardening beyond headless Firecracker/QEMU harnesses. |
| **`DAB-762`** | Open | Kernel repository hygiene/debt paydown (pre-existing clippy/rustdoc links, Kani harness tuning, and crate README normalization in `tyler274/Elysia`). |
| **`DAB-766`** | Open | Cross-repo formal/CI follow-ups and remaining hardware-dependent oracle integrations. |

These gates are intentionally tracked openly rather than inferred from headless
unit tests, simulators, or bounded model checking alone.
