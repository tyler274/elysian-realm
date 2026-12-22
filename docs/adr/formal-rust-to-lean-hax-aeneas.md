# ADR: Four-Tier Formal Verification Architecture (Verus, Kani, Miri, Lean 4, Hax, and Aeneas)

- **Status:** Accepted
- **Date:** 2026-12-21
- **Tracking:** `DAB-753` (devShell toolchain provisioning), `DAB-752` (Wave `41K` independent NDJSON proof refereeing)
- **Scope:** `tyler274/elysian-realm`, `tyler274/Elysia`, `tyler274/PhiLia093`, `tyler274/ElyLD`, `tyler274/ElyMalloc`

## Context

The ElyOS software stack spans bare-metal Rust kernels (`Elysia`), a `#![no_std]` UEFI bootloader (`PhiLia093`), a custom linker (`ElyLD`), a hardened memory allocator (`ElyMalloc`), and declarative NixOS/userspace tooling (`elysian-realm`). These components already rely on automated assurance gates recorded in `docs/references/metrics.json` (417 Verus proof functions, 726 Kani harnesses, 57 Loom concurrency tests, 1,513 Miri tests, 24 Miri doctests, and 94.0% `#![forbid(unsafe_code)]` crate coverage at commit `06461b072b17b9a4124fd237e704f27448214868`).

Two trends motivate a unified architecture for Rust-to-proof-assistant verification and independent checking:

1. **Complementary proof obligations.** Bounded model checking (Kani) and dynamic UB checking (Miri) scale well across ordinary Rust crates, while Verus covers SMT-discharged deductive invariants over `#![no_std]` data structures. Neither replaces unbounded theorem proving for cryptographic protocols, erasure coding thresholds, scheduler optimality, or non-vacuity proofs in a small trusted kernel such as Lean 4.
2. **Rust compiler API drift in extraction frontends.** Translation tools that hook `rustc-dev` internals (HIR/THIR/LLBC) pin specific nightly compiler snapshots. Pulling them into every default development shell would block routine kernel, bootloader, and NixOS work and force conflicting toolchain pins across repositories.

## Decision

Adopt a **four-tier formal verification architecture** that separates always-available local checking from opt-in Rust-to-prover extraction, backed by independent multi-kernel proof refereeing:

### Tier 1: Default CI and Host Checks (Miri, Loom, Kani)

- **Miri** (`-Zmiri-tree-borrows`, leak detection enabled) verifies absence of undefined behavior, aliasing violations, and memory leaks on host-executable safe and unsafe Rust modules.
- **Loom** explores interleavings for lock-free rings, atomics, and synchronization primitives.
- **Kani** (CBMC / CaDiCaL) runs bounded symbolic verification harnesses with explicit bounds and a strict zero-`kani::assume` policy for new witness and conservation proofs.
- **Scope:** Runs on repository-pinned Rust toolchains in CI and developer hosts without external proof-assistant extraction.

### Tier 2: Deductive Rust Verification (Verus)

- **Verus** verifies SMT-discharged preconditions, postconditions, loop invariants, and termination properties directly against Rust source annotations in `Elysia` and selected core crates.
- **Limitation:** Verus proves properties inside its own SMT encoding and Rust subset; it does not produce a standalone dependent-type proof object checkable by independent type-theory kernels.

### Tier 3: Unbounded Theorem Proving and Independent Refereeing (Lean 4, Wave `41K`)

- **Lean 4** (`pkgs.lean4`, version `4.35.0` in the pinned `nixpkgs` revision) formalizes core mathematical specifications, soundness/preservation theorems, explicit inhabitation witnesses, and necessity counterexamples (for example, `Elysia`'s `formal/lean/` suite and `PhiLia093` bootloader challenges).
- **Allowed axioms:** Only `propext`, `Classical.choice`, and `Quot.sound`. Any theorem depending on `sorryAx`, `Lean.ofReduceBool`, `Lean.trustCompiler`, or custom axioms fails closed.
- **Wave `41K` (`DAB-752`) independent NDJSON proof refereeing:**
  - Rather than trusting `.olean` artifacts or executing untrusted `lakefile.lean` build scripts in a judge runner, proofs are exported as `lean4export` NDJSON (`3.1.0`) streams.
  - A standalone referee validates structural Challenge-vs-Solution type/universe equality (preventing renamed binders or helper definitions from weakening the target statement), enforces the axiom allowlist, detects direct and indirect declaration dependency cycles, and runs a 4-way negative mutation gate (mutated statement, custom axiom, `sorryAx`, cyclic dependency).
  - External independent checkers (`leanchecker`, `nanoda_bin`, `con-leche`, `con-ron`, or `lean --from-export`) check the exported kernel terms whenever installed; missing checkers are reported explicitly as `unavailable` rather than treated as passing.

### Tier 4: Opt-In Rust-to-Prover Extraction (`AeneasVerif` and `pereq-dev/hax`)

- **AeneasVerif ecosystem:**
  - `charon`: Extracts Rust MIR/HIR into Low-Level Borrow Calculus (LLBC) by linking against `rustc-dev`.
  - `aeneas`: Translates pure/safe LLBC programs into functional models (including Lean 4, F*, Coq/Rocq, and HOL4) without modeling raw pointer aliasing.
  - `kraken`: Targets verification of extracted models within the ecosystem.
  - `iris-lean`: Brings Iris separation logic into Lean 4 for concurrent and stateful reasoning beyond Aeneas's pure fragment.
  - `eurydice`: Compiles a subset of Rust through Charon/LLBC to readable C (for interop/comparison targets where C backends matter, not for ElyOS's zero-C core).
  - `scylla`: Addresses verification/analysis extensions alongside Charon-based pipelines.
- **`pereq-dev/hax` (IACR ePrint `2025/142`, Bhargavan et al.):**
  - Hooks `rustc` THIR extraction via `hax-lib` specifications and annotations to translate a single Rust codebase into multiple verification backends: **Lean 4 (via Aeneas)**, **ProVerif** (symbolic cryptographic protocol verification), **F*** (functional correctness and HAC/crypto specs), **Rocq**, and **SSProve** (state-separating cryptographic proofs).
  - As documented in IACR ePrint `2025/142` (*hax: Verifying Security-Critical Rust Software using Multiple Provers*, Bhargavan et al., 2025), THIR-based multi-prover extraction preserves high-level Rust abstractions (traits, generics, pattern matching) while targeting the strongest prover for each property class (for example, ProVerif for handshake secrecy and Lean 4 or F* for algebraic correctness).
- **Decision on Tier 4 adoption:** Keep `charon`, `aeneas`, and `hax` strictly **opt-in** in dedicated extraction shells or CI jobs until a concrete crate requires source-to-Lean refinement proof maintenance. Do not make them mandatory build dependencies of the OS, kernel, bootloader, or linker.

## Toolchain Isolation Decision

| Layer | Package / Pin | Included in Default `devShell`? | Rationale |
| --- | --- | --- | --- |
| Lean 4 proof & export suite | `pkgs.lean4` (`4.35.0` from `nixpkgs`) | **Yes** (across `elysian-realm`, `Elysia`, `ElyLD`, `ElyMalloc`, and `PhiLia093` once Wave `41L.4` lands) | Self-contained prebuilt Nix store package bundling `lean`, `lake`, `leanchecker`, `leanexport`, and `cadical` in `bin/`. Reproducible offline builds with zero conflict with Rust toolchains. |
| Lean version manager | `pkgs.elan` | **No** | `elan` installs wrapper shims that shadow `lean`, `lake`, and `leanchecker` and attempt network downloads in offline/sandboxed Nix builds, breaking reproducibility. |
| Rust kernel/bootloader toolchains | `nightly-2026-12-15` (`Elysia`), `1.99.1` (`PhiLia093`), `nixpkgs` `rustc` (`elysian-realm`) | Yes (per repo) | Required to build and run Tier 1/2 checks in each repository. |
| `pereq-dev/hax` & `charon` / `aeneas` | Pinned `rustc-dev` nightlies (for example, `nightly-2025-11-08` in `pereq-dev/hax`) | **No (opt-in extraction shell only)** | `rustc-dev` internal APIs break frequently across nightlies. Mixing `nightly-2025-11-08` with `Elysia`'s `nightly-2026-12-15` or `PhiLia093`'s `1.99.1` breaks workspace builds and inflates closure sizes and CI latency for every contributor. |

### Why Default devShells Use `pkgs.lean4` Directly

1. `nixpkgs#lean4` (`4.35.0`) already ships `lean`, `lake`, `leanchecker`, `leanexport`, and `cadical` in a single store path, enabling both interactive proving and Wave `41K` NDJSON export/checking with zero extra network fetches.
2. Avoiding `pkgs.elan` guarantees sandboxed Nix derivations, CI runners, and air-gapped developer machines invoke the exact pinned Lean binary rather than failing on shim downloads.
3. Isolating `hax`/`charon` into a separate opt-in flake shell or pinned container decouples Rust compiler upgrades (`Elysia`, `PhiLia093`, `ElyLD`, `ElyMalloc`) from upstream extraction-frontend release cadences.

## Evaluation Summary

| Tool / Approach | Primary Strength | Key Limitation | Role in ElyOS |
| --- | --- | --- | --- |
| Miri + Loom | Exact UB, aliasing, leak, and concurrency checking on real Rust | Dynamic / bounded state exploration | Tier 1 (always-on CI) |
| Kani (CBMC/CaDiCaL) | Automated bounded proofs over safe and unsafe Rust | Bounded unwinding; solver scaling on large loops | Tier 1 (always-on CI) |
| Verus | Fast SMT-backed deductive verification of `#![no_std]` Rust | Relies on Verus/Z3 TCB; no independent kernel export | Tier 2 (kernel/core specs) |
| Lean 4 + Wave `41K` referee | Small trusted kernel, unbounded proofs, independent NDJSON checking | Manual spec-to-code refinement unless paired with Tier 4 | Tier 3 (math specs & proof auditing) |
| `AeneasVerif` (`charon`/`aeneas`/`kraken`/`iris-lean`/`eurydice`/`scylla`) | Faithful pure/functional translation and separation-logic path (`iris-lean`) | Narrow Rust subset; pinned `rustc-dev` nightly drift | Tier 4 (opt-in extraction) |
| `pereq-dev/hax` (ePrint `2025/142`) | Multi-prover THIR extraction (Lean 4 via Aeneas, ProVerif, F*, Rocq, SSProve) | Pinned `rustc-dev` (e.g., `nightly-2025-11-08`); spec maintenance cost | Tier 4 (opt-in extraction for crypto/core) |

## Consequences

- **Positive:** Every ElyOS repository gains deterministic, offline-capable `lean`, `lake`, `leanchecker`, `leanexport`, and `cadical` in `nix develop` with no Rust toolchain regression and no `elan` shim interference.
- **Positive:** Wave `41K` (`DAB-752`) proof refereeing can check exported NDJSON (`3.1.0`) terms against independent kernels without running untrusted `.olean` or `lakefile.lean` code.
- **Positive:** Contributors exploring Rust-to-Lean or Rust-to-ProVerif extraction have a clear architectural path (Tier 4 opt-in shell) without breaking `Elysia` (`nightly-2026-12-15`) or `PhiLia093` (`1.99.1`).
- **Trade-off / Follow-up:** Until a Tier 4 opt-in extraction flake shell is provisioned and wired to a pilot crate, Lean 4 theorems and Rust/Verus implementations remain connected via explicit refinement cross-reference tables (as used in `Elysia`'s `formal/lean/README.md`) and Wave `41K` structural challenge checks.
- **Non-goal:** This ADR does not mandate `hax`/`charon` in default CI, does not enable `elan`, and does not claim formal verification parity for external checkers not currently packaged in `nixpkgs` (`nanoda_bin`, `con-leche`, `con-ron`).

## References

- Bhargavan, K., Buyse, M., Franceschino, L., Hansen, L. L., Kiefer, F., Schneider-Bensch, J., & Spitters, B. (2025). *hax: Verifying Security-Critical Rust Software using Multiple Provers*. IACR Cryptology ePrint Archive, Paper `2025/142`. https://eprint.iacr.org/2025/142
- `AeneasVerif` organization (`charon`, `aeneas`, `kraken`, `iris-lean`, `eurydice`, `scylla`): https://github.com/AeneasVerif
- `pereq-dev/hax` (`hax-lib`, Lean 4 via Aeneas, ProVerif, F*, Rocq, SSProve): https://github.com/pereq-dev/hax
- Independent multi-kernel proof export pipeline inspiration (Drew Sutherland, OpenAI BSD): https://math.mit.edu/~drew/openai-bsd/
- `elysian-realm` Wave `41K` (`DAB-752`) proof refereeing and `docs/references/metrics.json`.
