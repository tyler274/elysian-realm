# Chapter 23. Independent Multi-Kernel Proof Refereeing

> **Status:** `[Shipped]` (`elysian-proof-referee` and NDJSON `3.1.0` certificate checking).

Formal assurance for kernel and bootloader invariants should not trust the
same runtime that builds or elaborates a candidate proof. Inspired by Drew
Sutherland's OpenAI BSD independent verification pipeline
(`https://math.mit.edu/~drew/openai-bsd/`), Elysian Realm separates proof
*generation* from proof *refereeing* using serialized `lean4export` NDJSON
format `3.1.0` artifacts.

## 23.1. Why `.olean` and `lakefile.lean` Execution Are Excluded

Evaluating a submitted `.olean` file or running `lakefile.lean` inside a
judging runner executes arbitrary elaborator metaprograms and build scripts.
Even a benign bug or compromised helper macro can:

- register unsafe compiler-trusted axioms (`Lean.ofReduceBool`,
  `Lean.trustCompiler`),
- mutate tactic state or shadow theorem binders to weaken a target statement,
- introduce `sorryAx` placeholders deep inside transitive helper lemmas, or
- execute arbitrary host commands during build evaluation.

By stripping verification down to pure serialized `lean4export` NDJSON `3.1.0`
records, the referee never executes untrusted code, never loads `.olean`
bytecode, and never invokes `lake`.

## 23.2. Architecture of `elysian-proof-referee`

The standalone zero-dependency crate `crates/elysian-proof-referee/`
(`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`) enforces five independent
checks:

1. **Strict NDJSON `3.1.0` parsing (`json.rs`, `ndjson.rs`):** rejects
   duplicate JSON keys, trailing data, excessive nesting depth, missing `meta`
   headers, mismatched format versions, unresolved index references, and
   unknown record tags.
2. **Structural Challenge-vs-Solution comparison (`compare.rs`):** normalizes
   universe parameter lists to positional indices, erases binder names to pure
   de Bruijn structure, and strips `mdata` wrappers. Renamed binders and extra
   helper `def`/`thm` lemmas remain accepted, while mutated statements, universe
   arity changes, `unsafe` declarations, or `axiom`-for-`thm` substitutions
   fail closed.
3. **Strict axiom allowlist (`verify.rs`):** permits only `propext`,
   `Classical.choice`, and `Quot.sound`. Every declaration in the target
   theorem's transitive dependency cone is checked, rejecting `sorryAx`,
   `Lean.ofReduceBool`, `Lean.trustCompiler`, and any custom axiom.
4. **Iterative DAG cycle detection (`verify.rs`):** a bounded 3-color DFS
   rejects both direct self-loops and indirect multi-hop dependency cycles
   without risking stack overflow.
5. **Proof Atlas generation (`verify.rs`):** emits deterministic JSON,
   Markdown, and Graphviz DOT graphs mapping each theorem to its direct
   dependencies, transitive lemma cone size, and axiom closure.

## 23.3. Multi-Kernel Verification Strategy

`elysian-proof-referee probe-kernels --json` probes external independent
checkers (`lean`, `leanchecker`, `leanexport`, `lean4export`, `nanoda_bin`,
`con-leche`, and `con-ron`) and reports exact `available` or `unavailable`
status without ever fabricating missing tools.

In a full multi-kernel deployment, the same NDJSON `3.1.0` export passes through:

- `elysian-proof-referee` for statement equality, axiom allowlist, DAG
  acyclicity, and Proof Atlas generation,
- Lean 4's built-in `leanchecker` / `leanexport` (`4.35.0`), and
- independent third-party kernel implementations (`nanoda_bin`, `con-leche`,
  `con-ron`) when installed in the judging sandbox.

## 23.4. Integration Points

- **Elysia ATG & kernel invariants (`formal/lean/`):** theorem challenges
  mirror production scheduling, CBS, buddy-pool, PIP, SPSC ring, and RAIDZ
  statements in `formal/lean/KernelInvariantsNonVacuous.lean`, exporting clean
  NDJSON `3.1.0` artifacts for independent refereeing.
- **PhiLia093 bootloader challenges:** boot-time invariants (memory-map
  planning, span disjointness, alignment, and verified rollback rules) plug
  into the same Challenge-vs-Solution workflow once `PhiLia093` exports Lean 4
  challenge specifications under `DAB-752`.

## 23.5. Verification Oracle

Run the offline oracle driver with the compiled binary:

```sh
python3 nix/packages/proof-referee-oracle/oracle.py \
  --bin crates/elysian-proof-referee/target/release/elysian-proof-referee
```

The oracle confirms positive alpha-equivalent acceptance, all four negative
mutation gates (mutated statement, custom axiom, `sorryAx`, and cyclic
dependency), Proof Atlas generation, and honest kernel availability reporting.
