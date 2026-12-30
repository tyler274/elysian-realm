# elysian-proof-referee

Independent, zero-dependency, `#![forbid(unsafe_code)]` proof referee for
`lean4export` NDJSON format `3.1.0` artifacts.

## Design

- **No `.olean` or `lakefile.lean` execution**: Judging operates solely on
  serialized kernel export data (`lean4export` NDJSON `3.1.0`), keeping untrusted
  elaborator metaprogramming out of the verifier boundary.
- **Structural Challenge-vs-Solution comparison**: Normalizes universe
  parameter names, binder names, and `mdata` wrappers to canonical de Bruijn
  structure so renamed binders and extra helper lemmas are accepted while
  mutated/weakened statements or `axiom`-for-`thm` substitutions fail closed.
- **Strict axiom allowlist**: Permits only `propext`, `Classical.choice`, and
  `Quot.sound`. Rejects `sorryAx`, `Lean.ofReduceBool`, `Lean.trustCompiler`,
  and any custom axiom.
- **Declaration DAG cycle detection**: Iterative 3-color DFS detects direct and
  indirect cyclic dependencies with bounded stack usage.
- **Proof Atlas generation**: Emits deterministic JSON, Markdown, and Graphviz
  DOT summaries mapping theorems to lemma cones and transitive axiom closures.
- **Multi-kernel CLI probing**: Discovers external checkers (`lean4export`,
  `leanexport`, `nanoda_bin`, `con-leche`, `con-ron`, `lean`, `leanchecker`)
  and reports exact availability honestly without fabricating missing tools.

## License

Dual-licensed under `MIT OR Apache-2.0`.
