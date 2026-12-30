# elynix-dep

Clean-room, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` Haskell-syntax
dependent-type configuration frontend for `elynix` with zero GHC RTS dependency
(`DAB-3294`, Milestone M48.3).

## Features

- **Layout-sensitive parser**: indentation-delimited modules, `let`/`where`
  blocks, `--` and nested `{- -}` comments, QTT-annotated `Pi`/`Sigma` types,
  lambdas, extensible row-polymorphic records (`{ a : T | r }`), projections,
  and `data` declarations.
- **Quantitative Type Theory (QTT)**: `0` (erased), `1` (linear), and `omega`
  (unrestricted) multiplicities with semiring arithmetic and strict checking.
- **Dependent typing & safety**: bidirectional type checker, universe
  stratification (`Type0`..`Type8`), strict positivity checker for `data`
  declarations, and bounded Normalization by Evaluation (NbE) with de Bruijn
  indices/levels and a hard step budget (`MAX_NBE_STEPS = 4096`).
- **Deterministic lowering**: lowers checked configuration records into
  `elynix_typed_ir::TypedModule` and `elynix_drv::Derivation` via
  `elynix_typed_ir::lower_module`, preserving zero-IFD and `M28.6` policy gates.
- **Incremental LSP server**: zero-external-dep pure-Rust JSON-RPC 2.0 server
  ready for Zed with fingerprint-cached incremental analysis, diagnostics,
  hover (inferred dependent types and QTT multiplicities), go-to-definition,
  and row-field completion after `.`.
- **Concurrency**: lock-free absorbing `AtomicDepEpoch` verified under Loom
  DPOR (`#[cfg(all(test, loom))]`).

## License

Dual-licensed under `MIT OR Apache-2.0`.
