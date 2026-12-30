//! Clean-room Haskell-syntax dependent-type configuration frontend for `elynix`
//! (`DAB-3294`, Milestone M48.3), featuring QTT multiplicities, `Pi`/`Sigma`,
//! extensible row-polymorphic records, strict positivity checking, bounded NbE,
//! deterministic lowering to `elynix-typed-ir` / `elynix-drv`, and a pure-Rust
//! incremental LSP server ready for Zed.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod checker;
pub mod latch;
pub mod lsp;
pub mod nbe;
pub mod qtt;
pub mod syntax;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use checker::{
    CheckedModule, CompletionEntry, DefLink, DepLowerError, HoverEntry, check_module,
    is_strictly_positive, lookup_field, lower_checked_to_drvs, lower_checked_to_typed_module,
};
pub use latch::{
    AtomicDepEpoch, DEP_EPOCH_MASK, DEP_EPOCH_SHIFT, DEP_FAULT_BIT, DEP_HITS_MASK, pack_dep_epoch,
    unpack_dep_epoch,
};
pub use lsp::{
    DefinitionResponse, HoverResponse, IncrementalWorkspace, MAX_LSP_HEADER_LINE_BYTES,
    MAX_LSP_HEADERS, fnv1a_64, format_lsp_frame, read_lsp_frame,
};
pub use nbe::{Closure, NbeError, Neutral, Term, Val, apply, conv, eval, format_val, quote};
pub use qtt::{
    MAX_AST_NODES, MAX_DEPTH, MAX_DIAGNOSTICS, MAX_NBE_STEPS, MAX_OPEN_DOCS, MAX_ROW_FIELDS,
    MAX_SOURCE_BYTES, MAX_TOKENS, MAX_UNIVERSE_LEVEL, Multiplicity, StepBudget,
};
pub use syntax::{
    DataCtor, Decl, Diagnostic, Expr, ExprKind, Module, PrimKind, RowField, Severity, Span,
    line_col_to_offset, parse_module,
};

/// Parses and type-checks a source string end-to-end.
pub fn analyze_source(src: &str) -> Result<CheckedModule, Vec<Diagnostic>> {
    let module = parse_module(src)?;
    let checked = check_module(&module);
    if checked.diagnostics.is_empty() {
        Ok(checked)
    } else {
        Err(checked.diagnostics)
    }
}
