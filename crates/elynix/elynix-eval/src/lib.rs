//! Clean-room Nix bytecode compiler, lazy-thunk VM, string contexts, and core builtins.
//!
//! Uses an arena-indexed heap (`ThunkId`, `EnvId`, `ClosureId`) with zero `Rc`
//! cycles and `#![forbid(unsafe_code)]`, ensuring deterministic leak-free
//! execution even on recursive bindings and blackholed cycles.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod builtins;
pub mod bytecode;
pub mod compiler;
pub mod json;
pub mod value;
pub mod vm;

#[cfg(kani)]
mod kani_proofs;

pub use json::{JsonValue, parse_json, to_json_string};
pub use value::{
    ContextKind, ContextMask, NixString, StepBudget, StringContext, ThunkId, ThunkLifecycle, Value,
};
pub use vm::{EvalConfig, Vm};

use std::fmt;

/// Convenience result alias for evaluation operations.
pub type EvalResult<T> = Result<T, EvalError>;

/// Structured evaluation error categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalErrorKind {
    /// Syntax, lex, or parser nesting-depth error from `elynix-lang`.
    Parse,
    /// Undefined identifier reference.
    UndefinedVar,
    /// Type mismatch during an operation or builtin call.
    TypeError,
    /// Missing attribute in a selection or `getAttr` call.
    MissingAttr,
    /// Duplicate attribute definition in an attribute set.
    DuplicateAttr,
    /// Index out of bounds (`head`/`tail`/`elemAt`).
    OutOfBounds,
    /// Division or arithmetic overflow.
    Arithmetic,
    /// Blackhole cycle detected while forcing a thunk.
    InfiniteRecursion,
    /// Assertion evaluated to `false`.
    AssertionFailed,
    /// User-raised `builtins.throw` (catchable by `builtins.tryEval`).
    Thrown,
    /// Fatal `builtins.abort` (not catchable by `builtins.tryEval`).
    Aborted,
    /// Invalid JSON input or unserializable value (e.g. function in `toJSON`).
    JsonError,
    /// Evaluation exceeded the configured step budget.
    StepLimitExceeded,
    /// Call stack exceeded the configured maximum depth.
    CallDepthExceeded,
    /// Feature intentionally not yet supported (e.g. `import` filesystem I/O).
    Unsupported,
    /// Generic builtin failure.
    BuiltinError,
}

/// Structured evaluation error with kind, message, and optional span/context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalError {
    /// Error classification.
    pub kind: EvalErrorKind,
    /// Human-readable diagnostic message.
    pub message: String,
    /// Optional source span in the expression being evaluated.
    pub span: Option<elynix_lang::Span>,
    /// Evaluation call-site trace notes (outermost last).
    pub trace: Vec<String>,
}

impl EvalError {
    /// Constructs a new evaluation error.
    #[must_use]
    pub fn new(kind: EvalErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            span: None,
            trace: Vec::new(),
        }
    }

    /// Attaches a source span to this error.
    #[must_use]
    pub fn with_span(mut self, span: elynix_lang::Span) -> Self {
        self.span = Some(span);
        self
    }

    /// Appends a trace note.
    #[must_use]
    pub fn with_trace(mut self, note: impl Into<String>) -> Self {
        self.trace.push(note.into());
        self
    }

    /// Returns `true` if `builtins.tryEval` is allowed to catch this error.
    ///
    /// Matches Nix semantics: `throw` and `assert` are catchable; `abort` and
    /// `InfiniteRecursion` propagate out of `tryEval`.
    #[inline]
    #[must_use]
    pub const fn is_catchable(&self) -> bool {
        matches!(
            self.kind,
            EvalErrorKind::Thrown | EvalErrorKind::AssertionFailed
        )
    }
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)?;
        if let Some(span) = self.span {
            write!(f, " (at {}..{})", span.start, span.end)?;
        }
        for frame in &self.trace {
            write!(f, "\n  while {frame}")?;
        }
        Ok(())
    }
}

impl std::error::Error for EvalError {}

impl From<elynix_lang::LangError> for EvalError {
    fn from(err: elynix_lang::LangError) -> Self {
        Self::new(EvalErrorKind::Parse, err.message).with_span(err.span)
    }
}

/// Parses and evaluates a Nix expression string using default settings,
/// returning its serialized JSON representation.
///
/// # Errors
/// Returns [`EvalError`] on parse, evaluation, or JSON serialization failure.
pub fn eval_to_json(src: &str) -> EvalResult<String> {
    eval_to_json_with_config(src, EvalConfig::default())
}

/// Parses and evaluates a Nix expression string with custom [`EvalConfig`],
/// returning its serialized JSON representation.
///
/// # Errors
/// Returns [`EvalError`] on parse, evaluation, or JSON serialization failure.
pub fn eval_to_json_with_config(src: &str, config: EvalConfig) -> EvalResult<String> {
    let mut vm = Vm::new(config);
    let root = vm.eval_str(src)?;
    let jval = vm.value_to_json(root)?;
    Ok(to_json_string(&jval))
}

/// Parses and evaluates a Nix expression string, returning the live [`Vm`] and
/// forced root [`ThunkId`].
///
/// # Errors
/// Returns [`EvalError`] on parse or evaluation failure.
pub fn eval_str(src: &str) -> EvalResult<(Vm, ThunkId)> {
    eval_str_with_config(src, EvalConfig::default())
}

/// Parses and evaluates a Nix expression string with custom [`EvalConfig`].
///
/// # Errors
/// Returns [`EvalError`] on parse or evaluation failure.
pub fn eval_str_with_config(src: &str, config: EvalConfig) -> EvalResult<(Vm, ThunkId)> {
    let mut vm = Vm::new(config);
    let root = vm.eval_str(src)?;
    Ok((vm, root))
}
