//! Clean-room Nix language lexer, AST, recursive-descent parser, and flake helpers.
//!
//! All parsing is pure safe Rust (`#![forbid(unsafe_code)]`) with zero external
//! dependencies and strict nesting-depth enforcement.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod ast;
pub mod flake;
pub mod lexer;
pub mod parser;

#[cfg(kani)]
mod kani_proofs;

pub use ast::{
    AttrKey, AttrPath, AttrSet, BinOp, Binding, Expr, ExprKind, Formal, Lambda, Lit, ParamPattern,
    Select, StringPart, UnaryOp,
};
pub use flake::{FlakeInput, FlakeLock, FlakeLockNode, FlakeMetadata, LockedRef};
pub use lexer::{Lexer, Token, TokenKind, is_ident_continue_byte, is_ident_start_byte};
pub use parser::{parse_expr, parse_expr_with_depth};

use std::fmt;

/// Default maximum parser recursion / nesting depth.
pub const DEFAULT_MAX_DEPTH: usize = 128;

/// Byte offset range in source input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    /// Inclusive start byte offset.
    pub start: usize,
    /// Exclusive end byte offset.
    pub end: usize,
}

impl Span {
    /// Constructs a new span from byte offsets.
    #[inline]
    #[must_use]
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    /// Merges two spans covering both endpoints.
    #[inline]
    #[must_use]
    pub const fn merge(self, other: Self) -> Self {
        let start = if self.start < other.start {
            self.start
        } else {
            other.start
        };
        let end = if self.end > other.end {
            self.end
        } else {
            other.end
        };
        Self { start, end }
    }
}

/// Zero-allocation nesting depth guard shared by the parser and Kani proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParserDepth {
    current: usize,
    max: usize,
}

impl ParserDepth {
    /// Creates a new depth tracker with the given inclusive maximum.
    #[inline]
    #[must_use]
    pub const fn new(max: usize) -> Self {
        Self { current: 0, max }
    }

    /// Returns the current nesting depth.
    #[inline]
    #[must_use]
    pub const fn current(self) -> usize {
        self.current
    }

    /// Returns the configured maximum nesting depth.
    #[inline]
    #[must_use]
    pub const fn max(self) -> usize {
        self.max
    }

    /// Attempts to enter one nesting level.
    ///
    /// Returns `false` (leaving `current` unchanged) if entering would exceed
    /// `max` or overflow `usize`.
    #[inline]
    #[must_use]
    pub fn try_enter(&mut self) -> bool {
        if self.current >= self.max {
            return false;
        }
        match self.current.checked_add(1) {
            Some(next) => {
                self.current = next;
                true
            }
            None => false,
        }
    }

    /// Leaves one nesting level, saturating at zero.
    #[inline]
    pub fn exit(&mut self) {
        self.current = self.current.saturating_sub(1);
    }
}

/// Structured error returned by the lexer, parser, and flake helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LangError {
    /// Human-readable error message.
    pub message: String,
    /// Source byte range where the error occurred.
    pub span: Span,
    /// Specific error classification.
    pub kind: LangErrorKind,
}

/// Error categories for `elynix-lang`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LangErrorKind {
    /// Invalid or unexpected lexical token.
    Lex,
    /// Grammar violation during parsing.
    Parse,
    /// Nesting exceeded the configured maximum depth.
    MaxDepthExceeded,
    /// Invalid flake metadata or `flake.lock` JSON.
    Flake,
}

impl LangError {
    /// Builds a new error with message, span, and kind.
    #[must_use]
    pub fn new(kind: LangErrorKind, span: Span, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            span,
            kind,
        }
    }

    /// Computes 1-based `(line, column)` for the error start offset against `src`.
    #[must_use]
    pub fn line_col(&self, src: &str) -> (usize, usize) {
        let end = self.span.start.min(src.len());
        let mut line = 1usize;
        let mut col = 1usize;
        for b in src.as_bytes().iter().take(end) {
            if *b == b'\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
        }
        (line, col)
    }
}

impl fmt::Display for LangError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} error at {}..{}: {}",
            self.kind, self.span.start, self.span.end, self.message
        )
    }
}

impl std::error::Error for LangError {}
