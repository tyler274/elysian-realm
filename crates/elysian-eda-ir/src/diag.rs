//! Source-spanned diagnostics with bounded memory retention.

use crate::limits::MAX_DIAGNOSTICS;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Origin hardware description language.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceLang {
    /// SystemVerilog / Verilog (`2005-2023`).
    SystemVerilog,
    /// VHDL (`1993-2019`).
    Vhdl,
    /// Unified RTLIR validator.
    RtlIr,
}

impl SourceLang {
    /// Short lowercase label used in canonical formatting.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemVerilog => "sv",
            Self::Vhdl => "vhdl",
            Self::RtlIr => "rtlir",
        }
    }
}

/// Diagnostic severity level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// Informational note.
    Note,
    /// Non-fatal warning.
    Warning,
    /// Fatal parse, elaboration, or validation error.
    Error,
}

/// Byte offset and 1-based line/column span within a source buffer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Span {
    /// Inclusive start byte offset.
    pub start: usize,
    /// Exclusive end byte offset.
    pub end: usize,
    /// 1-based line number.
    pub line: u32,
    /// 1-based column number.
    pub col: u32,
}

impl Span {
    /// Constructs a new source span.
    #[must_use]
    pub const fn new(start: usize, end: usize, line: u32, col: u32) -> Self {
        Self {
            start,
            end,
            line,
            col,
        }
    }
}

/// Structured frontend or IR diagnostic message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// Source language emitting the diagnostic.
    pub lang: SourceLang,
    /// Diagnostic severity.
    pub severity: Severity,
    /// Source location span.
    pub span: Span,
    /// Human-readable message.
    pub message: String,
}

impl Diagnostic {
    /// Constructs a new diagnostic.
    #[must_use]
    pub fn new(lang: SourceLang, severity: Severity, span: Span, message: String) -> Self {
        Self {
            lang,
            severity,
            span,
            message,
        }
    }

    /// Constructs an error diagnostic.
    #[must_use]
    pub fn error(lang: SourceLang, span: Span, message: String) -> Self {
        Self::new(lang, Severity::Error, span, message)
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sev = match self.severity {
            Severity::Note => "note",
            Severity::Warning => "warning",
            Severity::Error => "error",
        };
        write!(
            f,
            "[{}] {}:{}: {}: {}",
            self.lang.as_str(),
            self.span.line,
            self.span.col,
            sev,
            self.message
        )
    }
}

/// Bounded diagnostic collector preventing unbounded error-flood allocation.
#[derive(Clone, Debug, Default)]
pub struct DiagnosticSink {
    items: Vec<Diagnostic>,
    dropped: usize,
}

impl DiagnosticSink {
    /// Creates an empty diagnostic sink.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: Vec::new(),
            dropped: 0,
        }
    }

    /// Appends `diag` if capacity remains below [`MAX_DIAGNOSTICS`]; otherwise increments `dropped`.
    pub fn push(&mut self, diag: Diagnostic) {
        if self.items.len() < MAX_DIAGNOSTICS {
            self.items.push(diag);
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// Returns all retained diagnostics.
    #[must_use]
    pub fn items(&self) -> &[Diagnostic] {
        &self.items
    }

    /// Returns the count of diagnostics dropped after hitting [`MAX_DIAGNOSTICS`].
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// Returns `true` if any error diagnostic was recorded.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.items.iter().any(|d| d.severity == Severity::Error)
    }
}
