//! Quantitative Type Theory (QTT) multiplicity semiring and checker resource bounds.

use std::fmt;

/// Maximum universe level accepted during type checking (`Type0`..=`Type8`).
pub const MAX_UNIVERSE_LEVEL: u32 = 8;
/// Maximum reduction steps permitted per NbE normalization or conversion check.
pub const MAX_NBE_STEPS: usize = 4_096;
/// Maximum syntactic nesting depth allowed in parser, checker, and NbE.
pub const MAX_DEPTH: usize = 128;
/// Maximum AST node count accepted for a single source document.
pub const MAX_AST_NODES: usize = 8_192;
/// Maximum source document length in UTF-8 bytes.
pub const MAX_SOURCE_BYTES: usize = 262_144;
/// Maximum lexer token count accepted for a single source document.
pub const MAX_TOKENS: usize = 32_768;
/// Maximum diagnostics retained for a single document revision.
pub const MAX_DIAGNOSTICS: usize = 128;
/// Maximum fields permitted in a single extensible record type or literal.
pub const MAX_ROW_FIELDS: usize = 64;
/// Maximum simultaneously open documents tracked by the incremental LSP server.
pub const MAX_OPEN_DOCS: usize = 64;

/// QTT usage multiplicity forming the 3-element semiring `{0, 1, omega}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Multiplicity {
    /// Erased (`0`): permitted only in types and erased positions.
    Zero,
    /// Linear (`1`): must be consumed exactly once in computational positions.
    One,
    /// Unrestricted (`omega`): may be used zero or more times.
    Omega,
}

impl Multiplicity {
    /// Semiring addition (`0 + q = q`, `1 + 1 = omega`, `omega + q = omega`).
    #[must_use]
    pub const fn add(self, other: Self) -> Self {
        match (self, other) {
            (Self::Zero, q) | (q, Self::Zero) => q,
            (Self::One, Self::One) => Self::Omega,
            (Self::Omega, _) | (_, Self::Omega) => Self::Omega,
        }
    }

    /// Semiring multiplication (`0 * q = 0`, `1 * q = q`, `omega * omega = omega`).
    #[must_use]
    pub const fn mul(self, other: Self) -> Self {
        match (self, other) {
            (Self::Zero, _) | (_, Self::Zero) => Self::Zero,
            (Self::One, q) | (q, Self::One) => q,
            (Self::Omega, Self::Omega) => Self::Omega,
        }
    }

    /// Returns `true` if `used` satisfies a binding declared with multiplicity `self`.
    #[must_use]
    pub const fn allows_usage(self, used: Self) -> bool {
        match self {
            Self::Zero => matches!(used, Self::Zero),
            Self::One => matches!(used, Self::One),
            Self::Omega => true,
        }
    }

    /// Returns the canonical QTT label (`"0"`, `"1"`, or `"omega"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zero => "0",
            Self::One => "1",
            Self::Omega => "omega",
        }
    }
}

impl fmt::Display for Multiplicity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bounded reduction step counter guarding NbE normalization and conversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StepBudget {
    remaining: usize,
    limit: usize,
}

impl StepBudget {
    /// Creates a new step budget clamped to [`MAX_NBE_STEPS`].
    #[must_use]
    pub const fn new(limit: usize) -> Self {
        let clamped = if limit > MAX_NBE_STEPS {
            MAX_NBE_STEPS
        } else {
            limit
        };
        Self {
            remaining: clamped,
            limit: clamped,
        }
    }

    /// Consumes one reduction step, returning `false` when exhausted.
    pub fn tick(&mut self) -> bool {
        if self.remaining == 0 {
            false
        } else {
            self.remaining -= 1;
            true
        }
    }

    /// Returns the remaining step count.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.remaining
    }

    /// Returns the clamped budget ceiling.
    #[must_use]
    pub const fn limit(&self) -> usize {
        self.limit
    }
}

impl Default for StepBudget {
    fn default() -> Self {
        Self::new(MAX_NBE_STEPS)
    }
}
