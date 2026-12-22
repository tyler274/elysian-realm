//! Runtime values, arena handles, thunk blackhole lifecycle, and string contexts.

use std::collections::{BTreeMap, BTreeSet};

use crate::builtins::BuiltinId;
use crate::bytecode::ChunkId;

/// Arena handle for a lazily evaluated thunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ThunkId(pub usize);

/// Arena handle for a lexical scope environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EnvId(pub usize);

/// Arena handle for a closure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClosureId(pub usize);

/// Zero-allocation bitmask summarizing the kinds of context attached to a string.
///
/// Used both inside [`StringContext`] and directly in bounded Kani proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ContextMask(u8);

impl ContextMask {
    /// No special context (plain string).
    pub const NONE: Self = Self(0);
    /// References a plain copied store path.
    pub const PATH: Self = Self(1 << 0);
    /// References a derivation (`.drv`) path.
    pub const DERIVATION: Self = Self(1 << 1);
    /// References a specific output of a derivation.
    pub const OUTPUT: Self = Self(1 << 2);

    /// Returns the union of two context masks.
    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if `self` contains every bit in `other`.
    #[inline]
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if no context bits are set.
    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns the raw bitmask value.
    #[inline]
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }
}

/// Classification of an individual Nix string-context dependency.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ContextKind {
    /// Plain store path copied into the store.
    Path(String),
    /// Derivation path (all outputs).
    Derivation(String),
    /// Specific named output of a derivation.
    Output {
        /// Derivation store path.
        drv_path: String,
        /// Output name (e.g. `"out"`, `"dev"`).
        output: String,
    },
}

impl ContextKind {
    /// Returns the corresponding [`ContextMask`] bit.
    #[inline]
    #[must_use]
    pub const fn mask(&self) -> ContextMask {
        match self {
            Self::Path(_) => ContextMask::PATH,
            Self::Derivation(_) => ContextMask::DERIVATION,
            Self::Output { .. } => ContextMask::OUTPUT,
        }
    }
}

/// Set of store-path dependencies carried by a Nix string.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StringContext {
    entries: BTreeSet<ContextKind>,
    mask: ContextMask,
}

impl StringContext {
    /// Creates an empty string context.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Creates a context containing a single dependency.
    #[must_use]
    pub fn single(kind: ContextKind) -> Self {
        let mut ctx = Self::default();
        ctx.insert(kind);
        ctx
    }

    /// Inserts a dependency and updates the summary mask.
    pub fn insert(&mut self, kind: ContextKind) {
        self.mask = self.mask.union(kind.mask());
        self.entries.insert(kind);
    }

    /// Merges all dependencies from `other` into `self`.
    pub fn merge(&mut self, other: &Self) {
        self.mask = self.mask.union(other.mask);
        for entry in &other.entries {
            self.entries.insert(entry.clone());
        }
    }

    /// Returns the summary [`ContextMask`].
    #[inline]
    #[must_use]
    pub const fn mask(&self) -> ContextMask {
        self.mask
    }

    /// Returns `true` if no dependencies are tracked.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates over tracked dependencies in deterministic order.
    pub fn iter(&self) -> impl Iterator<Item = &ContextKind> {
        self.entries.iter()
    }
}

/// A Nix string together with its propagated [`StringContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixString {
    /// UTF-8 string content.
    pub text: String,
    /// Propagated store-path dependencies.
    pub context: StringContext,
}

impl NixString {
    /// Constructs a plain context-free string.
    #[must_use]
    pub fn plain(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            context: StringContext::empty(),
        }
    }

    /// Constructs a string with an explicit context.
    #[must_use]
    pub fn with_context(text: impl Into<String>, context: StringContext) -> Self {
        Self {
            text: text.into(),
            context,
        }
    }

    /// Concatenates two strings, unioning their contexts.
    #[must_use]
    pub fn concat(&self, other: &Self) -> Self {
        let mut text = String::with_capacity(self.text.len() + other.text.len());
        text.push_str(&self.text);
        text.push_str(&other.text);
        let mut context = self.context.clone();
        context.merge(&other.context);
        Self { text, context }
    }
}

/// Zero-allocation thunk blackhole lifecycle state machine.
///
/// Shared directly between the VM thunk arena and bounded Kani proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThunkLifecycle {
    /// Not yet forced.
    Unevaluated,
    /// Currently being forced on the call stack (blackholed).
    Blackhole,
    /// Forced and memoized.
    Evaluated,
}

/// Outcome of attempting to enter evaluation of a thunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForceTransition {
    /// Transitioned `Unevaluated -> Blackhole`; caller must evaluate now.
    Evaluate,
    /// Already `Blackhole`; caller must report infinite recursion.
    CycleDetected,
    /// Already `Evaluated`; caller may return cached value.
    AlreadyEvaluated,
}

impl ThunkLifecycle {
    /// Attempts to begin forcing this thunk.
    #[inline]
    #[must_use]
    pub fn begin_force(&mut self) -> ForceTransition {
        match *self {
            Self::Unevaluated => {
                *self = Self::Blackhole;
                ForceTransition::Evaluate
            }
            Self::Blackhole => ForceTransition::CycleDetected,
            Self::Evaluated => ForceTransition::AlreadyEvaluated,
        }
    }

    /// Marks evaluation complete (`Blackhole -> Evaluated`).
    ///
    /// Returns `true` if the transition was valid.
    #[inline]
    #[must_use]
    pub fn finish_force(&mut self) -> bool {
        if *self == Self::Blackhole {
            *self = Self::Evaluated;
            true
        } else {
            false
        }
    }

    /// Resets a blackholed thunk back to `Unevaluated` after a catchable error.
    ///
    /// Returns `true` if the thunk was blackholed and reset.
    #[inline]
    #[must_use]
    pub fn reset_on_error(&mut self) -> bool {
        if *self == Self::Blackhole {
            *self = Self::Unevaluated;
            true
        } else {
            false
        }
    }
}

/// Zero-allocation evaluation step budget guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepBudget {
    used: u64,
    limit: u64,
}

impl StepBudget {
    /// Creates a new step budget with the given maximum number of steps.
    #[inline]
    #[must_use]
    pub const fn new(limit: u64) -> Self {
        Self { used: 0, limit }
    }

    /// Returns the number of steps consumed so far.
    #[inline]
    #[must_use]
    pub const fn used(self) -> u64 {
        self.used
    }

    /// Returns the configured maximum number of steps.
    #[inline]
    #[must_use]
    pub const fn limit(self) -> u64 {
        self.limit
    }

    /// Consumes one step, returning `false` if the budget is exhausted.
    #[inline]
    #[must_use]
    pub fn tick(&mut self) -> bool {
        if self.used >= self.limit {
            return false;
        }
        match self.used.checked_add(1) {
            Some(next) => {
                self.used = next;
                true
            }
            None => false,
        }
    }
}

/// Runtime Nix value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `null`
    Null,
    /// Boolean value.
    Bool(bool),
    /// 64-bit signed integer.
    Int(i64),
    /// IEEE 754 float.
    Float(f64),
    /// String with optional store context.
    String(NixString),
    /// Filesystem path literal.
    Path(String),
    /// Lazy list of thunk handles.
    List(Vec<ThunkId>),
    /// Attribute set mapping sorted keys to thunk handles.
    Attrs(BTreeMap<String, ThunkId>),
    /// User-defined lambda closure.
    Lambda(ClosureId),
    /// Built-in function.
    Builtin(BuiltinId),
    /// Partially applied built-in function.
    PartialBuiltin(BuiltinId, Vec<ThunkId>),
}

impl Value {
    /// Returns the Nix `builtins.typeOf` name for this value.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Float(_) => "float",
            Self::String(_) => "string",
            Self::Path(_) => "path",
            Self::List(_) => "list",
            Self::Attrs(_) => "set",
            Self::Lambda(_) | Self::Builtin(_) | Self::PartialBuiltin(..) => "lambda",
        }
    }
}

/// Suspended thunk payload stored inside the VM arena.
#[derive(Debug, Clone)]
pub enum ThunkPayload {
    /// Compiled bytecode chunk + captured lexical environment.
    Deferred {
        /// Bytecode chunk to evaluate.
        chunk: ChunkId,
        /// Captured lexical scope.
        env: EnvId,
    },
    /// Already evaluated value (used for literals and memoized results).
    Value(Value),
}

/// Single thunk slot in the VM arena.
#[derive(Debug, Clone)]
pub struct ThunkCell {
    /// Blackhole lifecycle state.
    pub lifecycle: ThunkLifecycle,
    /// Deferred computation or memoized value.
    pub payload: ThunkPayload,
}

/// Lexical scope frame stored in the VM arena.
#[derive(Debug, Clone)]
pub struct EnvFrame {
    /// Parent lexical scope, if any.
    pub parent: Option<EnvId>,
    /// Local bindings in this scope.
    pub bindings: BTreeMap<String, ThunkId>,
    /// Optional `with` attribute set thunk pushed at this scope.
    pub with_env: Option<ThunkId>,
}

/// User-defined closure stored in the VM arena.
#[derive(Debug, Clone)]
pub struct Closure {
    /// Captured lexical environment.
    pub env: EnvId,
    /// Parameter specification.
    pub param: crate::bytecode::ParamSpec,
    /// Body bytecode chunk.
    pub body: ChunkId,
}
