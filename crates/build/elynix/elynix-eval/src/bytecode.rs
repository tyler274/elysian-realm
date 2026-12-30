//! Compact bytecode representation for the clean-room Nix VM.

use elynix_lang::{BinOp, Span, UnaryOp};

/// Handle identifying a compiled [`Chunk`] inside the VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChunkId(pub usize);

/// Compiled bytecode chunk with instruction stream and metadata.
#[derive(Debug, Clone)]
pub struct Chunk {
    /// Instruction sequence.
    pub ops: Vec<Op>,
    /// Source span for each instruction (parallel to `ops`).
    pub spans: Vec<Span>,
    /// Constant pool.
    pub consts: Vec<Const>,
}

impl Chunk {
    /// Creates an empty chunk.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ops: Vec::new(),
            spans: Vec::new(),
            consts: Vec::new(),
        }
    }

    /// Appends an instruction with its source span and returns its index.
    pub fn emit(&mut self, op: Op, span: Span) -> usize {
        let idx = self.ops.len();
        self.ops.push(op);
        self.spans.push(span);
        idx
    }

    /// Adds a constant to the pool and returns its index.
    pub fn add_const(&mut self, c: Const) -> usize {
        let idx = self.consts.len();
        self.consts.push(c);
        idx
    }

    /// Patches a jump target at instruction index `at`.
    pub fn patch_jump(&mut self, at: usize, target: usize) {
        match &mut self.ops[at] {
            Op::Jump(dst) | Op::JumpIfFalse(dst) | Op::JumpIfTrue(dst) => *dst = target,
            _ => unreachable!("patch_jump called on non-jump opcode"),
        }
    }
}

impl Default for Chunk {
    fn default() -> Self {
        Self::new()
    }
}

/// Constant pool entries.
#[derive(Debug, Clone, PartialEq)]
pub enum Const {
    /// 64-bit integer literal.
    Int(i64),
    /// IEEE 754 float literal.
    Float(f64),
    /// Plain string literal.
    Str(String),
    /// Path literal.
    Path(String),
    /// Search path literal (`<nixpkgs>`).
    SearchPath(String),
    /// Bare URI literal.
    Uri(String),
}

/// Compiled parameter pattern for a lambda closure.
#[derive(Debug, Clone)]
pub enum ParamSpec {
    /// Simple identifier parameter `x: ...`.
    Ident(String),
    /// Attribute set pattern `{ a, b ? default, ... }@bind: ...`.
    Attrs {
        /// Optional `@` alias binding the full argument set.
        bind: Option<String>,
        /// Formal parameters and optional default chunks.
        formals: Vec<(String, Option<ChunkId>)>,
        /// Whether `...` accepts extra attributes.
        ellipsis: bool,
    },
}

/// Compiled key segment in an attribute path.
#[derive(Debug, Clone)]
pub enum KeyPlan {
    /// Static attribute name.
    Static(String),
    /// Dynamic attribute expression chunk.
    Dynamic(ChunkId),
}

/// Compiled attribute assignment binding.
#[derive(Debug, Clone)]
pub struct AttrPlan {
    /// Dotted attribute path.
    pub path: Vec<KeyPlan>,
    /// Value expression chunk.
    pub value: ChunkId,
    /// Source span of the binding.
    pub span: Span,
}

/// Compiled `inherit` clause.
#[derive(Debug, Clone)]
pub struct InheritPlan {
    /// Optional source expression `(expr)`.
    pub from: Option<ChunkId>,
    /// Inherited attribute names (static or dynamic).
    pub names: Vec<KeyPlan>,
    /// Source span of the clause.
    pub span: Span,
}

/// Virtual machine instruction set.
#[derive(Debug, Clone)]
pub enum Op {
    /// Push a constant value (wrapped as an evaluated thunk).
    LoadConst(usize),
    /// Resolve a variable lexically, falling back to active `with` scopes.
    LoadVar(String),
    /// Push a deferred thunk for `chunk` capturing the current environment.
    MakeThunk(ChunkId),
    /// Build a list from the top `n` thunk handles on the stack.
    MakeList(usize),
    /// Build an attribute set (regular or `rec`).
    MakeAttrs {
        /// Whether top-level static attributes are visible inside each other.
        recursive: bool,
        /// Attribute bindings.
        attrs: Vec<AttrPlan>,
        /// Inherit clauses.
        inherits: Vec<InheritPlan>,
    },
    /// Create a `let ... in body` scope and execute `body`.
    LetIn {
        /// Attribute bindings.
        attrs: Vec<AttrPlan>,
        /// Inherit clauses.
        inherits: Vec<InheritPlan>,
        /// Body chunk.
        body: ChunkId,
    },
    /// Create a `with env; body` scope and execute `body`.
    With {
        /// Environment expression chunk.
        env: ChunkId,
        /// Body chunk.
        body: ChunkId,
    },
    /// Create a lambda closure capturing the current environment.
    MakeLambda {
        /// Parameter specification.
        param: ParamSpec,
        /// Body chunk.
        body: ChunkId,
    },
    /// Call top-of-stack callee with argument thunk below/above: pops `arg` then `func`.
    Call,
    /// Select a dotted attribute path from top-of-stack target.
    Select {
        /// Dotted path.
        path: Vec<KeyPlan>,
        /// Optional fallback chunk (`or default`).
        default: Option<ChunkId>,
    },
    /// Check whether a dotted attribute path exists on top-of-stack target.
    HasAttr(Vec<KeyPlan>),
    /// Force top-of-stack thunk to weak head normal form (WHNF) and apply unary op.
    Unary(UnaryOp),
    /// Force top two thunks and apply eager binary operator.
    Binary(BinOp),
    /// Concatenate top `n` thunks as strings, unioning string contexts.
    ConcatStr(usize),
    /// Force top-of-stack thunk as bool; if `false`, jump to target (leaving `false` thunk on stack).
    JumpIfFalse(usize),
    /// Force top-of-stack thunk as bool; if `true`, jump to target (leaving `true` thunk on stack).
    JumpIfTrue(usize),
    /// Unconditional jump to target instruction index.
    Jump(usize),
    /// Pop top thunk from stack.
    Pop,
    /// Force top-of-stack thunk as bool and fail with `AssertionFailed` if false.
    Assert,
    /// Return top-of-stack thunk from the current chunk.
    Return,
}
