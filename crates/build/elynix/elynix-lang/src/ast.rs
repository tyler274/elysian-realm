//! Abstract syntax tree (AST) definitions for the Nix expression language.

use crate::Span;

/// A parsed Nix expression with its source span.
#[derive(Debug, Clone, PartialEq)]
pub struct Expr {
    /// Source span covering this expression.
    pub span: Span,
    /// Expression payload.
    pub kind: ExprKind,
}

impl Expr {
    /// Constructs a new expression node.
    #[must_use]
    pub fn new(span: Span, kind: ExprKind) -> Self {
        Self { span, kind }
    }
}

/// Nix expression node kinds.
#[derive(Debug, Clone, PartialEq)]
pub enum ExprKind {
    /// Literal value (int, float, path, search path, URI).
    Lit(Lit),
    /// String or indented string with optional `${...}` interpolations.
    Str(Vec<StringPart>),
    /// Identifier reference.
    Ident(String),
    /// List literal `[ e1 e2 ... ]`.
    List(Vec<Expr>),
    /// Attribute set literal `{ ... }` or `rec { ... }`.
    Attrs(AttrSet),
    /// Attribute selection `expr.a.b` with optional `or default`.
    Select(Select),
    /// Has-attribute test `expr ? a.b`.
    HasAttr {
        /// Target expression.
        target: Box<Expr>,
        /// Attribute path to check.
        path: AttrPath,
    },
    /// Unary operation (`!e`, `-e`).
    Unary {
        /// Unary operator.
        op: UnaryOp,
        /// Operand expression.
        expr: Box<Expr>,
    },
    /// Binary operation (`e1 op e2`).
    Binary {
        /// Binary operator.
        op: BinOp,
        /// Left-hand operand.
        lhs: Box<Expr>,
        /// Right-hand operand.
        rhs: Box<Expr>,
    },
    /// Function application `f arg`.
    Apply {
        /// Callee expression.
        func: Box<Expr>,
        /// Argument expression.
        arg: Box<Expr>,
    },
    /// Lambda abstraction.
    Lambda(Lambda),
    /// `if cond then then_expr else else_expr`.
    If {
        /// Condition expression.
        cond: Box<Expr>,
        /// Branch evaluated when condition is `true`.
        then_expr: Box<Expr>,
        /// Branch evaluated when condition is `false`.
        else_expr: Box<Expr>,
    },
    /// `assert cond; body`.
    Assert {
        /// Assertion predicate.
        cond: Box<Expr>,
        /// Body expression evaluated when assertion holds.
        body: Box<Expr>,
    },
    /// `with env; body`.
    With {
        /// Expression yielding an attribute set pushed onto the dynamic scope.
        env: Box<Expr>,
        /// Body expression.
        body: Box<Expr>,
    },
    /// `let bindings in body`.
    LetIn {
        /// Mutually recursive local bindings.
        bindings: Vec<Binding>,
        /// Body expression.
        body: Box<Expr>,
    },
}

/// Scalar literal values.
#[derive(Debug, Clone, PartialEq)]
pub enum Lit {
    /// 64-bit signed integer literal.
    Int(i64),
    /// IEEE 754 floating-point literal.
    Float(f64),
    /// Absolute or relative filesystem path literal.
    Path(String),
    /// Angle-bracket search path literal `<nixpkgs>`.
    SearchPath(String),
    /// Bare URI literal (`https://...`).
    Uri(String),
}

/// Segment of an interpolated string literal.
#[derive(Debug, Clone, PartialEq)]
pub enum StringPart {
    /// Static literal text segment.
    Text(String),
    /// Interpolated `${expr}` segment.
    Interp(Expr),
}

/// Attribute set literal `{ ... }` or `rec { ... }`.
#[derive(Debug, Clone, PartialEq)]
pub struct AttrSet {
    /// Whether this attribute set is recursive (`rec { ... }`).
    pub recursive: bool,
    /// Attribute bindings and `inherit` clauses.
    pub bindings: Vec<Binding>,
}

/// A binding inside `{ ... }` or `let ... in`.
#[derive(Debug, Clone, PartialEq)]
pub enum Binding {
    /// `a.b."c" = expr;`
    Attr {
        /// Dotted attribute path.
        path: AttrPath,
        /// Assigned value expression.
        value: Expr,
        /// Source span of the binding.
        span: Span,
    },
    /// `inherit a b;` or `inherit (src) a b;`
    Inherit {
        /// Optional source expression `(src)`.
        from: Option<Box<Expr>>,
        /// Inherited attribute names (with spans).
        names: Vec<(AttrKey, Span)>,
        /// Source span of the entire `inherit` clause.
        span: Span,
    },
}

/// Non-empty dotted attribute path.
pub type AttrPath = Vec<AttrKey>;

/// Single key segment in an attribute path.
#[derive(Debug, Clone, PartialEq)]
pub enum AttrKey {
    /// Static identifier or static string key.
    Static(String),
    /// Dynamic interpolated key `"${expr}"` or `${expr}`.
    Dynamic(Expr),
}

/// Attribute selection `target.path [or default]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Select {
    /// Base expression being selected from.
    pub target: Box<Expr>,
    /// Dotted path to select.
    pub path: AttrPath,
    /// Optional fallback expression after `or`.
    pub default: Option<Box<Expr>>,
}

/// Lambda function definition.
#[derive(Debug, Clone, PartialEq)]
pub struct Lambda {
    /// Parameter specification.
    pub param: ParamPattern,
    /// Function body.
    pub body: Box<Expr>,
}

/// Function parameter pattern.
#[derive(Debug, Clone, PartialEq)]
pub enum ParamPattern {
    /// Simple identifier parameter `x: body`.
    Ident(String),
    /// Attribute pattern `{ a, b ? default, ... }@bind: body`.
    Attrs {
        /// Optional `@` alias binding the full argument attribute set.
        bind: Option<String>,
        /// Formal attributes in the pattern.
        formals: Vec<Formal>,
        /// Whether `...` allows extra attributes.
        ellipsis: bool,
    },
}

/// Single formal entry in an attribute parameter pattern.
#[derive(Debug, Clone, PartialEq)]
pub struct Formal {
    /// Attribute name.
    pub name: String,
    /// Optional default expression (`? default`).
    pub default: Option<Expr>,
    /// Source span of the formal.
    pub span: Span,
}

/// Unary operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    /// Arithmetic negation `-x`.
    Neg,
    /// Logical negation `!x`.
    Not,
}

/// Binary operators with Nix precedence and associativity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    /// `++` (list concatenation, right-associative).
    Concat,
    /// `*` (multiplication, left-associative).
    Mul,
    /// `/` (division, left-associative).
    Div,
    /// `+` (addition / string concat, left-associative).
    Add,
    /// `-` (subtraction, left-associative).
    Sub,
    /// `//` (attribute set update, right-associative).
    Update,
    /// `<` (non-associative).
    Lt,
    /// `<=` (non-associative).
    Le,
    /// `>` (non-associative).
    Gt,
    /// `>=` (non-associative).
    Ge,
    /// `==` (non-associative).
    Eq,
    /// `!=` (non-associative).
    Ne,
    /// `&&` (right-associative).
    And,
    /// `||` (right-associative).
    Or,
    /// `->` (implication, right-associative).
    Impl,
}

/// Associativity class of a Nix binary operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Associativity {
    /// Left-associative (`(a op b) op c`).
    Left,
    /// Right-associative (`a op (b op c)`).
    Right,
    /// Non-associative (chaining requires parentheses).
    None,
}

impl BinOp {
    /// Returns the Nix precedence level (higher binds tighter).
    ///
    /// Note: unary `!` sits between `Add`/`Sub` (precedence 8) and `Update`
    /// (precedence 6); unary `-` binds tighter than `Concat` (precedence 10).
    #[inline]
    #[must_use]
    pub const fn precedence(self) -> u8 {
        match self {
            Self::Impl => 1,
            Self::Or => 2,
            Self::And => 3,
            Self::Eq | Self::Ne => 4,
            Self::Lt | Self::Le | Self::Gt | Self::Ge => 5,
            Self::Update => 6,
            Self::Add | Self::Sub => 8,
            Self::Mul | Self::Div => 9,
            Self::Concat => 10,
        }
    }

    /// Returns the Nix associativity class for this operator.
    #[inline]
    #[must_use]
    pub const fn associativity(self) -> Associativity {
        match self {
            Self::Mul | Self::Div | Self::Add | Self::Sub => Associativity::Left,
            Self::Concat | Self::Update | Self::And | Self::Or | Self::Impl => Associativity::Right,
            Self::Lt | Self::Le | Self::Gt | Self::Ge | Self::Eq | Self::Ne => Associativity::None,
        }
    }
}
