//! Layout-sensitive lexer, AST, diagnostics, and parser for `elynix-dep`.

use std::fmt;

use crate::qtt::{
    MAX_AST_NODES, MAX_DEPTH, MAX_DIAGNOSTICS, MAX_ROW_FIELDS, MAX_SOURCE_BYTES, MAX_TOKENS,
    MAX_UNIVERSE_LEVEL, Multiplicity,
};

/// Source byte and 0-based line/column span.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Span {
    /// Start byte offset (inclusive).
    pub start: usize,
    /// End byte offset (exclusive).
    pub end: usize,
    /// 0-based start line.
    pub line: u32,
    /// 0-based start column in UTF-8 characters.
    pub col: u32,
}

impl Span {
    /// Combines two spans into their covering range.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        Self {
            start: self.start,
            end: other.end,
            line: self.line,
            col: self.col,
        }
    }

    /// Returns `true` if `(line, col)` falls on the same line within `[self.col, self.col + len)`.
    #[must_use]
    pub fn contains_pos(self, line: u32, col: u32) -> bool {
        if self.line != line {
            return false;
        }
        let width = self.end.saturating_sub(self.start) as u32;
        col >= self.col && col <= self.col.saturating_add(width)
    }
}

/// Severity level for diagnostics emitted by parser, checker, or lowering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// Blocking error that prevents lowering.
    Error,
    /// Non-blocking informational warning.
    Warning,
}

/// Structured diagnostic with source span and stable code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// Diagnostic severity.
    pub severity: Severity,
    /// Source span associated with the diagnostic.
    pub span: Span,
    /// Stable diagnostic code (e.g. `"E_QTT"`, `"E_POS"`, `"E_PARSE"`).
    pub code: &'static str,
    /// Human-readable message.
    pub message: String,
}

impl Diagnostic {
    /// Constructs an error diagnostic.
    #[must_use]
    pub fn error(span: Span, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Error,
            span,
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}: [{}] {}",
            self.span.line + 1,
            self.span.col + 1,
            self.code,
            self.message
        )
    }
}

/// One named field inside a record type or record literal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowField {
    /// Field identifier.
    pub name: String,
    /// Field name span.
    pub name_span: Span,
    /// Associated type expression (for record types) or value expression (for literals).
    pub expr: Expr,
}

/// One constructor inside a `data` declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataCtor {
    /// Constructor identifier.
    pub name: String,
    /// Constructor span.
    pub span: Span,
    /// Positional argument type expressions.
    pub args: Vec<Expr>,
}

/// Surface AST expression node with source span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expr {
    /// Source span covering this expression.
    pub span: Span,
    /// Expression variant.
    pub kind: ExprKind,
}

/// Surface AST expression variants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExprKind {
    /// Identifier reference.
    Var(String),
    /// Universe `Type` / `TypeN`.
    Universe(u32),
    /// Built-in primitive type (`String`, `Nat`, `Bool`).
    PrimType(PrimKind),
    /// Parameterized list type `List T`.
    ListType(Box<Expr>),
    /// String literal.
    StrLit(String),
    /// Natural number literal.
    NatLit(u64),
    /// Boolean literal.
    BoolLit(bool),
    /// List literal `[e1, e2, ...]`.
    ListLit(Vec<Expr>),
    /// Dependent function type `(q x : A) -> B` or `A -> B`.
    Pi {
        /// Bound variable name (`"_"` when anonymous).
        param: String,
        /// Span of the parameter name.
        param_span: Span,
        /// QTT multiplicity of the parameter.
        mult: Multiplicity,
        /// Domain type expression.
        domain: Box<Expr>,
        /// Codomain type expression.
        codomain: Box<Expr>,
    },
    /// Dependent pair type `(x : A) ** B` or `A * B`.
    Sigma {
        /// Bound variable name (`"_"` when anonymous).
        param: String,
        /// Span of the parameter name.
        param_span: Span,
        /// QTT multiplicity of the first component.
        mult: Multiplicity,
        /// First component type expression.
        fst_ty: Box<Expr>,
        /// Second component type expression.
        snd_ty: Box<Expr>,
    },
    /// Lambda abstraction `\ (q) x (: A) -> body`.
    Lam {
        /// Parameter name.
        param: String,
        /// Span of the parameter name.
        param_span: Span,
        /// QTT multiplicity.
        mult: Multiplicity,
        /// Optional parameter type annotation.
        ann: Option<Box<Expr>>,
        /// Body expression.
        body: Box<Expr>,
    },
    /// Function application `f a`.
    App(Box<Expr>, Box<Expr>),
    /// Dependent pair introduction `(a, b)`.
    Pair(Box<Expr>, Box<Expr>),
    /// First projection `fst e`.
    Fst(Box<Expr>),
    /// Second projection `snd e`.
    Snd(Box<Expr>),
    /// Extensible record type `{ a : T, b : U | r }`.
    RecordType {
        /// Declared fields.
        fields: Vec<RowField>,
        /// Optional row tail expression (open row variable or base record type).
        tail: Option<Box<Expr>>,
    },
    /// Record literal or extension `{ a = e1, b = e2 | base }`.
    RecordVal {
        /// Field assignments.
        fields: Vec<RowField>,
        /// Optional base record extended by these fields.
        base: Option<Box<Expr>>,
    },
    /// Record field projection `expr.field`.
    Project {
        /// Record expression.
        target: Box<Expr>,
        /// Projected field name.
        field: String,
        /// Span of the field identifier.
        field_span: Span,
    },
    /// Local let-binding `let (q) x (: T) = val in body`.
    Let {
        /// Bound identifier.
        name: String,
        /// Span of the bound identifier.
        name_span: Span,
        /// QTT multiplicity.
        mult: Multiplicity,
        /// Optional type annotation.
        ann: Option<Box<Expr>>,
        /// Bound value expression.
        value: Box<Expr>,
        /// Continuation expression.
        body: Box<Expr>,
    },
}

/// Built-in primitive type constructors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrimKind {
    /// UTF-8 string type.
    String,
    /// Unsigned natural number type.
    Nat,
    /// Boolean type.
    Bool,
}

impl fmt::Display for PrimKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String => f.write_str("String"),
            Self::Nat => f.write_str("Nat"),
            Self::Bool => f.write_str("Bool"),
        }
    }
}

/// Top-level declaration parsed from a layout-sensitive configuration module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decl {
    /// Type signature `name : T` (with optional QTT multiplicity).
    Sig {
        /// Declared identifier.
        name: String,
        /// Identifier span.
        span: Span,
        /// QTT multiplicity.
        mult: Multiplicity,
        /// Type expression.
        ty: Expr,
    },
    /// Value binding `name = expr`.
    Def {
        /// Bound identifier.
        name: String,
        /// Identifier span.
        span: Span,
        /// Optional inline type annotation.
        ty: Option<Expr>,
        /// Bound expression.
        body: Expr,
    },
    /// Inductive datatype declaration `data Name = C1 T1 | C2 T2`.
    Data {
        /// Datatype identifier.
        name: String,
        /// Identifier span.
        span: Span,
        /// Universe level (default `0`).
        level: u32,
        /// Constructors.
        ctors: Vec<DataCtor>,
    },
}

/// Parsed configuration module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    /// Optional module header name.
    pub name: Option<String>,
    /// Ordered top-level declarations.
    pub decls: Vec<Decl>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    Str(String),
    Nat(u64),
    Colon,
    Equals,
    Arrow,
    StarStar,
    Star,
    Backslash,
    Pipe,
    Comma,
    Dot,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    KwLet,
    KwIn,
    KwWhere,
    KwData,
    KwModule,
    KwTrue,
    KwFalse,
    KwFst,
    KwSnd,
    KwList,
    KwOmega,
    Eof,
}

#[derive(Clone, Debug)]
struct Token {
    kind: TokKind,
    span: Span,
}

fn lex(src: &str) -> Result<Vec<Token>, Diagnostic> {
    if src.len() > MAX_SOURCE_BYTES {
        return Err(Diagnostic::error(
            Span::default(),
            "E_LIMIT",
            format!("source exceeds {MAX_SOURCE_BYTES} bytes"),
        ));
    }
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 0u32;
    let mut col = 0u32;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b' ' {
            i += 1;
            col += 1;
            continue;
        }
        if b == b'\t' {
            return Err(Diagnostic::error(
                Span {
                    start: i,
                    end: i + 1,
                    line,
                    col,
                },
                "E_LEX",
                "tabs are disallowed in layout-sensitive sources; use spaces",
            ));
        }
        if b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'\n' {
            i += 1;
            line += 1;
            col = 0;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            col += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
                col += 1;
            }
            continue;
        }
        if b == b'{' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            let start = Span {
                start: i,
                end: i + 2,
                line,
                col,
            };
            i += 2;
            col += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'{' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
                    depth += 1;
                    i += 2;
                    col += 2;
                } else if bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
                    depth -= 1;
                    i += 2;
                    col += 2;
                } else if bytes[i] == b'\n' {
                    i += 1;
                    line += 1;
                    col = 0;
                } else {
                    let ch = src[i..].chars().next().unwrap_or('\0');
                    i += ch.len_utf8();
                    col += 1;
                }
            }
            if depth > 0 {
                return Err(Diagnostic::error(
                    start,
                    "E_LEX",
                    "unterminated block comment",
                ));
            }
            continue;
        }

        if tokens.len() >= MAX_TOKENS {
            return Err(Diagnostic::error(
                Span {
                    start: i,
                    end: i,
                    line,
                    col,
                },
                "E_LIMIT",
                format!("token count exceeds {MAX_TOKENS}"),
            ));
        }

        let start_i = i;
        let start_col = col;
        let kind = match b {
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'>' => {
                i += 2;
                col += 2;
                TokKind::Arrow
            }
            b'*' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                col += 2;
                TokKind::StarStar
            }
            b'*' => {
                i += 1;
                col += 1;
                TokKind::Star
            }
            b':' => {
                i += 1;
                col += 1;
                TokKind::Colon
            }
            b'=' => {
                i += 1;
                col += 1;
                TokKind::Equals
            }
            b'\\' => {
                i += 1;
                col += 1;
                TokKind::Backslash
            }
            b'|' => {
                i += 1;
                col += 1;
                TokKind::Pipe
            }
            b',' => {
                i += 1;
                col += 1;
                TokKind::Comma
            }
            b'.' => {
                i += 1;
                col += 1;
                TokKind::Dot
            }
            b'(' => {
                i += 1;
                col += 1;
                TokKind::LParen
            }
            b')' => {
                i += 1;
                col += 1;
                TokKind::RParen
            }
            b'{' => {
                i += 1;
                col += 1;
                TokKind::LBrace
            }
            b'}' => {
                i += 1;
                col += 1;
                TokKind::RBrace
            }
            b'[' => {
                i += 1;
                col += 1;
                TokKind::LBracket
            }
            b']' => {
                i += 1;
                col += 1;
                TokKind::RBracket
            }
            b'"' => {
                i += 1;
                col += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let ch = src[i..].chars().next().unwrap_or('\0');
                    if ch == '\\' {
                        i += 1;
                        col += 1;
                        if i >= bytes.len() {
                            break;
                        }
                        let esc = src[i..].chars().next().unwrap_or('\0');
                        i += esc.len_utf8();
                        col += 1;
                        match esc {
                            '"' => s.push('"'),
                            '\\' => s.push('\\'),
                            'n' => s.push('\n'),
                            't' => s.push('\t'),
                            other => {
                                return Err(Diagnostic::error(
                                    Span {
                                        start: start_i,
                                        end: i,
                                        line,
                                        col: start_col,
                                    },
                                    "E_LEX",
                                    format!("unsupported escape sequence \\{other}"),
                                ));
                            }
                        }
                    } else if ch == '"' {
                        i += 1;
                        col += 1;
                        closed = true;
                        break;
                    } else if ch == '\n' {
                        return Err(Diagnostic::error(
                            Span {
                                start: start_i,
                                end: i,
                                line,
                                col: start_col,
                            },
                            "E_LEX",
                            "unterminated string literal",
                        ));
                    } else {
                        s.push(ch);
                        i += ch.len_utf8();
                        col += 1;
                    }
                }
                if !closed {
                    return Err(Diagnostic::error(
                        Span {
                            start: start_i,
                            end: i,
                            line,
                            col: start_col,
                        },
                        "E_LEX",
                        "unterminated string literal",
                    ));
                }
                TokKind::Str(s)
            }
            b'0'..=b'9' => {
                let mut end = i;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                let val = src[i..end].parse::<u64>().map_err(|_| {
                    Diagnostic::error(
                        Span {
                            start: i,
                            end,
                            line,
                            col,
                        },
                        "E_LEX",
                        "natural number literal overflows u64",
                    )
                })?;
                col += (end - i) as u32;
                i = end;
                TokKind::Nat(val)
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let mut end = i;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || matches!(bytes[end], b'_' | b'\'' | b'-'))
                {
                    if bytes[end] == b'-' && end + 1 < bytes.len() && bytes[end + 1] == b'>' {
                        break;
                    }
                    if bytes[end] == b'-' && end + 1 < bytes.len() && bytes[end + 1] == b'-' {
                        break;
                    }
                    if bytes[end] == b'-' && end + 1 < bytes.len() && bytes[end + 1] == b'}' {
                        break;
                    }
                    if bytes[end] == b'-' {
                        break;
                    }
                    end += 1;
                }
                let text = &src[i..end];
                col += (end - i) as u32;
                i = end;
                match text {
                    "let" => TokKind::KwLet,
                    "in" => TokKind::KwIn,
                    "where" => TokKind::KwWhere,
                    "data" => TokKind::KwData,
                    "module" => TokKind::KwModule,
                    "True" => TokKind::KwTrue,
                    "False" => TokKind::KwFalse,
                    "fst" => TokKind::KwFst,
                    "snd" => TokKind::KwSnd,
                    "List" => TokKind::KwList,
                    "omega" => TokKind::KwOmega,
                    other => TokKind::Ident(other.to_owned()),
                }
            }
            other => {
                return Err(Diagnostic::error(
                    Span {
                        start: i,
                        end: i + 1,
                        line,
                        col,
                    },
                    "E_LEX",
                    format!("unexpected character {:?}", other as char),
                ));
            }
        };
        tokens.push(Token {
            kind,
            span: Span {
                start: start_i,
                end: i,
                line,
                col: start_col,
            },
        });
    }

    tokens.push(Token {
        kind: TokKind::Eof,
        span: Span {
            start: i,
            end: i,
            line,
            col,
        },
    });
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    nodes: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            nodes: 0,
        }
    }

    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().expect("EOF token"))
    }

    fn peek_at(&self, offset: usize) -> &Token {
        self.tokens
            .get(self.pos + offset)
            .unwrap_or_else(|| self.tokens.last().expect("EOF token"))
    }

    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn node(&mut self, span: Span, kind: ExprKind) -> Result<Expr, Diagnostic> {
        self.nodes += 1;
        if self.nodes > MAX_AST_NODES {
            return Err(Diagnostic::error(
                span,
                "E_LIMIT",
                format!("AST node count exceeds {MAX_AST_NODES}"),
            ));
        }
        Ok(Expr { span, kind })
    }

    fn expect(&mut self, want: &TokKind, desc: &str) -> Result<Token, Diagnostic> {
        if &self.peek().kind == want {
            Ok(self.bump())
        } else {
            let tok = self.peek().clone();
            Err(Diagnostic::error(
                tok.span,
                "E_PARSE",
                format!("expected {desc}, found {:?}", tok.kind),
            ))
        }
    }

    fn parse_module(&mut self) -> Result<Module, Diagnostic> {
        let mut name = None;
        if self.peek().kind == TokKind::KwModule {
            self.bump();
            match self.bump() {
                Token {
                    kind: TokKind::Ident(n),
                    ..
                } => name = Some(n),
                tok => {
                    return Err(Diagnostic::error(
                        tok.span,
                        "E_PARSE",
                        "expected module name",
                    ));
                }
            }
            if self.peek().kind == TokKind::KwWhere {
                self.bump();
            }
        }

        let mut decls = Vec::new();
        if self.peek().kind == TokKind::Eof {
            return Ok(Module { name, decls });
        }
        let base_col = self.peek().span.col;
        while self.peek().kind != TokKind::Eof {
            if self.peek().span.col < base_col {
                return Err(Diagnostic::error(
                    self.peek().span,
                    "E_LAYOUT",
                    "top-level declaration dedented past module layout column",
                ));
            }
            if self.peek().span.col > base_col {
                return Err(Diagnostic::error(
                    self.peek().span,
                    "E_LAYOUT",
                    format!(
                        "unexpected indentation (col {}, expected col {base_col})",
                        self.peek().span.col
                    ),
                ));
            }
            decls.push(self.parse_decl(base_col)?);
        }
        Ok(Module { name, decls })
    }

    fn parse_decl(&mut self, base_col: u32) -> Result<Decl, Diagnostic> {
        if self.peek().kind == TokKind::KwData {
            return self.parse_data_decl();
        }
        let mult = self.try_parse_leading_mult().unwrap_or(Multiplicity::Omega);
        let (name, span) = match self.bump() {
            Token {
                kind: TokKind::Ident(n),
                span,
            } => (n, span),
            tok => {
                return Err(Diagnostic::error(
                    tok.span,
                    "E_PARSE",
                    format!("expected declaration name, found {:?}", tok.kind),
                ));
            }
        };
        if self.peek().kind == TokKind::Colon {
            self.bump();
            let ty = self.parse_expr(0)?;
            return Ok(Decl::Sig {
                name,
                span,
                mult,
                ty,
            });
        }

        let mut params = Vec::new();
        while let TokKind::Ident(_) = self.peek().kind {
            if let Token {
                kind: TokKind::Ident(p),
                span: pspan,
            } = self.bump()
            {
                params.push((p, pspan));
            }
        }
        self.expect(&TokKind::Equals, "`=` or `:` in declaration")?;
        let mut body = self.parse_expr(0)?;

        if self.peek().kind == TokKind::KwWhere {
            self.bump();
            let where_col = self.peek().span.col;
            if where_col <= base_col {
                return Err(Diagnostic::error(
                    self.peek().span,
                    "E_LAYOUT",
                    "`where` block must be indented past enclosing declaration",
                ));
            }
            let mut bindings = Vec::new();
            while self.peek().kind != TokKind::Eof && self.peek().span.col == where_col {
                let (bname, bspan) = match self.bump() {
                    Token {
                        kind: TokKind::Ident(n),
                        span,
                    } => (n, span),
                    tok => {
                        return Err(Diagnostic::error(
                            tok.span,
                            "E_PARSE",
                            "expected binding name in `where` block",
                        ));
                    }
                };
                let ann = if self.peek().kind == TokKind::Colon {
                    self.bump();
                    Some(Box::new(self.parse_expr(0)?))
                } else {
                    None
                };
                self.expect(&TokKind::Equals, "`=` in `where` binding")?;
                let val = self.parse_expr(0)?;
                bindings.push((bname, bspan, ann, val));
            }
            for (bname, bspan, ann, val) in bindings.into_iter().rev() {
                let s = bspan.join(body.span);
                body = self.node(
                    s,
                    ExprKind::Let {
                        name: bname,
                        name_span: bspan,
                        mult: Multiplicity::Omega,
                        ann,
                        value: Box::new(val),
                        body: Box::new(body),
                    },
                )?;
            }
        }

        for (p, pspan) in params.into_iter().rev() {
            let s = pspan.join(body.span);
            body = self.node(
                s,
                ExprKind::Lam {
                    param: p,
                    param_span: pspan,
                    mult: Multiplicity::Omega,
                    ann: None,
                    body: Box::new(body),
                },
            )?;
        }

        Ok(Decl::Def {
            name,
            span,
            ty: None,
            body,
        })
    }

    fn parse_data_decl(&mut self) -> Result<Decl, Diagnostic> {
        self.bump();
        let (name, span) = match self.bump() {
            Token {
                kind: TokKind::Ident(n),
                span,
            } => (n, span),
            tok => {
                return Err(Diagnostic::error(
                    tok.span,
                    "E_PARSE",
                    "expected datatype name after `data`",
                ));
            }
        };
        let level = if self.peek().kind == TokKind::Colon {
            self.bump();
            match self.bump() {
                Token {
                    kind: TokKind::Ident(u),
                    span: uspan,
                } => parse_universe_name(&u, uspan)?,
                tok => {
                    return Err(Diagnostic::error(
                        tok.span,
                        "E_PARSE",
                        "expected universe `TypeN` in `data` header",
                    ));
                }
            }
        } else {
            0
        };
        self.expect(&TokKind::Equals, "`=` in `data` declaration")?;
        let mut ctors = Vec::new();
        loop {
            let (cname, cspan) = match self.bump() {
                Token {
                    kind: TokKind::Ident(n),
                    span,
                } => (n, span),
                tok => {
                    return Err(Diagnostic::error(
                        tok.span,
                        "E_PARSE",
                        "expected constructor name",
                    ));
                }
            };
            let mut args = Vec::new();
            while self.starts_atom() && self.peek().span.col > span.col {
                if self.peek().kind == TokKind::Pipe {
                    break;
                }
                if matches!(self.peek_at(1).kind, TokKind::Colon | TokKind::Equals)
                    && self.peek().span.line > cspan.line
                {
                    break;
                }
                args.push(self.parse_atom(1)?);
            }
            ctors.push(DataCtor {
                name: cname,
                span: cspan,
                args,
            });
            if self.peek().kind == TokKind::Pipe {
                self.bump();
            } else {
                break;
            }
        }
        Ok(Decl::Data {
            name,
            span,
            level,
            ctors,
        })
    }

    fn try_parse_leading_mult(&mut self) -> Option<Multiplicity> {
        match self.peek().kind {
            TokKind::Nat(0) => {
                self.bump();
                Some(Multiplicity::Zero)
            }
            TokKind::Nat(1) => {
                self.bump();
                Some(Multiplicity::One)
            }
            TokKind::KwOmega => {
                self.bump();
                Some(Multiplicity::Omega)
            }
            _ => None,
        }
    }

    fn check_depth(&self, depth: usize, span: Span) -> Result<(), Diagnostic> {
        if depth > MAX_DEPTH {
            return Err(Diagnostic::error(
                span,
                "E_LIMIT",
                format!("nesting depth exceeds {MAX_DEPTH}"),
            ));
        }
        Ok(())
    }

    fn parse_expr(&mut self, depth: usize) -> Result<Expr, Diagnostic> {
        self.check_depth(depth, self.peek().span)?;
        match self.peek().kind {
            TokKind::KwLet => return self.parse_let(depth + 1),
            TokKind::Backslash => return self.parse_lam(depth + 1),
            _ => {}
        }
        if let Some(pi_or_sig) = self.try_parse_binder_type(depth + 1)? {
            return Ok(pi_or_sig);
        }
        let lhs = self.parse_sigma(depth + 1)?;
        if self.peek().kind == TokKind::Arrow {
            self.bump();
            let rhs = self.parse_expr(depth + 1)?;
            let span = lhs.span.join(rhs.span);
            return self.node(
                span,
                ExprKind::Pi {
                    param: "_".to_owned(),
                    param_span: lhs.span,
                    mult: Multiplicity::Omega,
                    domain: Box::new(lhs),
                    codomain: Box::new(rhs),
                },
            );
        }
        Ok(lhs)
    }

    fn try_parse_binder_type(&mut self, depth: usize) -> Result<Option<Expr>, Diagnostic> {
        let saved = self.pos;
        if self.peek().kind != TokKind::LParen {
            return Ok(None);
        }
        let start = self.bump().span;
        let mult = self.try_parse_leading_mult().unwrap_or(Multiplicity::Omega);
        let (param, param_span) = match self.peek().kind.clone() {
            TokKind::Ident(n) if self.peek_at(1).kind == TokKind::Colon => {
                let tok = self.bump();
                (n, tok.span)
            }
            _ => {
                self.pos = saved;
                return Ok(None);
            }
        };
        self.bump();
        let ty = self.parse_expr(depth + 1)?;
        if self.peek().kind != TokKind::RParen {
            self.pos = saved;
            return Ok(None);
        }
        self.bump();
        match self.peek().kind {
            TokKind::Arrow => {
                self.bump();
                let codomain = self.parse_expr(depth + 1)?;
                let span = start.join(codomain.span);
                Ok(Some(self.node(
                    span,
                    ExprKind::Pi {
                        param,
                        param_span,
                        mult,
                        domain: Box::new(ty),
                        codomain: Box::new(codomain),
                    },
                )?))
            }
            TokKind::StarStar => {
                self.bump();
                let snd_ty = self.parse_expr(depth + 1)?;
                let span = start.join(snd_ty.span);
                Ok(Some(self.node(
                    span,
                    ExprKind::Sigma {
                        param,
                        param_span,
                        mult,
                        fst_ty: Box::new(ty),
                        snd_ty: Box::new(snd_ty),
                    },
                )?))
            }
            _ => {
                self.pos = saved;
                Ok(None)
            }
        }
    }

    fn parse_sigma(&mut self, depth: usize) -> Result<Expr, Diagnostic> {
        let lhs = self.parse_app(depth + 1)?;
        if self.peek().kind == TokKind::Star {
            self.bump();
            let rhs = self.parse_sigma(depth + 1)?;
            let span = lhs.span.join(rhs.span);
            return self.node(
                span,
                ExprKind::Sigma {
                    param: "_".to_owned(),
                    param_span: lhs.span,
                    mult: Multiplicity::Omega,
                    fst_ty: Box::new(lhs),
                    snd_ty: Box::new(rhs),
                },
            );
        }
        Ok(lhs)
    }

    fn parse_let(&mut self, depth: usize) -> Result<Expr, Diagnostic> {
        let let_tok = self.bump();
        let start_col = self.peek().span.col;
        let mut bindings = Vec::new();
        loop {
            let mult = self.try_parse_leading_mult().unwrap_or(Multiplicity::Omega);
            let (name, name_span) = match self.bump() {
                Token {
                    kind: TokKind::Ident(n),
                    span,
                } => (n, span),
                tok => {
                    return Err(Diagnostic::error(
                        tok.span,
                        "E_PARSE",
                        "expected identifier in `let` binding",
                    ));
                }
            };
            let ann = if self.peek().kind == TokKind::Colon {
                self.bump();
                Some(Box::new(self.parse_expr(depth + 1)?))
            } else {
                None
            };
            self.expect(&TokKind::Equals, "`=` in `let` binding")?;
            let value = self.parse_expr(depth + 1)?;
            bindings.push((name, name_span, mult, ann, value));
            if self.peek().kind == TokKind::KwIn {
                break;
            }
            if self.peek().span.col == start_col && self.peek().span.line > name_span.line {
                continue;
            }
            break;
        }
        self.expect(&TokKind::KwIn, "`in` after `let` binding")?;
        let mut body = self.parse_expr(depth + 1)?;
        for (name, name_span, mult, ann, value) in bindings.into_iter().rev() {
            let span = let_tok.span.join(body.span);
            body = self.node(
                span,
                ExprKind::Let {
                    name,
                    name_span,
                    mult,
                    ann,
                    value: Box::new(value),
                    body: Box::new(body),
                },
            )?;
        }
        Ok(body)
    }

    fn parse_lam(&mut self, depth: usize) -> Result<Expr, Diagnostic> {
        let start = self.bump().span;
        let mut params = Vec::new();
        while self.peek().kind != TokKind::Arrow {
            if self.peek().kind == TokKind::LParen {
                self.bump();
                let mult = self.try_parse_leading_mult().unwrap_or(Multiplicity::Omega);
                let (p, pspan) = match self.bump() {
                    Token {
                        kind: TokKind::Ident(n),
                        span,
                    } => (n, span),
                    tok => {
                        return Err(Diagnostic::error(
                            tok.span,
                            "E_PARSE",
                            "expected parameter name in lambda",
                        ));
                    }
                };
                let ann = if self.peek().kind == TokKind::Colon {
                    self.bump();
                    Some(Box::new(self.parse_expr(depth + 1)?))
                } else {
                    None
                };
                self.expect(&TokKind::RParen, "`)` in lambda parameter")?;
                params.push((p, pspan, mult, ann));
            } else {
                let mult = self.try_parse_leading_mult().unwrap_or(Multiplicity::Omega);
                let (p, pspan) = match self.bump() {
                    Token {
                        kind: TokKind::Ident(n),
                        span,
                    } => (n, span),
                    tok => {
                        return Err(Diagnostic::error(
                            tok.span,
                            "E_PARSE",
                            "expected parameter name in lambda",
                        ));
                    }
                };
                params.push((p, pspan, mult, None));
            }
        }
        self.expect(&TokKind::Arrow, "`->` in lambda")?;
        if params.is_empty() {
            return Err(Diagnostic::error(
                start,
                "E_PARSE",
                "lambda requires at least one parameter",
            ));
        }
        let mut body = self.parse_expr(depth + 1)?;
        for (p, pspan, mult, ann) in params.into_iter().rev() {
            let span = start.join(body.span);
            body = self.node(
                span,
                ExprKind::Lam {
                    param: p,
                    param_span: pspan,
                    mult,
                    ann,
                    body: Box::new(body),
                },
            )?;
        }
        Ok(body)
    }

    fn parse_app(&mut self, depth: usize) -> Result<Expr, Diagnostic> {
        if self.peek().kind == TokKind::KwFst {
            let tok = self.bump();
            let arg = self.parse_atom(depth + 1)?;
            let span = tok.span.join(arg.span);
            return self.node(span, ExprKind::Fst(Box::new(arg)));
        }
        if self.peek().kind == TokKind::KwSnd {
            let tok = self.bump();
            let arg = self.parse_atom(depth + 1)?;
            let span = tok.span.join(arg.span);
            return self.node(span, ExprKind::Snd(Box::new(arg)));
        }
        if self.peek().kind == TokKind::KwList {
            let tok = self.bump();
            let arg = self.parse_atom(depth + 1)?;
            let span = tok.span.join(arg.span);
            return self.node(span, ExprKind::ListType(Box::new(arg)));
        }
        let head_line = self.peek().span.line;
        let head_col = self.peek().span.col;
        let mut func = self.parse_atom(depth + 1)?;
        while self.starts_atom() {
            if self.peek().span.line > head_line && self.peek().span.col <= head_col {
                break;
            }
            let arg = self.parse_atom(depth + 1)?;
            let span = func.span.join(arg.span);
            func = self.node(span, ExprKind::App(Box::new(func), Box::new(arg)))?;
        }
        Ok(func)
    }

    fn starts_atom(&self) -> bool {
        matches!(
            self.peek().kind,
            TokKind::Ident(_)
                | TokKind::Str(_)
                | TokKind::Nat(_)
                | TokKind::KwTrue
                | TokKind::KwFalse
                | TokKind::LParen
                | TokKind::LBrace
                | TokKind::LBracket
        )
    }

    fn parse_atom(&mut self, depth: usize) -> Result<Expr, Diagnostic> {
        self.check_depth(depth, self.peek().span)?;
        let mut expr = match self.peek().kind.clone() {
            TokKind::Ident(name) => {
                let tok = self.bump();
                if name == "Type" || (name.starts_with("Type") && name.len() > 4) {
                    if let Ok(lvl) = parse_universe_name(&name, tok.span) {
                        self.node(tok.span, ExprKind::Universe(lvl))?
                    } else {
                        self.node(tok.span, ExprKind::Var(name))?
                    }
                } else if name == "String" {
                    self.node(tok.span, ExprKind::PrimType(PrimKind::String))?
                } else if name == "Nat" {
                    self.node(tok.span, ExprKind::PrimType(PrimKind::Nat))?
                } else if name == "Bool" {
                    self.node(tok.span, ExprKind::PrimType(PrimKind::Bool))?
                } else {
                    self.node(tok.span, ExprKind::Var(name))?
                }
            }
            TokKind::Str(s) => {
                let tok = self.bump();
                self.node(tok.span, ExprKind::StrLit(s))?
            }
            TokKind::Nat(n) => {
                let tok = self.bump();
                self.node(tok.span, ExprKind::NatLit(n))?
            }
            TokKind::KwTrue => {
                let tok = self.bump();
                self.node(tok.span, ExprKind::BoolLit(true))?
            }
            TokKind::KwFalse => {
                let tok = self.bump();
                self.node(tok.span, ExprKind::BoolLit(false))?
            }
            TokKind::LParen => {
                let open = self.bump();
                let first = self.parse_expr(depth + 1)?;
                if self.peek().kind == TokKind::Comma {
                    self.bump();
                    let second = self.parse_expr(depth + 1)?;
                    let close = self.expect(&TokKind::RParen, "`)` closing pair")?;
                    self.node(
                        open.span.join(close.span),
                        ExprKind::Pair(Box::new(first), Box::new(second)),
                    )?
                } else {
                    self.expect(&TokKind::RParen, "`)`")?;
                    first
                }
            }
            TokKind::LBracket => {
                let open = self.bump();
                let mut items = Vec::new();
                if self.peek().kind != TokKind::RBracket {
                    loop {
                        items.push(self.parse_expr(depth + 1)?);
                        if self.peek().kind == TokKind::Comma {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                }
                let close = self.expect(&TokKind::RBracket, "`]`")?;
                self.node(open.span.join(close.span), ExprKind::ListLit(items))?
            }
            TokKind::LBrace => self.parse_record(depth + 1)?,
            _ => {
                let tok = self.bump();
                return Err(Diagnostic::error(
                    tok.span,
                    "E_PARSE",
                    format!("unexpected token {:?}", tok.kind),
                ));
            }
        };

        while self.peek().kind == TokKind::Dot {
            self.bump();
            let (field, field_span) = match self.bump() {
                Token {
                    kind: TokKind::Ident(n),
                    span,
                } => (n, span),
                tok => {
                    return Err(Diagnostic::error(
                        tok.span,
                        "E_PARSE",
                        "expected field name after `.`",
                    ));
                }
            };
            let span = expr.span.join(field_span);
            expr = self.node(
                span,
                ExprKind::Project {
                    target: Box::new(expr),
                    field,
                    field_span,
                },
            )?;
        }
        Ok(expr)
    }

    fn parse_record(&mut self, depth: usize) -> Result<Expr, Diagnostic> {
        let open = self.bump();
        if self.peek().kind == TokKind::RBrace {
            let close = self.bump();
            return self.node(
                open.span.join(close.span),
                ExprKind::RecordVal {
                    fields: Vec::new(),
                    base: None,
                },
            );
        }
        let mut is_type = None;
        let mut fields = Vec::new();
        let mut tail = None;
        loop {
            if self.peek().kind == TokKind::Pipe {
                self.bump();
                tail = Some(Box::new(self.parse_expr(depth + 1)?));
                break;
            }
            let (fname, fspan) = match self.bump() {
                Token {
                    kind: TokKind::Ident(n),
                    span,
                } => (n, span),
                tok => {
                    return Err(Diagnostic::error(
                        tok.span,
                        "E_PARSE",
                        "expected field name in record",
                    ));
                }
            };
            let sep = self.bump();
            let field_is_type = match sep.kind {
                TokKind::Colon => true,
                TokKind::Equals => false,
                _ => {
                    return Err(Diagnostic::error(
                        sep.span,
                        "E_PARSE",
                        "expected `:` or `=` in record field",
                    ));
                }
            };
            match is_type {
                None => is_type = Some(field_is_type),
                Some(prev) if prev != field_is_type => {
                    return Err(Diagnostic::error(
                        sep.span,
                        "E_PARSE",
                        "cannot mix `:` (record type) and `=` (record value) fields",
                    ));
                }
                _ => {}
            }
            let fexpr = self.parse_expr(depth + 1)?;
            if fields.len() >= MAX_ROW_FIELDS {
                return Err(Diagnostic::error(
                    fspan,
                    "E_LIMIT",
                    format!("record exceeds {MAX_ROW_FIELDS} fields"),
                ));
            }
            fields.push(RowField {
                name: fname,
                name_span: fspan,
                expr: fexpr,
            });
            if self.peek().kind == TokKind::Comma {
                self.bump();
                if self.peek().kind == TokKind::RBrace {
                    break;
                }
            } else if self.peek().kind == TokKind::Pipe {
                self.bump();
                tail = Some(Box::new(self.parse_expr(depth + 1)?));
                break;
            } else {
                break;
            }
        }
        let close = self.expect(&TokKind::RBrace, "`}`")?;
        let span = open.span.join(close.span);
        if is_type.unwrap_or(false) {
            self.node(span, ExprKind::RecordType { fields, tail })
        } else {
            self.node(span, ExprKind::RecordVal { fields, base: tail })
        }
    }
}

fn parse_universe_name(name: &str, span: Span) -> Result<u32, Diagnostic> {
    if name == "Type" {
        return Ok(0);
    }
    let rest = name
        .strip_prefix("Type")
        .ok_or_else(|| Diagnostic::error(span, "E_PARSE", "expected universe `TypeN`"))?;
    let lvl = rest
        .parse::<u32>()
        .map_err(|_| Diagnostic::error(span, "E_PARSE", "invalid universe level"))?;
    if lvl > MAX_UNIVERSE_LEVEL {
        return Err(Diagnostic::error(
            span,
            "E_UNIVERSE",
            format!("universe level {lvl} exceeds {MAX_UNIVERSE_LEVEL}"),
        ));
    }
    Ok(lvl)
}

/// Parses a layout-sensitive `elynix-dep` configuration module.
pub fn parse_module(src: &str) -> Result<Module, Vec<Diagnostic>> {
    let tokens = lex(src).map_err(|d| vec![d])?;
    let mut parser = Parser::new(tokens);
    parser.parse_module().map_err(|d| {
        let mut out = vec![d];
        out.truncate(MAX_DIAGNOSTICS);
        out
    })
}

/// Returns the byte offset for a 0-based `(line, col)` position (clamped to `src.len()`).
#[must_use]
pub fn line_col_to_offset(src: &str, line: u32, col: u32) -> usize {
    let mut cur_line = 0u32;
    let mut cur_col = 0u32;
    for (idx, ch) in src.char_indices() {
        if cur_line == line && cur_col == col {
            return idx;
        }
        if ch == '\n' {
            if cur_line == line {
                return idx;
            }
            cur_line += 1;
            cur_col = 0;
        } else {
            cur_col += 1;
        }
    }
    src.len()
}
