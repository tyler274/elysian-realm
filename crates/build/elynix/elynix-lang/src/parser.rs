//! Recursive-descent parser for the Nix expression language.

use crate::ast::{
    Associativity, AttrKey, AttrPath, AttrSet, BinOp, Binding, Expr, ExprKind, Formal, Lambda, Lit,
    ParamPattern, Select, StringPart, UnaryOp,
};
use crate::lexer::{Lexer, Token, TokenKind};
use crate::{DEFAULT_MAX_DEPTH, LangError, LangErrorKind, ParserDepth, Span};

/// Parses a Nix expression using [`DEFAULT_MAX_DEPTH`].
///
/// # Errors
/// Returns [`LangError`] on lexical, syntax, or nesting-depth errors.
pub fn parse_expr(src: &str) -> Result<Expr, LangError> {
    parse_expr_with_depth(src, DEFAULT_MAX_DEPTH)
}

/// Parses a Nix expression with an explicit maximum nesting depth.
///
/// # Errors
/// Returns [`LangError`] on lexical, syntax, or nesting-depth errors.
pub fn parse_expr_with_depth(src: &str, max_depth: usize) -> Result<Expr, LangError> {
    let tokens = Lexer::new(src).tokenize()?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: ParserDepth::new(max_depth),
    };
    let expr = parser.parse_expr()?;
    if parser.peek_kind() != &TokenKind::Eof {
        let tok = parser.peek();
        return Err(LangError::new(
            LangErrorKind::Parse,
            tok.span,
            format!("unexpected trailing token `{:?}`", tok.kind),
        ));
    }
    Ok(expr)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: ParserDepth,
}

impl Parser {
    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .or_else(|| self.tokens.last())
            .expect("token stream always ends with Eof")
    }

    fn peek_at(&self, offset: usize) -> &Token {
        self.tokens
            .get(self.pos + offset)
            .or_else(|| self.tokens.last())
            .expect("token stream always ends with Eof")
    }

    fn peek_kind(&self) -> &TokenKind {
        &self.peek().kind
    }

    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: &TokenKind) -> Result<Token, LangError> {
        if self.peek_kind() == expected {
            Ok(self.bump())
        } else {
            let tok = self.peek();
            Err(LangError::new(
                LangErrorKind::Parse,
                tok.span,
                format!("expected `{expected:?}`, found `{:?}`", tok.kind),
            ))
        }
    }

    fn enter_depth(&mut self, span: Span) -> Result<(), LangError> {
        if self.depth.try_enter() {
            Ok(())
        } else {
            Err(LangError::new(
                LangErrorKind::MaxDepthExceeded,
                span,
                format!(
                    "parser nesting depth exceeded maximum of {}",
                    self.depth.max()
                ),
            ))
        }
    }

    fn exit_depth(&mut self) {
        self.depth.exit();
    }

    fn parse_expr(&mut self) -> Result<Expr, LangError> {
        let span = self.peek().span;
        self.enter_depth(span)?;
        let res = self.parse_expr_inner();
        self.exit_depth();
        res
    }

    fn parse_expr_inner(&mut self) -> Result<Expr, LangError> {
        // Control expressions and lambdas.
        match self.peek_kind() {
            TokenKind::KwIf => return self.parse_if(),
            TokenKind::KwAssert => return self.parse_assert(),
            TokenKind::KwWith => return self.parse_with(),
            TokenKind::KwLet if !matches!(self.peek_at(1).kind, TokenKind::LBrace) => {
                return self.parse_let_in();
            }
            TokenKind::Ident(_) if self.peek_at(1).kind == TokenKind::Colon => {
                return self.parse_ident_lambda();
            }
            TokenKind::Ident(_) if self.peek_at(1).kind == TokenKind::At => {
                return self.parse_at_attr_lambda();
            }
            TokenKind::LBrace if self.looks_like_attr_lambda() => {
                return self.parse_attr_lambda(None);
            }
            _ => {}
        }
        self.parse_binary(0)
    }

    fn parse_if(&mut self) -> Result<Expr, LangError> {
        let start = self.bump().span;
        let cond = self.parse_expr()?;
        self.expect(&TokenKind::KwThen)?;
        let then_expr = self.parse_expr()?;
        self.expect(&TokenKind::KwElse)?;
        let else_expr = self.parse_expr()?;
        let span = start.merge(else_expr.span);
        Ok(Expr::new(
            span,
            ExprKind::If {
                cond: Box::new(cond),
                then_expr: Box::new(then_expr),
                else_expr: Box::new(else_expr),
            },
        ))
    }

    fn parse_assert(&mut self) -> Result<Expr, LangError> {
        let start = self.bump().span;
        let cond = self.parse_expr()?;
        self.expect(&TokenKind::Semi)?;
        let body = self.parse_expr()?;
        let span = start.merge(body.span);
        Ok(Expr::new(
            span,
            ExprKind::Assert {
                cond: Box::new(cond),
                body: Box::new(body),
            },
        ))
    }

    fn parse_with(&mut self) -> Result<Expr, LangError> {
        let start = self.bump().span;
        let env = self.parse_expr()?;
        self.expect(&TokenKind::Semi)?;
        let body = self.parse_expr()?;
        let span = start.merge(body.span);
        Ok(Expr::new(
            span,
            ExprKind::With {
                env: Box::new(env),
                body: Box::new(body),
            },
        ))
    }

    fn parse_let_in(&mut self) -> Result<Expr, LangError> {
        let start = self.bump().span;
        let bindings = self.parse_bindings(&TokenKind::KwIn)?;
        self.expect(&TokenKind::KwIn)?;
        let body = self.parse_expr()?;
        let span = start.merge(body.span);
        Ok(Expr::new(
            span,
            ExprKind::LetIn {
                bindings,
                body: Box::new(body),
            },
        ))
    }

    fn parse_ident_lambda(&mut self) -> Result<Expr, LangError> {
        let name_tok = self.bump();
        let name = match name_tok.kind {
            TokenKind::Ident(s) => s,
            _ => unreachable!(),
        };
        self.expect(&TokenKind::Colon)?;
        let body = self.parse_expr()?;
        let span = name_tok.span.merge(body.span);
        Ok(Expr::new(
            span,
            ExprKind::Lambda(Lambda {
                param: ParamPattern::Ident(name),
                body: Box::new(body),
            }),
        ))
    }

    fn parse_at_attr_lambda(&mut self) -> Result<Expr, LangError> {
        let name_tok = self.bump();
        let name = match name_tok.kind {
            TokenKind::Ident(s) => s,
            _ => unreachable!(),
        };
        self.expect(&TokenKind::At)?;
        self.parse_attr_lambda(Some((name, name_tok.span)))
    }

    fn looks_like_attr_lambda(&self) -> bool {
        // Scan forward from `{` to matching `}` respecting nested delimiters.
        if self.peek_kind() != &TokenKind::LBrace {
            return false;
        }
        let mut depth = 0usize;
        let mut i = self.pos;
        while i < self.tokens.len() {
            match self.tokens[i].kind {
                TokenKind::LBrace | TokenKind::InterpStart => depth += 1,
                TokenKind::RBrace | TokenKind::InterpEnd => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        let next = self.tokens.get(i + 1).map(|t| &t.kind);
                        return matches!(next, Some(TokenKind::Colon | TokenKind::At));
                    }
                }
                TokenKind::Semi if depth == 1 => {
                    // Attribute sets contain `;` at top level; parameter patterns do not.
                    return false;
                }
                TokenKind::Eof => return false,
                _ => {}
            }
            i += 1;
        }
        false
    }

    fn parse_attr_lambda(
        &mut self,
        prefix_bind: Option<(String, Span)>,
    ) -> Result<Expr, LangError> {
        let lbrace = self.expect(&TokenKind::LBrace)?;
        let start = prefix_bind.as_ref().map_or(lbrace.span, |(_, s)| *s);
        let mut formals = Vec::new();
        let mut ellipsis = false;
        while self.peek_kind() != &TokenKind::RBrace {
            if self.peek_kind() == &TokenKind::Ellipsis {
                self.bump();
                ellipsis = true;
                if self.peek_kind() == &TokenKind::Comma {
                    self.bump();
                }
                break;
            }
            let name_tok = self.bump();
            let fstart = name_tok.span;
            let name = match name_tok.kind {
                TokenKind::Ident(s) => s,
                other => {
                    return Err(LangError::new(
                        LangErrorKind::Parse,
                        name_tok.span,
                        format!("expected formal parameter name, found `{other:?}`"),
                    ));
                }
            };
            let default = if self.peek_kind() == &TokenKind::Question {
                self.bump();
                Some(self.parse_expr()?)
            } else {
                None
            };
            let fend = default.as_ref().map_or(fstart, |d| d.span);
            formals.push(Formal {
                name,
                default,
                span: fstart.merge(fend),
            });
            if self.peek_kind() == &TokenKind::Comma {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(&TokenKind::RBrace)?;
        let bind = if let Some((name, _)) = prefix_bind {
            Some(name)
        } else if self.peek_kind() == &TokenKind::At {
            self.bump();
            let tok = self.bump();
            match tok.kind {
                TokenKind::Ident(s) => Some(s),
                other => {
                    return Err(LangError::new(
                        LangErrorKind::Parse,
                        tok.span,
                        format!("expected identifier after `@`, found `{other:?}`"),
                    ));
                }
            }
        } else {
            None
        };
        self.expect(&TokenKind::Colon)?;
        let body = self.parse_expr()?;
        let span = start.merge(body.span);
        Ok(Expr::new(
            span,
            ExprKind::Lambda(Lambda {
                param: ParamPattern::Attrs {
                    bind,
                    formals,
                    ellipsis,
                },
                body: Box::new(body),
            }),
        ))
    }

    fn peek_binop(&self) -> Option<BinOp> {
        match self.peek_kind() {
            TokenKind::Concat => Some(BinOp::Concat),
            TokenKind::Star => Some(BinOp::Mul),
            TokenKind::Slash => Some(BinOp::Div),
            TokenKind::Plus => Some(BinOp::Add),
            TokenKind::Minus => Some(BinOp::Sub),
            TokenKind::Update => Some(BinOp::Update),
            TokenKind::Lt => Some(BinOp::Lt),
            TokenKind::Le => Some(BinOp::Le),
            TokenKind::Gt => Some(BinOp::Gt),
            TokenKind::Ge => Some(BinOp::Ge),
            TokenKind::Eq => Some(BinOp::Eq),
            TokenKind::Ne => Some(BinOp::Ne),
            TokenKind::And => Some(BinOp::And),
            TokenKind::Or => Some(BinOp::Or),
            TokenKind::Impl => Some(BinOp::Impl),
            _ => None,
        }
    }

    fn parse_binary(&mut self, min_prec: u8) -> Result<Expr, LangError> {
        // Unary `!` sits at precedence 7 (above `//` = 6, below `+`/`-` = 8).
        let mut lhs = if min_prec <= 7 && self.peek_kind() == &TokenKind::Bang {
            let tok = self.bump();
            let expr = self.parse_binary(7)?;
            let span = tok.span.merge(expr.span);
            Expr::new(
                span,
                ExprKind::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(expr),
                },
            )
        } else {
            self.parse_has_attr()?
        };

        while let Some(op) = self.peek_binop() {
            let prec = op.precedence();
            if prec < min_prec {
                break;
            }
            let op_span = self.bump().span;
            let next_min = match op.associativity() {
                Associativity::Left => prec + 1,
                Associativity::Right => prec,
                Associativity::None => prec + 1,
            };
            let rhs = self.parse_binary(next_min)?;
            // Reject unparenthesized chaining of non-associative operators.
            if op.associativity() == Associativity::None
                && let Some(next_op) = self.peek_binop()
                && next_op.precedence() == prec
            {
                return Err(LangError::new(
                    LangErrorKind::Parse,
                    op_span.merge(self.peek().span),
                    "non-associative operator cannot be chained without parentheses",
                ));
            }
            let span = lhs.span.merge(rhs.span);
            lhs = Expr::new(
                span,
                ExprKind::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
            );
        }
        Ok(lhs)
    }

    fn parse_has_attr(&mut self) -> Result<Expr, LangError> {
        let lhs = self.parse_unary_neg()?;
        if self.peek_kind() == &TokenKind::Question {
            self.bump();
            let path = self.parse_attr_path()?;
            let span = lhs.span.merge(self.peek().span);
            return Ok(Expr::new(
                span,
                ExprKind::HasAttr {
                    target: Box::new(lhs),
                    path,
                },
            ));
        }
        Ok(lhs)
    }

    fn parse_unary_neg(&mut self) -> Result<Expr, LangError> {
        if self.peek_kind() == &TokenKind::Minus {
            let tok = self.bump();
            let expr = self.parse_unary_neg()?;
            let span = tok.span.merge(expr.span);
            return Ok(Expr::new(
                span,
                ExprKind::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(expr),
                },
            ));
        }
        self.parse_apply()
    }

    fn starts_atom(&self) -> bool {
        matches!(
            self.peek_kind(),
            TokenKind::Int(_)
                | TokenKind::Float(_)
                | TokenKind::Path(_)
                | TokenKind::SearchPath(_)
                | TokenKind::Uri(_)
                | TokenKind::Ident(_)
                | TokenKind::StrStart
                | TokenKind::IndStrStart
                | TokenKind::LParen
                | TokenKind::LBracket
                | TokenKind::LBrace
                | TokenKind::KwRec
        )
    }

    fn parse_apply(&mut self) -> Result<Expr, LangError> {
        let mut expr = self.parse_select()?;
        while self.starts_atom() {
            // Note: `let { ... }` legacy syntax is not used in modern Nix; check here.
            let arg = self.parse_select()?;
            let span = expr.span.merge(arg.span);
            expr = Expr::new(
                span,
                ExprKind::Apply {
                    func: Box::new(expr),
                    arg: Box::new(arg),
                },
            );
        }
        Ok(expr)
    }

    fn parse_select(&mut self) -> Result<Expr, LangError> {
        let mut expr = self.parse_atom()?;
        if self.peek_kind() == &TokenKind::Dot {
            self.bump();
            let path = self.parse_attr_path()?;
            let default = if self.peek_kind() == &TokenKind::KwOr {
                self.bump();
                Some(Box::new(self.parse_select()?))
            } else {
                None
            };
            let end = default.as_ref().map_or(self.peek().span, |d| d.span);
            let span = expr.span.merge(end);
            expr = Expr::new(
                span,
                ExprKind::Select(Select {
                    target: Box::new(expr),
                    path,
                    default,
                }),
            );
        }
        Ok(expr)
    }

    fn parse_atom(&mut self) -> Result<Expr, LangError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Int(v) => {
                self.bump();
                Ok(Expr::new(tok.span, ExprKind::Lit(Lit::Int(v))))
            }
            TokenKind::Float(v) => {
                self.bump();
                Ok(Expr::new(tok.span, ExprKind::Lit(Lit::Float(v))))
            }
            TokenKind::Path(p) => {
                self.bump();
                Ok(Expr::new(tok.span, ExprKind::Lit(Lit::Path(p))))
            }
            TokenKind::SearchPath(s) => {
                self.bump();
                Ok(Expr::new(tok.span, ExprKind::Lit(Lit::SearchPath(s))))
            }
            TokenKind::Uri(u) => {
                self.bump();
                Ok(Expr::new(tok.span, ExprKind::Lit(Lit::Uri(u))))
            }
            TokenKind::Ident(s) => {
                self.bump();
                Ok(Expr::new(tok.span, ExprKind::Ident(s)))
            }
            TokenKind::StrStart => self.parse_string(false),
            TokenKind::IndStrStart => self.parse_string(true),
            TokenKind::LParen => {
                let start = self.bump().span;
                let inner = self.parse_expr()?;
                let end = self.expect(&TokenKind::RParen)?.span;
                Ok(Expr::new(start.merge(end), inner.kind))
            }
            TokenKind::LBracket => self.parse_list(),
            TokenKind::LBrace => self.parse_attrs(false),
            TokenKind::KwRec => {
                let start = self.bump().span;
                let mut attrs = self.parse_attrs(true)?;
                attrs.span = start.merge(attrs.span);
                Ok(attrs)
            }
            _ => Err(LangError::new(
                LangErrorKind::Parse,
                tok.span,
                format!("unexpected token `{:?}`", tok.kind),
            )),
        }
    }

    fn parse_string(&mut self, indented: bool) -> Result<Expr, LangError> {
        let start = self.bump().span;
        let end_tok = if indented {
            TokenKind::IndStrEnd
        } else {
            TokenKind::StrEnd
        };
        let mut parts = Vec::new();
        while self.peek_kind() != &end_tok {
            match self.peek_kind() {
                TokenKind::StrText(_) => {
                    if let TokenKind::StrText(text) = self.bump().kind {
                        parts.push(StringPart::Text(text));
                    }
                }
                TokenKind::InterpStart => {
                    self.bump();
                    let expr = self.parse_expr()?;
                    self.expect(&TokenKind::InterpEnd)?;
                    parts.push(StringPart::Interp(expr));
                }
                other => {
                    return Err(LangError::new(
                        LangErrorKind::Parse,
                        self.peek().span,
                        format!("unexpected token `{other:?}` inside string"),
                    ));
                }
            }
        }
        let end = self.bump().span;
        let parts = if indented {
            strip_indent(parts)
        } else {
            coalesce_text_parts(parts)
        };
        Ok(Expr::new(start.merge(end), ExprKind::Str(parts)))
    }

    fn parse_list(&mut self) -> Result<Expr, LangError> {
        let start = self.bump().span;
        self.enter_depth(start)?;
        let mut items = Vec::new();
        while self.peek_kind() != &TokenKind::RBracket {
            if self.peek_kind() == &TokenKind::Eof {
                self.exit_depth();
                return Err(LangError::new(
                    LangErrorKind::Parse,
                    self.peek().span,
                    "unterminated list literal",
                ));
            }
            items.push(self.parse_select()?);
        }
        let end = self.bump().span;
        self.exit_depth();
        Ok(Expr::new(start.merge(end), ExprKind::List(items)))
    }

    fn parse_attrs(&mut self, recursive: bool) -> Result<Expr, LangError> {
        let start = self.expect(&TokenKind::LBrace)?.span;
        self.enter_depth(start)?;
        let bindings = self.parse_bindings(&TokenKind::RBrace)?;
        let end = self.expect(&TokenKind::RBrace)?.span;
        self.exit_depth();
        Ok(Expr::new(
            start.merge(end),
            ExprKind::Attrs(AttrSet {
                recursive,
                bindings,
            }),
        ))
    }

    fn parse_bindings(&mut self, stop: &TokenKind) -> Result<Vec<Binding>, LangError> {
        let mut bindings = Vec::new();
        while self.peek_kind() != stop {
            if self.peek_kind() == &TokenKind::Eof {
                return Err(LangError::new(
                    LangErrorKind::Parse,
                    self.peek().span,
                    format!("expected `{stop:?}`, reached end of input"),
                ));
            }
            if self.peek_kind() == &TokenKind::KwInherit {
                bindings.push(self.parse_inherit()?);
            } else {
                let start = self.peek().span;
                let path = self.parse_attr_path()?;
                self.expect(&TokenKind::Assign)?;
                let value = self.parse_expr()?;
                let end = self.expect(&TokenKind::Semi)?.span;
                bindings.push(Binding::Attr {
                    path,
                    value,
                    span: start.merge(end),
                });
            }
        }
        Ok(bindings)
    }

    fn parse_inherit(&mut self) -> Result<Binding, LangError> {
        let start = self.bump().span;
        let from = if self.peek_kind() == &TokenKind::LParen {
            self.bump();
            let src = self.parse_expr()?;
            self.expect(&TokenKind::RParen)?;
            Some(Box::new(src))
        } else {
            None
        };
        let mut names = Vec::new();
        while self.peek_kind() != &TokenKind::Semi {
            let span = self.peek().span;
            let key = self.parse_attr_key()?;
            names.push((key, span));
        }
        let end = self.expect(&TokenKind::Semi)?.span;
        Ok(Binding::Inherit {
            from,
            names,
            span: start.merge(end),
        })
    }

    fn parse_attr_path(&mut self) -> Result<AttrPath, LangError> {
        let mut path = vec![self.parse_attr_key()?];
        while self.peek_kind() == &TokenKind::Dot {
            self.bump();
            path.push(self.parse_attr_key()?);
        }
        Ok(path)
    }

    fn parse_attr_key(&mut self) -> Result<AttrKey, LangError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(s) => {
                self.bump();
                Ok(AttrKey::Static(s))
            }
            TokenKind::KwOr => {
                self.bump();
                Ok(AttrKey::Static("or".to_string()))
            }
            TokenKind::StrStart => {
                let expr = self.parse_string(false)?;
                match expr.kind {
                    ExprKind::Str(parts) if parts.is_empty() => Ok(AttrKey::Static(String::new())),
                    ExprKind::Str(parts) if parts.len() == 1 => {
                        if let StringPart::Text(t) = &parts[0] {
                            Ok(AttrKey::Static(t.clone()))
                        } else {
                            Ok(AttrKey::Dynamic(Expr::new(expr.span, ExprKind::Str(parts))))
                        }
                    }
                    _ => Ok(AttrKey::Dynamic(expr)),
                }
            }
            TokenKind::InterpStart => {
                self.bump();
                let expr = self.parse_expr()?;
                self.expect(&TokenKind::InterpEnd)?;
                Ok(AttrKey::Dynamic(expr))
            }
            other => Err(LangError::new(
                LangErrorKind::Parse,
                tok.span,
                format!("expected attribute name, found `{other:?}`"),
            )),
        }
    }
}

fn coalesce_text_parts(parts: Vec<StringPart>) -> Vec<StringPart> {
    let mut out: Vec<StringPart> = Vec::with_capacity(parts.len());
    for part in parts {
        match (out.last_mut(), part) {
            (Some(StringPart::Text(prev)), StringPart::Text(cur)) => prev.push_str(&cur),
            (_, p) => out.push(p),
        }
    }
    out
}

/// Applies Nix's indented-string (`''...''`) common-indentation stripping and
/// unescapes `'''`, `''$`, and `''\c` sequences.
fn strip_indent(parts: Vec<StringPart>) -> Vec<StringPart> {
    // Pass 1: find minimum leading-space indentation across lines.
    let mut min_indent = usize::MAX;
    let mut at_line_start = true;
    let mut line_has_content = false;
    let mut cur_indent = 0usize;

    let last_idx = parts.len().saturating_sub(1);
    for (idx, part) in parts.iter().enumerate() {
        match part {
            StringPart::Text(text) => {
                let bytes = text.as_bytes();
                let mut i = 0usize;
                while i < bytes.len() {
                    if at_line_start {
                        if bytes[i] == b' ' {
                            cur_indent += 1;
                            i += 1;
                            continue;
                        }
                        if bytes[i] == b'\n' {
                            // Empty line (whitespace-only) does not constrain min_indent.
                            cur_indent = 0;
                            i += 1;
                            continue;
                        }
                        if cur_indent < min_indent {
                            min_indent = cur_indent;
                        }
                        at_line_start = false;
                        line_has_content = true;
                    }
                    if bytes[i] == b'\n' {
                        at_line_start = true;
                        line_has_content = false;
                        cur_indent = 0;
                    }
                    i += 1;
                }
                let _ = (idx == last_idx, line_has_content);
            }
            StringPart::Interp(_) => {
                if at_line_start {
                    if cur_indent < min_indent {
                        min_indent = cur_indent;
                    }
                    at_line_start = false;
                    line_has_content = true;
                }
            }
        }
    }
    if min_indent == usize::MAX {
        min_indent = 0;
    }

    // Pass 2: strip leading spaces-and-newline on the very first line, strip
    // `min_indent` spaces at the start of every line, and unescape `''` forms.
    let mut out = Vec::with_capacity(parts.len());
    let mut is_first_line = true;
    at_line_start = true;
    let mut skip_remaining = min_indent;

    for (idx, part) in parts.into_iter().enumerate() {
        match part {
            StringPart::Text(text) => {
                let mut s = text.as_str();
                // Nix drops the first line if it contains only spaces before `\n`.
                if idx == 0 && is_first_line {
                    let trimmed = s.trim_start_matches(' ');
                    if let Some(rest) = trimmed.strip_prefix('\n') {
                        s = rest;
                        is_first_line = false;
                        at_line_start = true;
                        skip_remaining = min_indent;
                    } else if let Some(rest) = trimmed.strip_prefix("\r\n") {
                        s = rest;
                        is_first_line = false;
                        at_line_start = true;
                        skip_remaining = min_indent;
                    }
                }
                let mut buf = String::with_capacity(s.len());
                let mut chars = s.chars().peekable();
                while let Some(ch) = chars.next() {
                    if at_line_start {
                        if ch == ' ' && skip_remaining > 0 {
                            skip_remaining -= 1;
                            continue;
                        }
                        if ch == '\n' {
                            buf.push('\n');
                            skip_remaining = min_indent;
                            continue;
                        }
                        at_line_start = false;
                    }
                    if ch == '\'' && chars.peek() == Some(&'\'') {
                        let mut look = chars.clone();
                        look.next();
                        match look.next() {
                            Some('\'') => {
                                chars.next();
                                chars.next();
                                buf.push_str("''");
                                continue;
                            }
                            Some('$') => {
                                chars.next();
                                chars.next();
                                buf.push('$');
                                continue;
                            }
                            Some('\\') => {
                                chars.next();
                                chars.next();
                                if let Some(esc) = chars.next() {
                                    match esc {
                                        'n' => buf.push('\n'),
                                        'r' => buf.push('\r'),
                                        't' => buf.push('\t'),
                                        other => buf.push(other),
                                    }
                                }
                                continue;
                            }
                            _ => {}
                        }
                    }
                    buf.push(ch);
                    if ch == '\n' {
                        at_line_start = true;
                        skip_remaining = min_indent;
                    }
                }
                if !buf.is_empty() {
                    out.push(StringPart::Text(buf));
                }
            }
            StringPart::Interp(expr) => {
                at_line_start = false;
                skip_remaining = 0;
                out.push(StringPart::Interp(expr));
            }
        }
    }

    coalesce_text_parts(out)
}
