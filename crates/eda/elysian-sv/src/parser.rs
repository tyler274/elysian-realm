//! Clean-room bounded-depth recursive-descent SystemVerilog parser and
//! elaborator targeting `elysian-eda-ir`.

use crate::lexer::{TokKind, Token, lex_sv};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use elysian_eda_ir::diag::{Diagnostic, SourceLang, Span};
use elysian_eda_ir::ir::{
    BinOp, BitType, CaseArm, ClockEdge, ContAssign, Design, Expr, IrError, ModuleDecl, PortDecl,
    PortDir, Process, ProcessKind, SignalDecl, Signedness, Stmt, UnOp,
};
use elysian_eda_ir::limits::{
    MAX_AST_DEPTH, MAX_EXPR_DEPTH, MAX_MODULES, MAX_PORTS_PER_MODULE, MAX_PROCESSES_PER_MODULE,
    MAX_SIGNALS_PER_MODULE, vector_width_from_bounds,
};

/// Error emitted by the SystemVerilog frontend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SvError {
    /// Lexical or syntax error with source span.
    Diagnostic(Diagnostic),
    /// Elaborated RTLIR failed structural validation.
    Ir(IrError),
}

impl From<Diagnostic> for SvError {
    fn from(value: Diagnostic) -> Self {
        Self::Diagnostic(value)
    }
}

impl From<IrError> for SvError {
    fn from(value: IrError) -> Self {
        Self::Ir(value)
    }
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    params: BTreeMap<String, i64>,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            params: BTreeMap::new(),
        }
    }

    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| &self.tokens[self.tokens.len() - 1])
    }

    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn err(&self, msg: String) -> SvError {
        SvError::Diagnostic(Diagnostic::error(
            SourceLang::SystemVerilog,
            self.peek().span,
            msg,
        ))
    }

    fn is_kw(&self, kw: &str) -> bool {
        matches!(&self.peek().kind, TokKind::Ident(s) if s == kw)
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<Span, SvError> {
        if self.is_kw(kw) {
            Ok(self.bump().span)
        } else {
            Err(self.err(format!("expected keyword '{kw}'")))
        }
    }

    fn expect_ident(&mut self) -> Result<String, SvError> {
        match self.bump().kind {
            TokKind::Ident(s) => Ok(s),
            _ => Err(self.err("expected identifier".to_string())),
        }
    }

    fn expect_tok(&mut self, expected: &TokKind) -> Result<(), SvError> {
        if &self.peek().kind == expected {
            self.bump();
            Ok(())
        } else {
            Err(self.err(format!("expected token {expected:?}")))
        }
    }

    fn eat_tok(&mut self, expected: &TokKind) -> bool {
        if &self.peek().kind == expected {
            self.bump();
            true
        } else {
            false
        }
    }

    fn eval_const_expr(&mut self, depth: usize) -> Result<i64, SvError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(self.err("constant expression depth exceeded".to_string()));
        }
        let mut val = self.eval_const_term(depth + 1)?;
        while matches!(self.peek().kind, TokKind::Plus | TokKind::Minus) {
            let op = self.bump().kind;
            let rhs = self.eval_const_term(depth + 1)?;
            val = match op {
                TokKind::Plus => val
                    .checked_add(rhs)
                    .ok_or_else(|| self.err("constant overflow".to_string()))?,
                TokKind::Minus => val
                    .checked_sub(rhs)
                    .ok_or_else(|| self.err("constant overflow".to_string()))?,
                _ => val,
            };
        }
        Ok(val)
    }

    fn eval_const_term(&mut self, depth: usize) -> Result<i64, SvError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(self.err("constant expression depth exceeded".to_string()));
        }
        match self.bump().kind {
            TokKind::Literal(lit) => i64::try_from(lit.value)
                .map_err(|_| self.err("constant integer out of range".to_string())),
            TokKind::Ident(name) => self
                .params
                .get(&name)
                .copied()
                .ok_or_else(|| self.err(format!("unknown parameter '{name}'"))),
            TokKind::LParen => {
                let v = self.eval_const_expr(depth + 1)?;
                self.expect_tok(&TokKind::RParen)?;
                Ok(v)
            }
            TokKind::Minus => self
                .eval_const_term(depth + 1)?
                .checked_neg()
                .ok_or_else(|| self.err("constant overflow".to_string())),
            _ => Err(self.err("expected constant expression".to_string())),
        }
    }

    fn parse_range_type(&mut self) -> Result<BitType, SvError> {
        let mut signedness = Signedness::Unsigned;
        // Consume optional net/var qualifiers.
        while matches!(
            &self.peek().kind,
            TokKind::Ident(s) if matches!(s.as_str(), "logic" | "wire" | "reg" | "signed" | "unsigned")
        ) {
            let kw = self.expect_ident()?;
            if kw == "signed" {
                signedness = Signedness::Signed;
            } else if kw == "unsigned" {
                signedness = Signedness::Unsigned;
            }
        }
        let width = if self.eat_tok(&TokKind::LBracket) {
            let msb = self.eval_const_expr(0)?;
            self.expect_tok(&TokKind::Colon)?;
            let lsb = self.eval_const_expr(0)?;
            self.expect_tok(&TokKind::RBracket)?;
            let msb_u =
                u32::try_from(msb).map_err(|_| self.err("negative vector bound".to_string()))?;
            let lsb_u =
                u32::try_from(lsb).map_err(|_| self.err("negative vector bound".to_string()))?;
            vector_width_from_bounds(msb_u, lsb_u).ok_or_else(|| {
                self.err("vector width outside 1..=MAX_BITVECTOR_WIDTH".to_string())
            })?
        } else {
            1
        };
        Ok(BitType::vector(width, signedness)?)
    }

    fn parse_param_list(&mut self) -> Result<(), SvError> {
        self.expect_tok(&TokKind::LParen)?;
        while !self.eat_tok(&TokKind::RParen) {
            let _ = self.eat_kw("parameter") || self.eat_kw("localparam");
            // Optional integer/logic type keyword.
            if self.is_kw("int") || self.is_kw("integer") || self.is_kw("logic") {
                self.bump();
            }
            if self.eat_tok(&TokKind::LBracket) {
                while !self.eat_tok(&TokKind::RBracket) {
                    if self.peek().kind == TokKind::Eof {
                        return Err(self.err("unclosed parameter range".to_string()));
                    }
                    self.bump();
                }
            }
            let name = self.expect_ident()?;
            self.expect_tok(&TokKind::Eq)?;
            let val = self.eval_const_expr(0)?;
            self.params.insert(name, val);
            let _ = self.eat_tok(&TokKind::Comma);
        }
        Ok(())
    }

    fn parse_design(&mut self) -> Result<Design, SvError> {
        let mut modules = Vec::new();
        while self.peek().kind != TokKind::Eof {
            if modules.len() >= MAX_MODULES {
                return Err(SvError::Ir(IrError::TooManyModules));
            }
            modules.push(self.parse_module()?);
        }
        let design = Design { modules };
        design.validate()?;
        Ok(design)
    }

    fn parse_module(&mut self) -> Result<ModuleDecl, SvError> {
        self.params.clear();
        self.expect_kw("module")?;
        let name = self.expect_ident()?;
        if self.eat_tok(&TokKind::Hash) {
            self.parse_param_list()?;
        }

        let mut ports = Vec::new();
        if self.eat_tok(&TokKind::LParen) {
            while !self.eat_tok(&TokKind::RParen) {
                if self.peek().kind == TokKind::Eof {
                    return Err(self.err("unclosed module port list".to_string()));
                }
                if ports.len() >= MAX_PORTS_PER_MODULE {
                    return Err(SvError::Ir(IrError::TooManyPorts(name)));
                }
                let dir = if self.eat_kw("input") {
                    PortDir::Input
                } else if self.eat_kw("output") {
                    PortDir::Output
                } else if self.eat_kw("inout") {
                    PortDir::InOut
                } else {
                    return Err(
                        self.err("expected port direction (input/output/inout)".to_string())
                    );
                };
                let ty = self.parse_range_type()?;
                let pname = self.expect_ident()?;
                ports.push(PortDecl {
                    name: pname,
                    dir,
                    ty,
                });
                let _ = self.eat_tok(&TokKind::Comma);
            }
        }
        self.expect_tok(&TokKind::Semi)?;

        let mut module = ModuleDecl {
            name,
            source_lang: SourceLang::SystemVerilog,
            ports,
            signals: Vec::new(),
            clock_domains: Vec::new(),
            assigns: Vec::new(),
            processes: Vec::new(),
        };

        while !self.eat_kw("endmodule") {
            if self.peek().kind == TokKind::Eof {
                return Err(self.err("expected 'endmodule'".to_string()));
            }
            if self.eat_kw("localparam") || self.eat_kw("parameter") {
                if self.is_kw("int") || self.is_kw("integer") || self.is_kw("logic") {
                    self.bump();
                }
                let pname = self.expect_ident()?;
                self.expect_tok(&TokKind::Eq)?;
                let val = self.eval_const_expr(0)?;
                self.params.insert(pname, val);
                self.expect_tok(&TokKind::Semi)?;
            } else if self.is_kw("logic") || self.is_kw("wire") || self.is_kw("reg") {
                let ty = self.parse_range_type()?;
                loop {
                    if module.signals.len() >= MAX_SIGNALS_PER_MODULE {
                        return Err(SvError::Ir(IrError::TooManySignals(module.name)));
                    }
                    let sname = self.expect_ident()?;
                    let init = if self.eat_tok(&TokKind::Eq) {
                        match self.bump().kind {
                            TokKind::Literal(lit) => Some(lit),
                            _ => return Err(self.err("expected literal initializer".to_string())),
                        }
                    } else {
                        None
                    };
                    module.signals.push(SignalDecl {
                        name: sname,
                        ty,
                        init,
                    });
                    if !self.eat_tok(&TokKind::Comma) {
                        break;
                    }
                }
                self.expect_tok(&TokKind::Semi)?;
            } else if self.eat_kw("assign") {
                let (target, target_slice) = self.parse_lhs()?;
                self.expect_tok(&TokKind::Eq)?;
                let value = self.parse_expr(0)?;
                self.expect_tok(&TokKind::Semi)?;
                module.assigns.push(ContAssign {
                    target,
                    target_slice,
                    value,
                });
            } else if self.is_kw("always_comb") || self.is_kw("always_ff") || self.is_kw("always") {
                if module.processes.len() >= MAX_PROCESSES_PER_MODULE {
                    return Err(SvError::Ir(IrError::TooManyProcesses(module.name)));
                }
                let proc = self.parse_always(&mut module)?;
                module.processes.push(proc);
            } else {
                return Err(self.err("unexpected module item".to_string()));
            }
        }
        Ok(module)
    }

    fn parse_always(&mut self, module: &mut ModuleDecl) -> Result<Process, SvError> {
        let kw = self.expect_ident()?;
        let kind = if kw == "always_comb" {
            ProcessKind::Comb
        } else {
            self.expect_tok(&TokKind::At)?;
            self.expect_tok(&TokKind::LParen)?;
            if self.eat_tok(&TokKind::Star) {
                self.expect_tok(&TokKind::RParen)?;
                ProcessKind::Comb
            } else {
                let edge = if self.eat_kw("posedge") {
                    ClockEdge::PosEdge
                } else if self.eat_kw("negedge") {
                    ClockEdge::NegEdge
                } else {
                    return Err(
                        self.err("expected posedge/negedge in sensitivity list".to_string())
                    );
                };
                let clk = self.expect_ident()?;
                let async_reset = if self.eat_kw("or") || self.eat_tok(&TokKind::Comma) {
                    let redge = if self.eat_kw("posedge") {
                        ClockEdge::PosEdge
                    } else if self.eat_kw("negedge") {
                        ClockEdge::NegEdge
                    } else {
                        return Err(self.err("expected reset edge polarity".to_string()));
                    };
                    let rname = self.expect_ident()?;
                    Some((rname, redge))
                } else {
                    None
                };
                self.expect_tok(&TokKind::RParen)?;
                let cd_id = module.add_clock_domain(clk, edge, async_reset)?;
                ProcessKind::Seq {
                    clock_domain_id: cd_id,
                }
            }
        };
        let body = self.parse_stmt_or_block(0)?;
        Ok(Process {
            label: None,
            kind,
            body,
        })
    }

    fn parse_stmt_or_block(&mut self, depth: usize) -> Result<Vec<Stmt>, SvError> {
        if depth > MAX_AST_DEPTH {
            return Err(SvError::Ir(IrError::AstDepthExceeded));
        }
        if self.eat_kw("begin") {
            let mut stmts = Vec::new();
            while !self.eat_kw("end") {
                if self.peek().kind == TokKind::Eof {
                    return Err(self.err("unclosed 'begin' block".to_string()));
                }
                stmts.extend(self.parse_stmt_or_block(depth + 1)?);
            }
            Ok(stmts)
        } else {
            Ok(alloc::vec![self.parse_single_stmt(depth)?])
        }
    }

    fn parse_single_stmt(&mut self, depth: usize) -> Result<Stmt, SvError> {
        if depth > MAX_AST_DEPTH {
            return Err(SvError::Ir(IrError::AstDepthExceeded));
        }
        if self.eat_kw("if") {
            self.expect_tok(&TokKind::LParen)?;
            let cond = self.parse_expr(0)?;
            self.expect_tok(&TokKind::RParen)?;
            let then_body = self.parse_stmt_or_block(depth + 1)?;
            let else_body = if self.eat_kw("else") {
                self.parse_stmt_or_block(depth + 1)?
            } else {
                Vec::new()
            };
            Ok(Stmt::If {
                cond,
                then_body,
                else_body,
            })
        } else if self.eat_kw("case") {
            self.expect_tok(&TokKind::LParen)?;
            let scrutinee = self.parse_expr(0)?;
            self.expect_tok(&TokKind::RParen)?;
            let mut arms = Vec::new();
            let mut default_body = Vec::new();
            while !self.eat_kw("endcase") {
                if self.peek().kind == TokKind::Eof {
                    return Err(self.err("unclosed 'case' statement".to_string()));
                }
                if self.eat_kw("default") {
                    self.expect_tok(&TokKind::Colon)?;
                    default_body = self.parse_stmt_or_block(depth + 1)?;
                } else {
                    let mut patterns = Vec::new();
                    loop {
                        patterns.push(self.parse_expr(0)?);
                        if !self.eat_tok(&TokKind::Comma) {
                            break;
                        }
                    }
                    self.expect_tok(&TokKind::Colon)?;
                    let body = self.parse_stmt_or_block(depth + 1)?;
                    arms.push(CaseArm { patterns, body });
                }
            }
            Ok(Stmt::Case {
                scrutinee,
                arms,
                default_body,
            })
        } else {
            let (target, target_slice) = self.parse_lhs()?;
            let non_blocking = if self.eat_tok(&TokKind::Le) {
                true
            } else if self.eat_tok(&TokKind::Eq) {
                false
            } else {
                return Err(self.err("expected '=' or '<=' in assignment".to_string()));
            };
            let value = self.parse_expr(0)?;
            self.expect_tok(&TokKind::Semi)?;
            Ok(Stmt::Assign {
                target,
                target_slice,
                value,
                non_blocking,
            })
        }
    }

    fn parse_lhs(&mut self) -> Result<(String, Option<(u32, u32)>), SvError> {
        let name = self.expect_ident()?;
        let slice = if self.eat_tok(&TokKind::LBracket) {
            let a = self.eval_const_expr(0)?;
            let b = if self.eat_tok(&TokKind::Colon) {
                self.eval_const_expr(0)?
            } else {
                a
            };
            self.expect_tok(&TokKind::RBracket)?;
            let msb = u32::try_from(a).map_err(|_| self.err("negative slice bound".to_string()))?;
            let lsb = u32::try_from(b).map_err(|_| self.err("negative slice bound".to_string()))?;
            Some((msb, lsb))
        } else {
            None
        };
        Ok((name, slice))
    }

    fn parse_expr(&mut self, depth: usize) -> Result<Expr, SvError> {
        self.parse_ternary(depth)
    }

    fn parse_ternary(&mut self, depth: usize) -> Result<Expr, SvError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(SvError::Ir(IrError::ExprDepthExceeded));
        }
        let cond = self.parse_log_or(depth + 1)?;
        if self.eat_tok(&TokKind::Question) {
            let when_true = self.parse_expr(depth + 1)?;
            self.expect_tok(&TokKind::Colon)?;
            let when_false = self.parse_expr(depth + 1)?;
            Ok(Expr::Mux {
                cond: Box::new(cond),
                when_true: Box::new(when_true),
                when_false: Box::new(when_false),
            })
        } else {
            Ok(cond)
        }
    }

    fn parse_log_or(&mut self, depth: usize) -> Result<Expr, SvError> {
        self.parse_bin_level(depth, Self::parse_log_and, |k| {
            matches!(k, TokKind::LogOr).then_some(BinOp::LogOr)
        })
    }

    fn parse_log_and(&mut self, depth: usize) -> Result<Expr, SvError> {
        self.parse_bin_level(depth, Self::parse_bit_or, |k| {
            matches!(k, TokKind::LogAnd).then_some(BinOp::LogAnd)
        })
    }

    fn parse_bit_or(&mut self, depth: usize) -> Result<Expr, SvError> {
        self.parse_bin_level(depth, Self::parse_bit_xor, |k| {
            matches!(k, TokKind::Pipe).then_some(BinOp::BitOr)
        })
    }

    fn parse_bit_xor(&mut self, depth: usize) -> Result<Expr, SvError> {
        self.parse_bin_level(depth, Self::parse_bit_and, |k| match k {
            TokKind::Caret => Some(BinOp::BitXor),
            TokKind::TildeCaret => Some(BinOp::BitXnor),
            _ => None,
        })
    }

    fn parse_bit_and(&mut self, depth: usize) -> Result<Expr, SvError> {
        self.parse_bin_level(depth, Self::parse_eq, |k| {
            matches!(k, TokKind::Amp).then_some(BinOp::BitAnd)
        })
    }

    fn parse_eq(&mut self, depth: usize) -> Result<Expr, SvError> {
        self.parse_bin_level(depth, Self::parse_rel, |k| match k {
            TokKind::EqEq => Some(BinOp::Eq),
            TokKind::NotEq => Some(BinOp::Neq),
            _ => None,
        })
    }

    fn parse_rel(&mut self, depth: usize) -> Result<Expr, SvError> {
        self.parse_bin_level(depth, Self::parse_shift, |k| match k {
            TokKind::Lt => Some(BinOp::Lt),
            TokKind::Le => Some(BinOp::Le),
            TokKind::Gt => Some(BinOp::Gt),
            TokKind::Ge => Some(BinOp::Ge),
            _ => None,
        })
    }

    fn parse_shift(&mut self, depth: usize) -> Result<Expr, SvError> {
        self.parse_bin_level(depth, Self::parse_add, |k| match k {
            TokKind::Shl => Some(BinOp::Shl),
            TokKind::Shr => Some(BinOp::Shr),
            _ => None,
        })
    }

    fn parse_add(&mut self, depth: usize) -> Result<Expr, SvError> {
        self.parse_bin_level(depth, Self::parse_mul, |k| match k {
            TokKind::Plus => Some(BinOp::Add),
            TokKind::Minus => Some(BinOp::Sub),
            _ => None,
        })
    }

    fn parse_mul(&mut self, depth: usize) -> Result<Expr, SvError> {
        self.parse_bin_level(depth, Self::parse_unary, |k| {
            matches!(k, TokKind::Star).then_some(BinOp::Mul)
        })
    }

    fn parse_bin_level<F, M>(&mut self, depth: usize, next: F, map_op: M) -> Result<Expr, SvError>
    where
        F: Fn(&mut Self, usize) -> Result<Expr, SvError>,
        M: Fn(&TokKind) -> Option<BinOp>,
    {
        if depth > MAX_EXPR_DEPTH {
            return Err(SvError::Ir(IrError::ExprDepthExceeded));
        }
        let mut lhs = next(self, depth + 1)?;
        while let Some(op) = map_op(&self.peek().kind) {
            self.bump();
            let rhs = next(self, depth + 1)?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<Expr, SvError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(SvError::Ir(IrError::ExprDepthExceeded));
        }
        let op = match self.peek().kind {
            TokKind::Bang => Some(UnOp::LogNot),
            TokKind::Tilde => Some(UnOp::BitNot),
            TokKind::Minus => Some(UnOp::Neg),
            TokKind::Amp => Some(UnOp::RedAnd),
            TokKind::Pipe => Some(UnOp::RedOr),
            TokKind::Caret => Some(UnOp::RedXor),
            _ => None,
        };
        if let Some(op) = op {
            self.bump();
            let operand = self.parse_unary(depth + 1)?;
            Ok(Expr::Unary {
                op,
                operand: Box::new(operand),
            })
        } else {
            self.parse_primary(depth + 1)
        }
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Expr, SvError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(SvError::Ir(IrError::ExprDepthExceeded));
        }
        let mut expr = match self.bump().kind {
            TokKind::Literal(lit) => Expr::Literal(lit),
            TokKind::Ident(name) => Expr::Ident(name),
            TokKind::LParen => {
                let inner = self.parse_expr(depth + 1)?;
                self.expect_tok(&TokKind::RParen)?;
                inner
            }
            TokKind::LBrace => {
                let mut items = Vec::new();
                while !self.eat_tok(&TokKind::RBrace) {
                    if self.peek().kind == TokKind::Eof {
                        return Err(self.err("unclosed concatenation '{'".to_string()));
                    }
                    items.push(self.parse_expr(depth + 1)?);
                    let _ = self.eat_tok(&TokKind::Comma);
                }
                Expr::Concat(items)
            }
            _ => return Err(self.err("expected expression primary".to_string())),
        };
        while self.eat_tok(&TokKind::LBracket) {
            let a = self.eval_const_expr(depth + 1)?;
            let b = if self.eat_tok(&TokKind::Colon) {
                self.eval_const_expr(depth + 1)?
            } else {
                a
            };
            self.expect_tok(&TokKind::RBracket)?;
            let msb = u32::try_from(a).map_err(|_| self.err("negative slice bound".to_string()))?;
            let lsb = u32::try_from(b).map_err(|_| self.err("negative slice bound".to_string()))?;
            expr = Expr::Slice {
                base: Box::new(expr),
                msb,
                lsb,
            };
        }
        Ok(expr)
    }
}

/// Parses and elaborates SystemVerilog/Verilog source text into a validated
/// [`Design`] in `elysian-eda-ir`.
pub fn parse_sv(src: &str) -> Result<Design, SvError> {
    let tokens = lex_sv(src)?;
    let mut parser = Parser::new(tokens);
    parser.parse_design()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn parses_parameterized_counter_with_async_reset_and_comments() {
        let src = r#"
        // Clean-room synchronous counter
        module counter #(parameter int W = 8) (
            input  logic clk,
            input  logic rst,
            input  logic en,
            output logic [W-1:0] count
        );
            /* sequential logic */
            always_ff @(posedge clk or posedge rst) begin
                if (rst)
                    count <= 8'h00;
                else if (en)
                    count <= count + 8'd1;
            end
        endmodule
        "#;
        let design = parse_sv(src).unwrap();
        assert_eq!(design.modules.len(), 1);
        assert_eq!(design.modules[0].ports[3].ty.width, 8);
        assert_eq!(design.modules[0].clock_domains.len(), 1);
        let ir = design.format_canonical();
        assert!(ir.contains("module counter (lang=sv)"));
        assert!(ir.contains("clkdom 0 posedge clk rst posedge rst;"));
        assert!(ir.contains("proc seq(cd=0)"));
    }

    #[test]
    fn rejects_unclosed_comment_and_expression_depth_bomb() {
        assert!(parse_sv("/* unclosed").is_err());
        let mut bomb = "module m(input logic a, output logic y); assign y = ".to_string();
        for _ in 0..80 {
            bomb.push('(');
        }
        bomb.push('a');
        for _ in 0..80 {
            bomb.push(')');
        }
        bomb.push_str("; endmodule");
        assert!(parse_sv(&bomb).is_err());
    }
}
