//! Clean-room bounded-depth recursive-descent VHDL (`1993-2019`) parser and
//! elaborator targeting `elysian-eda-ir`.

use crate::lexer::{TokKind, Token, lex_vhdl};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use elysian_eda_ir::diag::{Diagnostic, SourceLang};
use elysian_eda_ir::ir::{
    BinOp, BitType, CaseArm, ClockEdge, ContAssign, Design, Expr, IrError, ModuleDecl, PortDecl,
    PortDir, Process, ProcessKind, SignalDecl, Signedness, Stmt, UnOp,
};
use elysian_eda_ir::limits::{
    MAX_AST_DEPTH, MAX_EXPR_DEPTH, MAX_MODULES, MAX_PORTS_PER_MODULE, MAX_PROCESSES_PER_MODULE,
    MAX_SIGNALS_PER_MODULE, vector_width_from_bounds,
};

/// Error emitted by the VHDL frontend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VhdlError {
    /// Lexical or syntax error with source span.
    Diagnostic(Diagnostic),
    /// Elaborated RTLIR failed structural validation.
    Ir(IrError),
}

impl From<Diagnostic> for VhdlError {
    fn from(value: Diagnostic) -> Self {
        Self::Diagnostic(value)
    }
}

impl From<IrError> for VhdlError {
    fn from(value: IrError) -> Self {
        Self::Ir(value)
    }
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, pos: 0 }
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

    fn err(&self, msg: String) -> VhdlError {
        VhdlError::Diagnostic(Diagnostic::error(SourceLang::Vhdl, self.peek().span, msg))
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

    fn expect_kw(&mut self, kw: &str) -> Result<(), VhdlError> {
        if self.eat_kw(kw) {
            Ok(())
        } else {
            Err(self.err(format!("expected keyword '{kw}'")))
        }
    }

    fn expect_ident(&mut self) -> Result<String, VhdlError> {
        match self.bump().kind {
            TokKind::Ident(s) => Ok(s),
            _ => Err(self.err("expected identifier".to_string())),
        }
    }

    fn expect_tok(&mut self, expected: &TokKind) -> Result<(), VhdlError> {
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

    fn parse_design(&mut self) -> Result<Design, VhdlError> {
        let mut modules: Vec<ModuleDecl> = Vec::new();
        while self.peek().kind != TokKind::Eof {
            if self.eat_kw("library") || self.eat_kw("use") {
                while !self.eat_tok(&TokKind::Semi) {
                    if self.peek().kind == TokKind::Eof {
                        return Err(self.err("unterminated library/use clause".to_string()));
                    }
                    self.bump();
                }
            } else if self.is_kw("entity") {
                if modules.len() >= MAX_MODULES {
                    return Err(VhdlError::Ir(IrError::TooManyModules));
                }
                modules.push(self.parse_entity()?);
            } else if self.is_kw("architecture") {
                self.parse_architecture(&mut modules)?;
            } else {
                return Err(self.err("expected library/use/entity/architecture".to_string()));
            }
        }
        let design = Design { modules };
        design.validate()?;
        Ok(design)
    }

    fn parse_type(&mut self) -> Result<BitType, VhdlError> {
        let ty_name = self.expect_ident()?;
        let signedness = match ty_name.as_str() {
            "signed" => Signedness::Signed,
            "unsigned" | "std_logic_vector" | "std_logic" | "bit" | "bit_vector" => {
                Signedness::Unsigned
            }
            _ => return Err(self.err(format!("unsupported VHDL type '{ty_name}'"))),
        };
        let width = if self.eat_tok(&TokKind::LParen) {
            let a = self.expect_u32()?;
            if !(self.eat_kw("downto") || self.eat_kw("to")) {
                return Err(self.err("expected 'downto' or 'to' in range".to_string()));
            }
            let b = self.expect_u32()?;
            self.expect_tok(&TokKind::RParen)?;
            vector_width_from_bounds(a, b).ok_or_else(|| {
                self.err("vector width outside 1..=MAX_BITVECTOR_WIDTH".to_string())
            })?
        } else {
            1
        };
        Ok(BitType::vector(width, signedness)?)
    }

    fn expect_u32(&mut self) -> Result<u32, VhdlError> {
        match self.bump().kind {
            TokKind::Literal(lit) => u32::try_from(lit.value)
                .map_err(|_| self.err("integer out of u32 range".to_string())),
            _ => Err(self.err("expected integer literal".to_string())),
        }
    }

    fn parse_entity(&mut self) -> Result<ModuleDecl, VhdlError> {
        self.expect_kw("entity")?;
        let name = self.expect_ident()?;
        self.expect_kw("is")?;
        let mut ports = Vec::new();
        if self.eat_kw("port") {
            self.expect_tok(&TokKind::LParen)?;
            while !self.eat_tok(&TokKind::RParen) {
                if self.peek().kind == TokKind::Eof {
                    return Err(self.err("unclosed port list".to_string()));
                }
                let mut names = Vec::new();
                loop {
                    names.push(self.expect_ident()?);
                    if !self.eat_tok(&TokKind::Comma) {
                        break;
                    }
                }
                self.expect_tok(&TokKind::Colon)?;
                let dir = if self.eat_kw("in") {
                    PortDir::Input
                } else if self.eat_kw("out") {
                    PortDir::Output
                } else if self.eat_kw("inout") {
                    PortDir::InOut
                } else {
                    return Err(self.err("expected port direction (in/out/inout)".to_string()));
                };
                let ty = self.parse_type()?;
                for pname in names {
                    if ports.len() >= MAX_PORTS_PER_MODULE {
                        return Err(VhdlError::Ir(IrError::TooManyPorts(name)));
                    }
                    ports.push(PortDecl {
                        name: pname,
                        dir,
                        ty,
                    });
                }
                let _ = self.eat_tok(&TokKind::Semi);
            }
            self.expect_tok(&TokKind::Semi)?;
        }
        self.expect_kw("end")?;
        let _ = self.eat_kw("entity");
        if !self.eat_tok(&TokKind::Semi) {
            let _ = self.expect_ident()?;
            self.expect_tok(&TokKind::Semi)?;
        }
        Ok(ModuleDecl {
            name,
            source_lang: SourceLang::Vhdl,
            ports,
            signals: Vec::new(),
            clock_domains: Vec::new(),
            assigns: Vec::new(),
            processes: Vec::new(),
        })
    }

    fn parse_architecture(&mut self, modules: &mut [ModuleDecl]) -> Result<(), VhdlError> {
        self.expect_kw("architecture")?;
        let _arch_name = self.expect_ident()?;
        self.expect_kw("of")?;
        let entity_name = self.expect_ident()?;
        self.expect_kw("is")?;

        let module = modules
            .iter_mut()
            .find(|m| m.name == entity_name)
            .ok_or_else(|| {
                self.err(format!(
                    "architecture references unknown entity '{entity_name}'"
                ))
            })?;

        while !self.eat_kw("begin") {
            if self.peek().kind == TokKind::Eof {
                return Err(self.err("expected 'begin' in architecture".to_string()));
            }
            if self.eat_kw("signal") {
                let mut names = Vec::new();
                loop {
                    names.push(self.expect_ident()?);
                    if !self.eat_tok(&TokKind::Comma) {
                        break;
                    }
                }
                self.expect_tok(&TokKind::Colon)?;
                let ty = self.parse_type()?;
                let init = if self.eat_tok(&TokKind::AssignVar) {
                    match self.bump().kind {
                        TokKind::Literal(lit) => Some(lit),
                        _ => return Err(self.err("expected literal initializer".to_string())),
                    }
                } else {
                    None
                };
                self.expect_tok(&TokKind::Semi)?;
                for sname in names {
                    if module.signals.len() >= MAX_SIGNALS_PER_MODULE {
                        return Err(VhdlError::Ir(IrError::TooManySignals(module.name.clone())));
                    }
                    module.signals.push(SignalDecl {
                        name: sname,
                        ty,
                        init,
                    });
                }
            } else {
                return Err(self.err("unexpected architecture declaration".to_string()));
            }
        }

        while !self.eat_kw("end") {
            if self.peek().kind == TokKind::Eof {
                return Err(self.err("expected 'end' in architecture".to_string()));
            }
            if self.is_kw("process") {
                if module.processes.len() >= MAX_PROCESSES_PER_MODULE {
                    return Err(VhdlError::Ir(IrError::TooManyProcesses(
                        module.name.clone(),
                    )));
                }
                let proc = self.parse_process(module)?;
                module.processes.push(proc);
            } else {
                let target = self.expect_ident()?;
                let target_slice = if self.eat_tok(&TokKind::LParen) {
                    let a = self.expect_u32()?;
                    let b = if self.eat_kw("downto") || self.eat_kw("to") {
                        self.expect_u32()?
                    } else {
                        a
                    };
                    self.expect_tok(&TokKind::RParen)?;
                    Some((a.max(b), a.min(b)))
                } else {
                    None
                };
                self.expect_tok(&TokKind::Le)?;
                let value = self.parse_expr(0)?;
                self.expect_tok(&TokKind::Semi)?;
                module.assigns.push(ContAssign {
                    target,
                    target_slice,
                    value,
                });
            }
        }
        let _ = self.eat_kw("architecture");
        if !self.eat_tok(&TokKind::Semi) {
            let _ = self.expect_ident()?;
            self.expect_tok(&TokKind::Semi)?;
        }
        Ok(())
    }

    fn parse_process(&mut self, module: &mut ModuleDecl) -> Result<Process, VhdlError> {
        self.expect_kw("process")?;
        if self.eat_tok(&TokKind::LParen) {
            while !self.eat_tok(&TokKind::RParen) {
                if self.peek().kind == TokKind::Eof {
                    return Err(self.err("unclosed process sensitivity list".to_string()));
                }
                self.bump();
            }
        }
        self.expect_kw("begin")?;
        let mut kind = ProcessKind::Comb;
        let mut body = Vec::new();
        while !self.eat_kw("end") {
            if self.peek().kind == TokKind::Eof {
                return Err(self.err("unclosed 'process' block".to_string()));
            }
            let stmt = self.parse_stmt(0, module, &mut kind)?;
            body.push(stmt);
        }
        self.expect_kw("process")?;
        self.expect_tok(&TokKind::Semi)?;
        Ok(Process {
            label: None,
            kind,
            body,
        })
    }

    fn parse_stmt(
        &mut self,
        depth: usize,
        module: &mut ModuleDecl,
        kind: &mut ProcessKind,
    ) -> Result<Stmt, VhdlError> {
        if depth > MAX_AST_DEPTH {
            return Err(VhdlError::Ir(IrError::AstDepthExceeded));
        }
        if self.eat_kw("if") {
            // Detect `rising_edge(clk)` / `falling_edge(clk)` to bind clock domain.
            if self.is_kw("rising_edge") || self.is_kw("falling_edge") {
                let edge_kw = self.expect_ident()?;
                self.expect_tok(&TokKind::LParen)?;
                let clk = self.expect_ident()?;
                self.expect_tok(&TokKind::RParen)?;
                let edge = if edge_kw == "rising_edge" {
                    ClockEdge::PosEdge
                } else {
                    ClockEdge::NegEdge
                };
                let cd_id = module.add_clock_domain(clk.clone(), edge, None)?;
                *kind = ProcessKind::Seq {
                    clock_domain_id: cd_id,
                };
                self.expect_kw("then")?;
                let mut then_body = Vec::new();
                while !self.is_kw("elsif") && !self.is_kw("else") && !self.is_kw("end") {
                    if self.peek().kind == TokKind::Eof {
                        return Err(self.err("unclosed 'if' statement".to_string()));
                    }
                    then_body.push(self.parse_stmt(depth + 1, module, kind)?);
                }
                let else_body = self.parse_if_tail(depth, module, kind)?;
                return Ok(Stmt::If {
                    cond: Expr::Ident(clk),
                    then_body,
                    else_body,
                });
            }
            let cond = self.parse_expr(0)?;
            self.expect_kw("then")?;
            let mut then_body = Vec::new();
            while !self.is_kw("elsif") && !self.is_kw("else") && !self.is_kw("end") {
                if self.peek().kind == TokKind::Eof {
                    return Err(self.err("unclosed 'if' statement".to_string()));
                }
                then_body.push(self.parse_stmt(depth + 1, module, kind)?);
            }
            let else_body = self.parse_if_tail(depth, module, kind)?;
            Ok(Stmt::If {
                cond,
                then_body,
                else_body,
            })
        } else if self.eat_kw("case") {
            let scrutinee = self.parse_expr(0)?;
            self.expect_kw("is")?;
            let mut arms = Vec::new();
            let mut default_body = Vec::new();
            while self.eat_kw("when") {
                if self.eat_kw("others") {
                    self.expect_tok(&TokKind::FatArrow)?;
                    while !self.is_kw("when") && !self.is_kw("end") {
                        if self.peek().kind == TokKind::Eof {
                            return Err(self.err("unclosed 'case' statement".to_string()));
                        }
                        default_body.push(self.parse_stmt(depth + 1, module, kind)?);
                    }
                } else {
                    let pat = self.parse_expr(0)?;
                    self.expect_tok(&TokKind::FatArrow)?;
                    let mut arm_body = Vec::new();
                    while !self.is_kw("when") && !self.is_kw("end") {
                        if self.peek().kind == TokKind::Eof {
                            return Err(self.err("unclosed 'case' statement".to_string()));
                        }
                        arm_body.push(self.parse_stmt(depth + 1, module, kind)?);
                    }
                    arms.push(CaseArm {
                        patterns: alloc::vec![pat],
                        body: arm_body,
                    });
                }
            }
            self.expect_kw("end")?;
            self.expect_kw("case")?;
            self.expect_tok(&TokKind::Semi)?;
            Ok(Stmt::Case {
                scrutinee,
                arms,
                default_body,
            })
        } else {
            let target = self.expect_ident()?;
            self.expect_tok(&TokKind::Le)?;
            let value = self.parse_expr(0)?;
            self.expect_tok(&TokKind::Semi)?;
            Ok(Stmt::Assign {
                target,
                target_slice: None,
                value,
                non_blocking: matches!(kind, ProcessKind::Seq { .. }),
            })
        }
    }

    fn parse_if_tail(
        &mut self,
        depth: usize,
        module: &mut ModuleDecl,
        kind: &mut ProcessKind,
    ) -> Result<Vec<Stmt>, VhdlError> {
        if self.eat_kw("elsif") {
            let cond = if self.is_kw("rising_edge") || self.is_kw("falling_edge") {
                let edge_kw = self.expect_ident()?;
                self.expect_tok(&TokKind::LParen)?;
                let clk = self.expect_ident()?;
                self.expect_tok(&TokKind::RParen)?;
                let edge = if edge_kw == "rising_edge" {
                    ClockEdge::PosEdge
                } else {
                    ClockEdge::NegEdge
                };
                let cd_id = module.add_clock_domain(clk.clone(), edge, None)?;
                *kind = ProcessKind::Seq {
                    clock_domain_id: cd_id,
                };
                Expr::Ident(clk)
            } else {
                self.parse_expr(0)?
            };
            self.expect_kw("then")?;
            let mut then_body = Vec::new();
            while !self.is_kw("elsif") && !self.is_kw("else") && !self.is_kw("end") {
                if self.peek().kind == TokKind::Eof {
                    return Err(self.err("unclosed 'elsif' branch".to_string()));
                }
                then_body.push(self.parse_stmt(depth + 1, module, kind)?);
            }
            let else_body = self.parse_if_tail(depth + 1, module, kind)?;
            Ok(alloc::vec![Stmt::If {
                cond,
                then_body,
                else_body,
            }])
        } else if self.eat_kw("else") {
            let mut else_body = Vec::new();
            while !self.is_kw("end") {
                if self.peek().kind == TokKind::Eof {
                    return Err(self.err("unclosed 'else' branch".to_string()));
                }
                else_body.push(self.parse_stmt(depth + 1, module, kind)?);
            }
            self.expect_kw("end")?;
            self.expect_kw("if")?;
            self.expect_tok(&TokKind::Semi)?;
            Ok(else_body)
        } else {
            self.expect_kw("end")?;
            self.expect_kw("if")?;
            self.expect_tok(&TokKind::Semi)?;
            Ok(Vec::new())
        }
    }

    fn parse_expr(&mut self, depth: usize) -> Result<Expr, VhdlError> {
        self.parse_logical(depth)
    }

    fn parse_logical(&mut self, depth: usize) -> Result<Expr, VhdlError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(VhdlError::Ir(IrError::ExprDepthExceeded));
        }
        let mut lhs = self.parse_rel(depth + 1)?;
        loop {
            let op = match &self.peek().kind {
                TokKind::Ident(s) if s == "and" => Some(BinOp::BitAnd),
                TokKind::Ident(s) if s == "or" => Some(BinOp::BitOr),
                TokKind::Ident(s) if s == "xor" => Some(BinOp::BitXor),
                TokKind::Ident(s) if s == "xnor" => Some(BinOp::BitXnor),
                _ => None,
            };
            let Some(op) = op else { break };
            self.bump();
            let rhs = self.parse_rel(depth + 1)?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_rel(&mut self, depth: usize) -> Result<Expr, VhdlError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(VhdlError::Ir(IrError::ExprDepthExceeded));
        }
        let mut lhs = self.parse_add(depth + 1)?;
        loop {
            let op = match self.peek().kind {
                TokKind::Eq => Some(BinOp::Eq),
                TokKind::NotEq => Some(BinOp::Neq),
                TokKind::Lt => Some(BinOp::Lt),
                TokKind::Le => Some(BinOp::Le),
                TokKind::Gt => Some(BinOp::Gt),
                TokKind::Ge => Some(BinOp::Ge),
                _ => None,
            };
            let Some(op) = op else { break };
            self.bump();
            let rhs = self.parse_add(depth + 1)?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_add(&mut self, depth: usize) -> Result<Expr, VhdlError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(VhdlError::Ir(IrError::ExprDepthExceeded));
        }
        let mut lhs = self.parse_mul(depth + 1)?;
        loop {
            if self.eat_tok(&TokKind::Amp) {
                let rhs = self.parse_mul(depth + 1)?;
                lhs = Expr::Concat(alloc::vec![lhs, rhs]);
                continue;
            }
            let op = match self.peek().kind {
                TokKind::Plus => Some(BinOp::Add),
                TokKind::Minus => Some(BinOp::Sub),
                _ => None,
            };
            let Some(op) = op else { break };
            self.bump();
            let rhs = self.parse_mul(depth + 1)?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self, depth: usize) -> Result<Expr, VhdlError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(VhdlError::Ir(IrError::ExprDepthExceeded));
        }
        let mut lhs = self.parse_unary(depth + 1)?;
        while self.eat_tok(&TokKind::Star) {
            let rhs = self.parse_unary(depth + 1)?;
            lhs = Expr::Binary {
                op: BinOp::Mul,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<Expr, VhdlError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(VhdlError::Ir(IrError::ExprDepthExceeded));
        }
        if self.eat_kw("not") {
            let operand = self.parse_unary(depth + 1)?;
            return Ok(Expr::Unary {
                op: UnOp::LogNot,
                operand: Box::new(operand),
            });
        }
        if self.eat_tok(&TokKind::Minus) {
            let operand = self.parse_unary(depth + 1)?;
            return Ok(Expr::Unary {
                op: UnOp::Neg,
                operand: Box::new(operand),
            });
        }
        self.parse_primary(depth + 1)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Expr, VhdlError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(VhdlError::Ir(IrError::ExprDepthExceeded));
        }
        match self.bump().kind {
            TokKind::Literal(lit) => Ok(Expr::Literal(lit)),
            TokKind::Ident(name) => Ok(Expr::Ident(name)),
            TokKind::LParen => {
                let inner = self.parse_expr(depth + 1)?;
                self.expect_tok(&TokKind::RParen)?;
                Ok(inner)
            }
            _ => Err(self.err("expected VHDL expression primary".to_string())),
        }
    }
}

/// Parses and elaborates VHDL (`1993-2019`) source text into a validated
/// [`Design`] in `elysian-eda-ir`.
pub fn parse_vhdl(src: &str) -> Result<Design, VhdlError> {
    let tokens = lex_vhdl(src)?;
    let mut parser = Parser::new(tokens);
    parser.parse_design()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn parses_vhdl_entity_architecture_with_rising_edge_process() {
        let src = r#"
        -- Clean-room VHDL synchronous register
        library ieee;
        use ieee.std_logic_1164.all;

        entity reg8 is
          port (
            clk : in  std_logic;
            rst : in  std_logic;
            d   : in  std_logic_vector(7 downto 0);
            q   : out std_logic_vector(7 downto 0)
          );
        end entity reg8;

        architecture rtl of reg8 is
          signal q_int : std_logic_vector(7 downto 0);
        begin
          q <= q_int;
          process (clk, rst)
          begin
            if rising_edge(clk) then
              if rst = '1' then
                q_int <= x"00";
              else
                q_int <= d;
              end if;
            end if;
          end process;
        end architecture rtl;
        "#;
        let design = parse_vhdl(src).unwrap();
        assert_eq!(design.modules.len(), 1);
        assert_eq!(design.modules[0].ports[2].ty.width, 8);
        assert_eq!(design.modules[0].clock_domains.len(), 1);
        let ir = design.format_canonical();
        assert!(ir.contains("module reg8 (lang=vhdl)"));
        assert!(ir.contains("clkdom 0 posedge clk;"));
        assert!(ir.contains("proc seq(cd=0)"));
    }

    #[test]
    fn rejects_unclosed_string_and_depth_bomb() {
        assert!(
            parse_vhdl("entity e is end entity; architecture a of e is begin y <= \"10; end;")
                .is_err()
        );
        let mut bomb = "entity e is port (a : in std_logic; y : out std_logic); end entity; architecture r of e is begin y <= ".to_string();
        for _ in 0..80 {
            bomb.push('(');
        }
        bomb.push('a');
        for _ in 0..80 {
            bomb.push(')');
        }
        bomb.push_str("; end architecture;");
        assert!(parse_vhdl(&bomb).is_err());
    }
}
