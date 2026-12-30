//! Unified typed RTLIR types, structural validator, deterministic canonical
//! printer, and lock-free session budget gate.

use crate::diag::SourceLang;
use crate::limits::{
    MAX_AST_DEPTH, MAX_BITVECTOR_WIDTH, MAX_CLOCK_DOMAINS, MAX_EXPR_DEPTH, MAX_EXPR_NODES,
    MAX_IDENT_LEN, MAX_MODULES, MAX_PORTS_PER_MODULE, MAX_PROCESSES_PER_MODULE,
    MAX_SIGNALS_PER_MODULE, MAX_STMTS_PER_PROCESS, check_bitvector_width, check_slice_bounds,
};
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Validation error returned by [`Design::validate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IrError {
    /// Module count exceeded [`MAX_MODULES`].
    TooManyModules,
    /// Duplicate module name in design.
    DuplicateModule(String),
    /// Identifier empty or exceeded [`MAX_IDENT_LEN`].
    InvalidIdent(String),
    /// Port count exceeded [`MAX_PORTS_PER_MODULE`].
    TooManyPorts(String),
    /// Duplicate port name within module.
    DuplicatePort(String),
    /// Signal count exceeded [`MAX_SIGNALS_PER_MODULE`].
    TooManySignals(String),
    /// Duplicate signal name within module.
    DuplicateSignal(String),
    /// Clock domain count exceeded [`MAX_CLOCK_DOMAINS`].
    TooManyClockDomains(String),
    /// Process count exceeded [`MAX_PROCESSES_PER_MODULE`].
    TooManyProcesses(String),
    /// Statement count exceeded [`MAX_STMTS_PER_PROCESS`].
    TooManyStmts(String),
    /// Expression node count exceeded [`MAX_EXPR_NODES`].
    TooManyExprNodes(String),
    /// Statement nesting exceeded [`MAX_AST_DEPTH`].
    AstDepthExceeded,
    /// Expression recursion exceeded [`MAX_EXPR_DEPTH`].
    ExprDepthExceeded,
    /// Bitvector width outside `1..=MAX_BITVECTOR_WIDTH`.
    InvalidBitWidth(u32),
    /// Slice bounds invalid (`msb < lsb` or out of limit).
    InvalidSlice(u32, u32),
    /// Sequential process referenced unknown clock domain ID.
    UnknownClockDomain(u32),
    /// Concurrent session gate poisoned or module budget exhausted.
    SessionBudgetExhausted,
}

/// Bitvector signedness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signedness {
    /// Unsigned bitvector (default for `logic`/`std_logic_vector`).
    Unsigned,
    /// Two's-complement signed bitvector.
    Signed,
}

/// Typed RTL bitvector descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitType {
    /// Bit width (`1..=MAX_BITVECTOR_WIDTH`).
    pub width: u32,
    /// Signedness interpretation.
    pub signedness: Signedness,
}

impl BitType {
    /// Creates an unsigned 1-bit scalar type.
    #[must_use]
    pub const fn bit() -> Self {
        Self {
            width: 1,
            signedness: Signedness::Unsigned,
        }
    }

    /// Creates a validated bitvector type.
    pub const fn vector(width: u32, signedness: Signedness) -> Result<Self, IrError> {
        if !check_bitvector_width(width) {
            return Err(IrError::InvalidBitWidth(width));
        }
        Ok(Self { width, signedness })
    }
}

/// Module / entity port direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortDir {
    /// Input port.
    Input,
    /// Output port.
    Output,
    /// Bidirectional port.
    InOut,
}

impl PortDir {
    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Output => "output",
            Self::InOut => "inout",
        }
    }
}

/// Module / entity port declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortDecl {
    /// Port identifier.
    pub name: String,
    /// Port direction.
    pub dir: PortDir,
    /// Typed bitvector width and signedness.
    pub ty: BitType,
}

/// Internal signal / wire / reg declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalDecl {
    /// Signal identifier.
    pub name: String,
    /// Typed bitvector width and signedness.
    pub ty: BitType,
    /// Optional constant reset/initial literal.
    pub init: Option<BitLiteral>,
}

/// Active clock or reset edge polarity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockEdge {
    /// Rising edge (`posedge` / `rising_edge`).
    PosEdge,
    /// Falling edge (`negedge` / `falling_edge`).
    NegEdge,
}

impl ClockEdge {
    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PosEdge => "posedge",
            Self::NegEdge => "negedge",
        }
    }
}

/// Named clock domain attached to sequential processes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockDomain {
    /// Stable module-local clock domain ID.
    pub id: u32,
    /// Clock signal name.
    pub clock: String,
    /// Active clock edge polarity.
    pub edge: ClockEdge,
    /// Optional asynchronous reset `(signal_name, edge)`.
    pub async_reset: Option<(String, ClockEdge)>,
}

/// 4-state (`0/1/X/Z`) bitvector literal up to 128 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitLiteral {
    /// Declared bit width (`1..=128` for inline value; metadata may carry wider).
    pub width: u32,
    /// Logic value bits (`1` bits where known).
    pub value: u128,
    /// Mask of unknown (`X`/`Z`) bit positions.
    pub unknown_mask: u128,
}

impl BitLiteral {
    /// Constructs a known unsigned constant literal masked to `width` bits (up to 128).
    #[must_use]
    pub const fn new_known(width: u32, value: u128) -> Self {
        let mask = if width >= 128 {
            u128::MAX
        } else if width == 0 {
            0
        } else {
            (1u128 << width) - 1
        };
        Self {
            width,
            value: value & mask,
            unknown_mask: 0,
        }
    }
}

/// Unary expression operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnOp {
    /// Logical negation (`!` / `not`).
    LogNot,
    /// Bitwise negation (`~`).
    BitNot,
    /// Arithmetic negation (`-`).
    Neg,
    /// Reduction AND (`&x`).
    RedAnd,
    /// Reduction OR (`|x`).
    RedOr,
    /// Reduction XOR (`^x`).
    RedXor,
}

impl UnOp {
    /// Canonical operator token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LogNot => "!",
            Self::BitNot => "~",
            Self::Neg => "-",
            Self::RedAnd => "&",
            Self::RedOr => "|",
            Self::RedXor => "^",
        }
    }
}

/// Binary expression operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    /// Addition (`+`).
    Add,
    /// Subtraction (`-`).
    Sub,
    /// Multiplication (`*`).
    Mul,
    /// Bitwise AND (`&` / `and`).
    BitAnd,
    /// Bitwise OR (`|` / `or`).
    BitOr,
    /// Bitwise XOR (`^` / `xor`).
    BitXor,
    /// Bitwise XNOR (`~^` / `xnor`).
    BitXnor,
    /// Logical AND (`&&`).
    LogAnd,
    /// Logical OR (`||`).
    LogOr,
    /// Equality (`==` / `=`).
    Eq,
    /// Inequality (`!=` / `/=`).
    Neq,
    /// Less than (`<`).
    Lt,
    /// Less than or equal (`<=`).
    Le,
    /// Greater than (`>`).
    Gt,
    /// Greater than or equal (`>=`).
    Ge,
    /// Logical shift left (`<<`).
    Shl,
    /// Logical shift right (`>>`).
    Shr,
}

impl BinOp {
    /// Canonical operator token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::BitAnd => "&",
            Self::BitOr => "|",
            Self::BitXor => "^",
            Self::BitXnor => "~^",
            Self::LogAnd => "&&",
            Self::LogOr => "||",
            Self::Eq => "==",
            Self::Neq => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Shl => "<<",
            Self::Shr => ">>",
        }
    }
}

/// Typed RTL expression tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// Constant 4-state literal.
    Literal(BitLiteral),
    /// Signal or port reference.
    Ident(String),
    /// Unary operation.
    Unary {
        /// Operator.
        op: UnOp,
        /// Operand expression.
        operand: alloc::boxed::Box<Expr>,
    },
    /// Binary operation.
    Binary {
        /// Operator.
        op: BinOp,
        /// Left-hand operand.
        lhs: alloc::boxed::Box<Expr>,
        /// Right-hand operand.
        rhs: alloc::boxed::Box<Expr>,
    },
    /// Ternary conditional mux (`cond ? when_true : when_false`).
    Mux {
        /// Select expression.
        cond: alloc::boxed::Box<Expr>,
        /// Value when `cond` is true.
        when_true: alloc::boxed::Box<Expr>,
        /// Value when `cond` is false.
        when_false: alloc::boxed::Box<Expr>,
    },
    /// Bitvector concatenation (`{a, b, ...}`).
    Concat(Vec<Expr>),
    /// Inclusive bit slice (`base[msb:lsb]`).
    Slice {
        /// Base expression.
        base: alloc::boxed::Box<Expr>,
        /// Most significant bit index.
        msb: u32,
        /// Least significant bit index.
        lsb: u32,
    },
}

/// One `case` match arm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseArm {
    /// Match pattern expressions.
    pub patterns: Vec<Expr>,
    /// Statements executed when matched.
    pub body: Vec<Stmt>,
}

/// RTL procedural statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt {
    /// Signal/variable assignment (`=` blocking or `<=` non-blocking).
    Assign {
        /// Destination identifier (may include slice in target syntax).
        target: String,
        /// Optional target slice `[msb:lsb]`.
        target_slice: Option<(u32, u32)>,
        /// Right-hand side expression.
        value: Expr,
        /// `true` for sequential non-blocking (`<=`) assignment.
        non_blocking: bool,
    },
    /// Conditional branch.
    If {
        /// Branch predicate.
        cond: Expr,
        /// Statements when predicate holds.
        then_body: Vec<Stmt>,
        /// Statements when predicate is false.
        else_body: Vec<Stmt>,
    },
    /// Multi-way case statement.
    Case {
        /// Scrutinee expression.
        scrutinee: Expr,
        /// Explicit match arms.
        arms: Vec<CaseArm>,
        /// Optional `default` / `when others` branch.
        default_body: Vec<Stmt>,
    },
}

/// Process sensitivity category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessKind {
    /// Combinational (`always_comb` / `always @(*)` / combinational VHDL `process`).
    Comb,
    /// Sequential clocked process bound to a [`ClockDomain`] ID.
    Seq {
        /// Module-local clock domain ID.
        clock_domain_id: u32,
    },
}

/// Procedural block (`always_*` or VHDL `process`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Process {
    /// Optional label.
    pub label: Option<String>,
    /// Combinational or sequential kind.
    pub kind: ProcessKind,
    /// Ordered body statements.
    pub body: Vec<Stmt>,
}

/// Continuous concurrent assignment (`assign lhs = rhs;` or VHDL `lhs <= rhs;`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContAssign {
    /// Destination identifier.
    pub target: String,
    /// Optional target slice `[msb:lsb]`.
    pub target_slice: Option<(u32, u32)>,
    /// Source expression.
    pub value: Expr,
}

/// Unified RTL module / VHDL entity+architecture declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleDecl {
    /// Module or entity name.
    pub name: String,
    /// Origin language.
    pub source_lang: SourceLang,
    /// Declared ports.
    pub ports: Vec<PortDecl>,
    /// Declared internal signals.
    pub signals: Vec<SignalDecl>,
    /// Clock domains referenced by sequential processes.
    pub clock_domains: Vec<ClockDomain>,
    /// Continuous concurrent assignments.
    pub assigns: Vec<ContAssign>,
    /// Procedural blocks.
    pub processes: Vec<Process>,
}

impl ModuleDecl {
    /// Allocates and registers a clock domain, returning its module-local ID.
    pub fn add_clock_domain(
        &mut self,
        clock: String,
        edge: ClockEdge,
        async_reset: Option<(String, ClockEdge)>,
    ) -> Result<u32, IrError> {
        for existing in &self.clock_domains {
            if existing.clock == clock
                && existing.edge == edge
                && existing.async_reset == async_reset
            {
                return Ok(existing.id);
            }
        }
        if self.clock_domains.len() >= MAX_CLOCK_DOMAINS {
            return Err(IrError::TooManyClockDomains(self.name.clone()));
        }
        let id = self.clock_domains.len() as u32;
        self.clock_domains.push(ClockDomain {
            id,
            clock,
            edge,
            async_reset,
        });
        Ok(id)
    }
}

/// Complete elaborated RTLIR design unit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Design {
    /// Declared modules / entities in deterministic source order.
    pub modules: Vec<ModuleDecl>,
}

impl Design {
    /// Validates all structural invariants and DoS bounds across every module.
    pub fn validate(&self) -> Result<(), IrError> {
        if self.modules.len() > MAX_MODULES {
            return Err(IrError::TooManyModules);
        }
        let mut seen_mods = BTreeSet::new();
        for m in &self.modules {
            validate_ident(&m.name)?;
            if !seen_mods.insert(m.name.as_str()) {
                return Err(IrError::DuplicateModule(m.name.clone()));
            }
            if m.ports.len() > MAX_PORTS_PER_MODULE {
                return Err(IrError::TooManyPorts(m.name.clone()));
            }
            if m.signals.len() > MAX_SIGNALS_PER_MODULE {
                return Err(IrError::TooManySignals(m.name.clone()));
            }
            if m.clock_domains.len() > MAX_CLOCK_DOMAINS {
                return Err(IrError::TooManyClockDomains(m.name.clone()));
            }
            if m.processes.len() > MAX_PROCESSES_PER_MODULE {
                return Err(IrError::TooManyProcesses(m.name.clone()));
            }

            let mut seen_ports = BTreeSet::new();
            for p in &m.ports {
                validate_ident(&p.name)?;
                if !check_bitvector_width(p.ty.width) {
                    return Err(IrError::InvalidBitWidth(p.ty.width));
                }
                if !seen_ports.insert(p.name.as_str()) {
                    return Err(IrError::DuplicatePort(p.name.clone()));
                }
            }

            let mut seen_sigs = BTreeSet::new();
            for s in &m.signals {
                validate_ident(&s.name)?;
                if !check_bitvector_width(s.ty.width) {
                    return Err(IrError::InvalidBitWidth(s.ty.width));
                }
                if !seen_sigs.insert(s.name.as_str()) {
                    return Err(IrError::DuplicateSignal(s.name.clone()));
                }
            }

            let valid_cd_ids: BTreeSet<u32> = m.clock_domains.iter().map(|c| c.id).collect();
            let mut expr_nodes = 0usize;

            for a in &m.assigns {
                validate_ident(&a.target)?;
                if let Some((msb, lsb)) = a.target_slice
                    && !check_slice_bounds(msb, lsb)
                {
                    return Err(IrError::InvalidSlice(msb, lsb));
                }
                validate_expr(&a.value, 0, &mut expr_nodes, &m.name)?;
            }

            for proc in &m.processes {
                if let ProcessKind::Seq { clock_domain_id } = proc.kind
                    && !valid_cd_ids.contains(&clock_domain_id)
                {
                    return Err(IrError::UnknownClockDomain(clock_domain_id));
                }
                let mut stmt_count = 0usize;
                for st in &proc.body {
                    validate_stmt(st, 0, &mut stmt_count, &mut expr_nodes, &m.name)?;
                }
            }
        }
        Ok(())
    }

    /// Emits a deterministic canonical text representation for golden tests and round-trips.
    #[must_use]
    pub fn format_canonical(&self) -> String {
        let mut out = String::new();
        for m in &self.modules {
            let _ = writeln!(
                out,
                "module {} (lang={}) {{",
                m.name,
                m.source_lang.as_str()
            );
            for p in &m.ports {
                let sign = match p.ty.signedness {
                    Signedness::Unsigned => "u",
                    Signedness::Signed => "s",
                };
                let _ = writeln!(
                    out,
                    "  port {} {}: {}{};",
                    p.dir.as_str(),
                    p.name,
                    sign,
                    p.ty.width
                );
            }
            for s in &m.signals {
                let sign = match s.ty.signedness {
                    Signedness::Unsigned => "u",
                    Signedness::Signed => "s",
                };
                let _ = writeln!(out, "  signal {}: {}{};", s.name, sign, s.ty.width);
            }
            for cd in &m.clock_domains {
                match &cd.async_reset {
                    Some((r, re)) => {
                        let _ = writeln!(
                            out,
                            "  clkdom {} {} {} rst {} {};",
                            cd.id,
                            cd.edge.as_str(),
                            cd.clock,
                            re.as_str(),
                            r
                        );
                    }
                    None => {
                        let _ =
                            writeln!(out, "  clkdom {} {} {};", cd.id, cd.edge.as_str(), cd.clock);
                    }
                }
            }
            for a in &m.assigns {
                out.push_str("  assign ");
                out.push_str(&a.target);
                if let Some((msb, lsb)) = a.target_slice {
                    let _ = write!(out, "[{msb}:{lsb}]");
                }
                out.push_str(" = ");
                fmt_expr(&mut out, &a.value);
                out.push_str(";\n");
            }
            for proc in &m.processes {
                match proc.kind {
                    ProcessKind::Comb => out.push_str("  proc comb {\n"),
                    ProcessKind::Seq { clock_domain_id } => {
                        let _ = writeln!(out, "  proc seq(cd={clock_domain_id}) {{");
                    }
                }
                for st in &proc.body {
                    fmt_stmt(&mut out, st, 4);
                }
                out.push_str("  }\n");
            }
            out.push_str("}\n");
        }
        out
    }
}

fn validate_ident(name: &str) -> Result<(), IrError> {
    if name.is_empty() || name.len() > MAX_IDENT_LEN {
        return Err(IrError::InvalidIdent(name.to_string()));
    }
    Ok(())
}

fn validate_expr(
    expr: &Expr,
    depth: usize,
    nodes: &mut usize,
    mod_name: &str,
) -> Result<(), IrError> {
    if depth > MAX_EXPR_DEPTH {
        return Err(IrError::ExprDepthExceeded);
    }
    *nodes = nodes.saturating_add(1);
    if *nodes > MAX_EXPR_NODES {
        return Err(IrError::TooManyExprNodes(mod_name.to_string()));
    }
    match expr {
        Expr::Literal(lit) => {
            if !check_bitvector_width(lit.width) {
                return Err(IrError::InvalidBitWidth(lit.width));
            }
        }
        Expr::Ident(name) => validate_ident(name)?,
        Expr::Unary { operand, .. } => validate_expr(operand, depth + 1, nodes, mod_name)?,
        Expr::Binary { lhs, rhs, .. } => {
            validate_expr(lhs, depth + 1, nodes, mod_name)?;
            validate_expr(rhs, depth + 1, nodes, mod_name)?;
        }
        Expr::Mux {
            cond,
            when_true,
            when_false,
        } => {
            validate_expr(cond, depth + 1, nodes, mod_name)?;
            validate_expr(when_true, depth + 1, nodes, mod_name)?;
            validate_expr(when_false, depth + 1, nodes, mod_name)?;
        }
        Expr::Concat(items) => {
            for it in items {
                validate_expr(it, depth + 1, nodes, mod_name)?;
            }
        }
        Expr::Slice { base, msb, lsb } => {
            if !check_slice_bounds(*msb, *lsb) {
                return Err(IrError::InvalidSlice(*msb, *lsb));
            }
            validate_expr(base, depth + 1, nodes, mod_name)?;
        }
    }
    Ok(())
}

fn validate_stmt(
    stmt: &Stmt,
    depth: usize,
    stmts: &mut usize,
    expr_nodes: &mut usize,
    mod_name: &str,
) -> Result<(), IrError> {
    if depth > MAX_AST_DEPTH {
        return Err(IrError::AstDepthExceeded);
    }
    *stmts = stmts.saturating_add(1);
    if *stmts > MAX_STMTS_PER_PROCESS {
        return Err(IrError::TooManyStmts(mod_name.to_string()));
    }
    match stmt {
        Stmt::Assign {
            target,
            target_slice,
            value,
            ..
        } => {
            validate_ident(target)?;
            if let Some((msb, lsb)) = target_slice
                && !check_slice_bounds(*msb, *lsb)
            {
                return Err(IrError::InvalidSlice(*msb, *lsb));
            }
            validate_expr(value, 0, expr_nodes, mod_name)?;
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
        } => {
            validate_expr(cond, 0, expr_nodes, mod_name)?;
            for s in then_body {
                validate_stmt(s, depth + 1, stmts, expr_nodes, mod_name)?;
            }
            for s in else_body {
                validate_stmt(s, depth + 1, stmts, expr_nodes, mod_name)?;
            }
        }
        Stmt::Case {
            scrutinee,
            arms,
            default_body,
        } => {
            validate_expr(scrutinee, 0, expr_nodes, mod_name)?;
            for arm in arms {
                for pat in &arm.patterns {
                    validate_expr(pat, 0, expr_nodes, mod_name)?;
                }
                for s in &arm.body {
                    validate_stmt(s, depth + 1, stmts, expr_nodes, mod_name)?;
                }
            }
            for s in default_body {
                validate_stmt(s, depth + 1, stmts, expr_nodes, mod_name)?;
            }
        }
    }
    Ok(())
}

fn fmt_expr(out: &mut String, expr: &Expr) {
    match expr {
        Expr::Literal(lit) => {
            if lit.unknown_mask == 0 {
                let _ = write!(out, "{}'d{}", lit.width, lit.value);
            } else {
                let _ = write!(
                    out,
                    "{}'x({:#x}/{:#x})",
                    lit.width, lit.value, lit.unknown_mask
                );
            }
        }
        Expr::Ident(s) => out.push_str(s),
        Expr::Unary { op, operand } => {
            out.push('(');
            out.push_str(op.as_str());
            fmt_expr(out, operand);
            out.push(')');
        }
        Expr::Binary { op, lhs, rhs } => {
            out.push('(');
            fmt_expr(out, lhs);
            out.push(' ');
            out.push_str(op.as_str());
            out.push(' ');
            fmt_expr(out, rhs);
            out.push(')');
        }
        Expr::Mux {
            cond,
            when_true,
            when_false,
        } => {
            out.push('(');
            fmt_expr(out, cond);
            out.push_str(" ? ");
            fmt_expr(out, when_true);
            out.push_str(" : ");
            fmt_expr(out, when_false);
            out.push(')');
        }
        Expr::Concat(items) => {
            out.push('{');
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                fmt_expr(out, it);
            }
            out.push('}');
        }
        Expr::Slice { base, msb, lsb } => {
            fmt_expr(out, base);
            let _ = write!(out, "[{msb}:{lsb}]");
        }
    }
}

fn fmt_stmt(out: &mut String, stmt: &Stmt, indent: usize) {
    let pad = format!("{:indent$}", "", indent = indent);
    match stmt {
        Stmt::Assign {
            target,
            target_slice,
            value,
            non_blocking,
        } => {
            out.push_str(&pad);
            out.push_str(target);
            if let Some((msb, lsb)) = target_slice {
                let _ = write!(out, "[{msb}:{lsb}]");
            }
            out.push_str(if *non_blocking { " <= " } else { " = " });
            fmt_expr(out, value);
            out.push_str(";\n");
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
        } => {
            out.push_str(&pad);
            out.push_str("if ");
            fmt_expr(out, cond);
            out.push_str(" {\n");
            for s in then_body {
                fmt_stmt(out, s, indent + 2);
            }
            if !else_body.is_empty() {
                out.push_str(&pad);
                out.push_str("} else {\n");
                for s in else_body {
                    fmt_stmt(out, s, indent + 2);
                }
            }
            out.push_str(&pad);
            out.push_str("}\n");
        }
        Stmt::Case {
            scrutinee,
            arms,
            default_body,
        } => {
            out.push_str(&pad);
            out.push_str("case ");
            fmt_expr(out, scrutinee);
            out.push_str(" {\n");
            for arm in arms {
                out.push_str(&pad);
                out.push_str("  when ");
                for (i, pat) in arm.patterns.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    fmt_expr(out, pat);
                }
                out.push_str(" {\n");
                for s in &arm.body {
                    fmt_stmt(out, s, indent + 4);
                }
                out.push_str(&pad);
                out.push_str("  }\n");
            }
            if !default_body.is_empty() {
                out.push_str(&pad);
                out.push_str("  default {\n");
                for s in default_body {
                    fmt_stmt(out, s, indent + 4);
                }
                out.push_str(&pad);
                out.push_str("  }\n");
            }
            out.push_str(&pad);
            out.push_str("}\n");
        }
    }
}

/// Absorbing poison bit in [`AtomicIrSessionGate`].
pub const IR_GATE_POISON_BIT: u64 = 1u64 << 63;

/// Lock-free single-word module-ID budget gate for concurrent frontend elaboration.
///
/// Low 32 bits store allocated module count; bit 63 is an absorbing poison bit set
/// on any DoS or validation fault so no further allocations proceed.
pub struct AtomicIrSessionGate {
    word: AtomicU64,
    max_modules: u32,
}

impl AtomicIrSessionGate {
    /// Creates a new gate enforcing `max_modules` (clamped to [`MAX_MODULES`]).
    #[must_use]
    pub fn new(max_modules: u32) -> Self {
        let cap = if max_modules as usize > MAX_MODULES {
            MAX_MODULES as u32
        } else {
            max_modules
        };
        Self {
            word: AtomicU64::new(0),
            max_modules: cap,
        }
    }

    /// Reads the raw packed gate word with `Acquire` ordering.
    #[must_use]
    pub fn load(&self) -> u64 {
        self.word.load(Ordering::Acquire)
    }

    /// Atomically reserves the next module ID if not poisoned and strictly below `max_modules`.
    pub fn try_alloc_module_id(&self) -> Result<u32, IrError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & IR_GATE_POISON_BIT) != 0 {
                return Err(IrError::SessionBudgetExhausted);
            }
            let used = cur as u32;
            if used >= self.max_modules {
                return Err(IrError::SessionBudgetExhausted);
            }
            let next = (used + 1) as u64;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(used),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Permanently poisons the gate (absorbing fault).
    pub fn poison(&self) {
        self.word.fetch_or(IR_GATE_POISON_BIT, Ordering::AcqRel);
    }
}

/// Ensures `MAX_BITVECTOR_WIDTH` stays consistent with `check_bitvector_width`.
#[must_use]
pub const fn max_width_constant() -> u32 {
    MAX_BITVECTOR_WIDTH
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::diag::{Diagnostic, DiagnosticSink, Span};
    use crate::limits::{MAX_DIAGNOSTICS, vector_width_from_bounds};

    #[test]
    fn validates_canonical_design_and_rejects_duplicates_and_bad_slices() {
        let mut m = ModuleDecl {
            name: "adder".to_string(),
            source_lang: SourceLang::SystemVerilog,
            ports: alloc::vec![
                PortDecl {
                    name: "a".to_string(),
                    dir: PortDir::Input,
                    ty: BitType::vector(8, Signedness::Unsigned).unwrap(),
                },
                PortDecl {
                    name: "y".to_string(),
                    dir: PortDir::Output,
                    ty: BitType::vector(8, Signedness::Unsigned).unwrap(),
                },
            ],
            signals: Vec::new(),
            clock_domains: Vec::new(),
            assigns: alloc::vec![ContAssign {
                target: "y".to_string(),
                target_slice: None,
                value: Expr::Binary {
                    op: BinOp::Add,
                    lhs: alloc::boxed::Box::new(Expr::Ident("a".to_string())),
                    rhs: alloc::boxed::Box::new(Expr::Literal(BitLiteral::new_known(8, 1))),
                },
            }],
            processes: Vec::new(),
        };
        let d = Design {
            modules: alloc::vec![m.clone()],
        };
        assert_eq!(d.validate(), Ok(()));
        let printed = d.format_canonical();
        assert!(printed.contains("module adder (lang=sv)"));
        assert!(printed.contains("assign y = (a + 8'd1);"));

        m.assigns[0].target_slice = Some((1, 4));
        assert_eq!(
            Design {
                modules: alloc::vec![m]
            }
            .validate(),
            Err(IrError::InvalidSlice(1, 4))
        );
        assert_eq!(vector_width_from_bounds(7, 0), Some(8));
        assert_eq!(vector_width_from_bounds(0, 7), Some(8));
        assert_eq!(vector_width_from_bounds(5000, 0), None);
    }

    #[test]
    fn diagnostic_sink_is_strictly_bounded() {
        let mut sink = DiagnosticSink::new();
        for i in 0..(MAX_DIAGNOSTICS + 10) {
            sink.push(Diagnostic::error(
                SourceLang::RtlIr,
                Span::new(i, i + 1, 1, 1),
                "err".to_string(),
            ));
        }
        assert_eq!(sink.items().len(), MAX_DIAGNOSTICS);
        assert_eq!(sink.dropped(), 10);
        assert!(sink.has_errors());
    }

    #[test]
    fn atomic_ir_gate_enforces_cap_and_absorbing_poison() {
        let g = AtomicIrSessionGate::new(2);
        assert_eq!(g.try_alloc_module_id(), Ok(0));
        assert_eq!(g.try_alloc_module_id(), Ok(1));
        assert_eq!(
            g.try_alloc_module_id(),
            Err(IrError::SessionBudgetExhausted)
        );
        let g2 = AtomicIrSessionGate::new(4);
        assert_eq!(g2.try_alloc_module_id(), Ok(0));
        g2.poison();
        assert_eq!(
            g2.try_alloc_module_id(),
            Err(IrError::SessionBudgetExhausted)
        );
        assert_ne!(g2.load() & IR_GATE_POISON_BIT, 0);
    }
}
