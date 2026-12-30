//! Bounded Normalization by Evaluation (NbE) using de Bruijn indices (`Term`)
//! and de Bruijn levels (`Val`), guarded by [`StepBudget`] and [`MAX_DEPTH`].

use std::collections::BTreeMap;
use std::fmt;

use crate::qtt::{MAX_DEPTH, Multiplicity, StepBudget};
use crate::syntax::PrimKind;

/// Core de Bruijn-indexed term representation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Term {
    /// Bound variable referenced by de Bruijn index (`0` = innermost binder).
    Var(usize),
    /// Global top-level definition referenced by name.
    Global(String),
    /// Universe `Type lvl`.
    Universe(u32),
    /// Built-in primitive type.
    PrimType(PrimKind),
    /// List type constructor `List elem`.
    ListType(Box<Term>),
    /// String literal.
    StrLit(String),
    /// Natural number literal.
    NatLit(u64),
    /// Boolean literal.
    BoolLit(bool),
    /// List literal.
    ListLit(Vec<Term>),
    /// Dependent function type `(mult param : domain) -> codomain`.
    Pi {
        /// Binder display name.
        param: String,
        /// QTT multiplicity.
        mult: Multiplicity,
        /// Domain type.
        domain: Box<Term>,
        /// Codomain type (binds 1 variable).
        codomain: Box<Term>,
    },
    /// Dependent pair type `(mult param : fst_ty) ** snd_ty`.
    Sigma {
        /// Binder display name.
        param: String,
        /// QTT multiplicity.
        mult: Multiplicity,
        /// First component type.
        fst_ty: Box<Term>,
        /// Second component type (binds 1 variable).
        snd_ty: Box<Term>,
    },
    /// Lambda abstraction.
    Lam {
        /// Binder display name.
        param: String,
        /// QTT multiplicity.
        mult: Multiplicity,
        /// Body term (binds 1 variable).
        body: Box<Term>,
    },
    /// Function application.
    App(Box<Term>, Box<Term>),
    /// Pair introduction.
    Pair(Box<Term>, Box<Term>),
    /// First projection.
    Fst(Box<Term>),
    /// Second projection.
    Snd(Box<Term>),
    /// Extensible record type `{ fields | tail }`.
    RecordType {
        /// Named field types.
        fields: Vec<(String, Term)>,
        /// Optional row tail.
        tail: Option<Box<Term>>,
    },
    /// Record literal or extension `{ fields | base }`.
    RecordVal {
        /// Named field values.
        fields: Vec<(String, Term)>,
        /// Optional base record extended by `fields`.
        base: Option<Box<Term>>,
    },
    /// Field projection `target.field`.
    Project(Box<Term>, String),
    /// Local let binding.
    Let {
        /// Bound value.
        value: Box<Term>,
        /// Body (binds 1 variable).
        body: Box<Term>,
    },
}

/// Semantic closure capturing a lexical evaluation environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Closure {
    /// Captured semantic values ordered oldest-to-newest.
    pub env: Vec<Val>,
    /// Unevaluated body term.
    pub body: Term,
}

/// Neutral semantic terms blocked on a free/global variable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Neutral {
    /// Free variable identified by de Bruijn level.
    Var(usize),
    /// Opaque global symbol.
    Global(String),
    /// Blocked function application.
    App(Box<Neutral>, Box<Val>),
    /// Blocked first projection.
    Fst(Box<Neutral>),
    /// Blocked second projection.
    Snd(Box<Neutral>),
    /// Blocked record projection.
    Project(Box<Neutral>, String),
}

/// Semantic value domain for bounded NbE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Val {
    /// Stuck neutral value.
    Neu(Neutral),
    /// Universe level.
    Universe(u32),
    /// Primitive type.
    PrimType(PrimKind),
    /// List type.
    ListType(Box<Val>),
    /// String literal.
    StrLit(String),
    /// Natural literal.
    NatLit(u64),
    /// Boolean literal.
    BoolLit(bool),
    /// List literal.
    ListLit(Vec<Val>),
    /// Dependent function type.
    Pi {
        /// Binder display name.
        param: String,
        /// QTT multiplicity.
        mult: Multiplicity,
        /// Domain value.
        domain: Box<Val>,
        /// Codomain closure.
        codomain: Box<Closure>,
    },
    /// Dependent pair type.
    Sigma {
        /// Binder display name.
        param: String,
        /// QTT multiplicity.
        mult: Multiplicity,
        /// First component type value.
        fst_ty: Box<Val>,
        /// Second component type closure.
        snd_ty: Box<Closure>,
    },
    /// Lambda value.
    Lam {
        /// Binder display name.
        param: String,
        /// QTT multiplicity.
        mult: Multiplicity,
        /// Body closure.
        body: Box<Closure>,
    },
    /// Pair value.
    Pair(Box<Val>, Box<Val>),
    /// Evaluated extensible record type (sorted field map + optional tail).
    RecordType {
        /// Field names mapped to semantic types.
        fields: BTreeMap<String, Val>,
        /// Optional row tail value.
        tail: Option<Box<Val>>,
    },
    /// Evaluated record value (sorted field map + optional neutral base).
    RecordVal {
        /// Field names mapped to semantic values.
        fields: BTreeMap<String, Val>,
        /// Optional neutral base record.
        base: Option<Box<Neutral>>,
    },
}

/// Failure modes for bounded NbE evaluation, quotation, and conversion checking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NbeError {
    /// Reduction step budget reached zero.
    StepBudgetExceeded,
    /// Recursion depth exceeded [`MAX_DEPTH`].
    DepthLimitExceeded,
    /// Out-of-range de Bruijn variable index.
    UnboundIndex(usize),
}

impl fmt::Display for NbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StepBudgetExceeded => f.write_str("NbE reduction step budget exceeded"),
            Self::DepthLimitExceeded => f.write_str("NbE nesting depth limit exceeded"),
            Self::UnboundIndex(idx) => write!(f, "unbound de Bruijn index {idx}"),
        }
    }
}

/// Evaluates `term` in `env` using `globals` under `budget` and `depth`.
pub fn eval(
    term: &Term,
    env: &[Val],
    globals: &BTreeMap<String, Val>,
    budget: &mut StepBudget,
    depth: usize,
) -> Result<Val, NbeError> {
    if !budget.tick() {
        return Err(NbeError::StepBudgetExceeded);
    }
    if depth > MAX_DEPTH {
        return Err(NbeError::DepthLimitExceeded);
    }
    match term {
        Term::Var(idx) => {
            let pos = env
                .len()
                .checked_sub(idx + 1)
                .ok_or(NbeError::UnboundIndex(*idx))?;
            Ok(env[pos].clone())
        }
        Term::Global(name) => Ok(globals
            .get(name)
            .cloned()
            .unwrap_or_else(|| Val::Neu(Neutral::Global(name.clone())))),
        Term::Universe(lvl) => Ok(Val::Universe(*lvl)),
        Term::PrimType(p) => Ok(Val::PrimType(*p)),
        Term::ListType(elem) => Ok(Val::ListType(Box::new(eval(
            elem,
            env,
            globals,
            budget,
            depth + 1,
        )?))),
        Term::StrLit(s) => Ok(Val::StrLit(s.clone())),
        Term::NatLit(n) => Ok(Val::NatLit(*n)),
        Term::BoolLit(b) => Ok(Val::BoolLit(*b)),
        Term::ListLit(items) => {
            let mut vals = Vec::with_capacity(items.len());
            for item in items {
                vals.push(eval(item, env, globals, budget, depth + 1)?);
            }
            Ok(Val::ListLit(vals))
        }
        Term::Pi {
            param,
            mult,
            domain,
            codomain,
        } => Ok(Val::Pi {
            param: param.clone(),
            mult: *mult,
            domain: Box::new(eval(domain, env, globals, budget, depth + 1)?),
            codomain: Box::new(Closure {
                env: env.to_vec(),
                body: (**codomain).clone(),
            }),
        }),
        Term::Sigma {
            param,
            mult,
            fst_ty,
            snd_ty,
        } => Ok(Val::Sigma {
            param: param.clone(),
            mult: *mult,
            fst_ty: Box::new(eval(fst_ty, env, globals, budget, depth + 1)?),
            snd_ty: Box::new(Closure {
                env: env.to_vec(),
                body: (**snd_ty).clone(),
            }),
        }),
        Term::Lam { param, mult, body } => Ok(Val::Lam {
            param: param.clone(),
            mult: *mult,
            body: Box::new(Closure {
                env: env.to_vec(),
                body: (**body).clone(),
            }),
        }),
        Term::App(f, a) => {
            let fv = eval(f, env, globals, budget, depth + 1)?;
            let av = eval(a, env, globals, budget, depth + 1)?;
            apply(fv, av, globals, budget, depth + 1)
        }
        Term::Pair(a, b) => Ok(Val::Pair(
            Box::new(eval(a, env, globals, budget, depth + 1)?),
            Box::new(eval(b, env, globals, budget, depth + 1)?),
        )),
        Term::Fst(p) => {
            let pv = eval(p, env, globals, budget, depth + 1)?;
            Ok(match pv {
                Val::Pair(a, _) => *a,
                Val::Neu(n) => Val::Neu(Neutral::Fst(Box::new(n))),
                other => other,
            })
        }
        Term::Snd(p) => {
            let pv = eval(p, env, globals, budget, depth + 1)?;
            Ok(match pv {
                Val::Pair(_, b) => *b,
                Val::Neu(n) => Val::Neu(Neutral::Snd(Box::new(n))),
                other => other,
            })
        }
        Term::RecordType { fields, tail } => {
            let mut map = BTreeMap::new();
            for (k, t) in fields {
                map.insert(k.clone(), eval(t, env, globals, budget, depth + 1)?);
            }
            let tail_val = match tail {
                Some(t) => {
                    let tv = eval(t, env, globals, budget, depth + 1)?;
                    if let Val::RecordType {
                        fields: base_fields,
                        tail: base_tail,
                    } = tv
                    {
                        for (k, v) in base_fields {
                            map.entry(k).or_insert(v);
                        }
                        base_tail
                    } else {
                        Some(Box::new(tv))
                    }
                }
                None => None,
            };
            Ok(Val::RecordType {
                fields: map,
                tail: tail_val,
            })
        }
        Term::RecordVal { fields, base } => {
            let mut map = BTreeMap::new();
            for (k, t) in fields {
                map.insert(k.clone(), eval(t, env, globals, budget, depth + 1)?);
            }
            let rem_base = match base {
                Some(b) => match eval(b, env, globals, budget, depth + 1)? {
                    Val::RecordVal {
                        fields: bf,
                        base: bb,
                    } => {
                        for (k, v) in bf {
                            map.entry(k).or_insert(v);
                        }
                        bb
                    }
                    Val::Neu(n) => Some(Box::new(n)),
                    _ => None,
                },
                None => None,
            };
            Ok(Val::RecordVal {
                fields: map,
                base: rem_base,
            })
        }
        Term::Project(target, field) => {
            let tv = eval(target, env, globals, budget, depth + 1)?;
            Ok(project(tv, field))
        }
        Term::Let { value, body } => {
            let vv = eval(value, env, globals, budget, depth + 1)?;
            let mut next_env = env.to_vec();
            next_env.push(vv);
            eval(body, &next_env, globals, budget, depth + 1)
        }
    }
}

/// Applies a semantic function value to an argument value.
pub fn apply(
    func: Val,
    arg: Val,
    globals: &BTreeMap<String, Val>,
    budget: &mut StepBudget,
    depth: usize,
) -> Result<Val, NbeError> {
    if !budget.tick() {
        return Err(NbeError::StepBudgetExceeded);
    }
    if depth > MAX_DEPTH {
        return Err(NbeError::DepthLimitExceeded);
    }
    match func {
        Val::Lam { body, .. } => apply_closure(&body, arg, globals, budget, depth + 1),
        Val::Neu(n) => Ok(Val::Neu(Neutral::App(Box::new(n), Box::new(arg)))),
        other => Ok(other),
    }
}

/// Instantiates a semantic closure with `arg`.
pub fn apply_closure(
    closure: &Closure,
    arg: Val,
    globals: &BTreeMap<String, Val>,
    budget: &mut StepBudget,
    depth: usize,
) -> Result<Val, NbeError> {
    let mut env = closure.env.clone();
    env.push(arg);
    eval(&closure.body, &env, globals, budget, depth + 1)
}

/// Projects `field` from a semantic record value or builds a neutral projection.
#[must_use]
pub fn project(target: Val, field: &str) -> Val {
    match target {
        Val::RecordVal { fields, base } => {
            if let Some(v) = fields.get(field) {
                v.clone()
            } else if let Some(n) = base {
                Val::Neu(Neutral::Project(n, field.to_owned()))
            } else {
                Val::Neu(Neutral::Global(format!("<missing:{field}>")))
            }
        }
        Val::Neu(n) => Val::Neu(Neutral::Project(Box::new(n), field.to_owned())),
        other => other,
    }
}

/// Quotes a semantic value at de Bruijn level `level` back into a normal [`Term`].
pub fn quote(
    val: &Val,
    level: usize,
    globals: &BTreeMap<String, Val>,
    budget: &mut StepBudget,
    depth: usize,
) -> Result<Term, NbeError> {
    if !budget.tick() {
        return Err(NbeError::StepBudgetExceeded);
    }
    if depth > MAX_DEPTH {
        return Err(NbeError::DepthLimitExceeded);
    }
    match val {
        Val::Neu(n) => quote_neutral(n, level, globals, budget, depth + 1),
        Val::Universe(lvl) => Ok(Term::Universe(*lvl)),
        Val::PrimType(p) => Ok(Term::PrimType(*p)),
        Val::ListType(elem) => Ok(Term::ListType(Box::new(quote(
            elem,
            level,
            globals,
            budget,
            depth + 1,
        )?))),
        Val::StrLit(s) => Ok(Term::StrLit(s.clone())),
        Val::NatLit(n) => Ok(Term::NatLit(*n)),
        Val::BoolLit(b) => Ok(Term::BoolLit(*b)),
        Val::ListLit(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(quote(item, level, globals, budget, depth + 1)?);
            }
            Ok(Term::ListLit(out))
        }
        Val::Pi {
            param,
            mult,
            domain,
            codomain,
        } => {
            let dom = quote(domain, level, globals, budget, depth + 1)?;
            let body_val = apply_closure(
                codomain,
                Val::Neu(Neutral::Var(level)),
                globals,
                budget,
                depth + 1,
            )?;
            let cod = quote(&body_val, level + 1, globals, budget, depth + 1)?;
            Ok(Term::Pi {
                param: param.clone(),
                mult: *mult,
                domain: Box::new(dom),
                codomain: Box::new(cod),
            })
        }
        Val::Sigma {
            param,
            mult,
            fst_ty,
            snd_ty,
        } => {
            let fst = quote(fst_ty, level, globals, budget, depth + 1)?;
            let body_val = apply_closure(
                snd_ty,
                Val::Neu(Neutral::Var(level)),
                globals,
                budget,
                depth + 1,
            )?;
            let snd = quote(&body_val, level + 1, globals, budget, depth + 1)?;
            Ok(Term::Sigma {
                param: param.clone(),
                mult: *mult,
                fst_ty: Box::new(fst),
                snd_ty: Box::new(snd),
            })
        }
        Val::Lam { param, mult, body } => {
            let body_val = apply_closure(
                body,
                Val::Neu(Neutral::Var(level)),
                globals,
                budget,
                depth + 1,
            )?;
            Ok(Term::Lam {
                param: param.clone(),
                mult: *mult,
                body: Box::new(quote(&body_val, level + 1, globals, budget, depth + 1)?),
            })
        }
        Val::Pair(a, b) => Ok(Term::Pair(
            Box::new(quote(a, level, globals, budget, depth + 1)?),
            Box::new(quote(b, level, globals, budget, depth + 1)?),
        )),
        Val::RecordType { fields, tail } => {
            let mut out = Vec::with_capacity(fields.len());
            for (k, v) in fields {
                out.push((k.clone(), quote(v, level, globals, budget, depth + 1)?));
            }
            let t = match tail {
                Some(tv) => Some(Box::new(quote(tv, level, globals, budget, depth + 1)?)),
                None => None,
            };
            Ok(Term::RecordType {
                fields: out,
                tail: t,
            })
        }
        Val::RecordVal { fields, base } => {
            let mut out = Vec::with_capacity(fields.len());
            for (k, v) in fields {
                out.push((k.clone(), quote(v, level, globals, budget, depth + 1)?));
            }
            let b = match base {
                Some(n) => Some(Box::new(quote_neutral(
                    n,
                    level,
                    globals,
                    budget,
                    depth + 1,
                )?)),
                None => None,
            };
            Ok(Term::RecordVal {
                fields: out,
                base: b,
            })
        }
    }
}

fn quote_neutral(
    neu: &Neutral,
    level: usize,
    globals: &BTreeMap<String, Val>,
    budget: &mut StepBudget,
    depth: usize,
) -> Result<Term, NbeError> {
    if !budget.tick() {
        return Err(NbeError::StepBudgetExceeded);
    }
    if depth > MAX_DEPTH {
        return Err(NbeError::DepthLimitExceeded);
    }
    match neu {
        Neutral::Var(lvl) => {
            let idx = level
                .checked_sub(lvl + 1)
                .ok_or(NbeError::UnboundIndex(*lvl))?;
            Ok(Term::Var(idx))
        }
        Neutral::Global(name) => Ok(Term::Global(name.clone())),
        Neutral::App(f, a) => Ok(Term::App(
            Box::new(quote_neutral(f, level, globals, budget, depth + 1)?),
            Box::new(quote(a, level, globals, budget, depth + 1)?),
        )),
        Neutral::Fst(p) => Ok(Term::Fst(Box::new(quote_neutral(
            p,
            level,
            globals,
            budget,
            depth + 1,
        )?))),
        Neutral::Snd(p) => Ok(Term::Snd(Box::new(quote_neutral(
            p,
            level,
            globals,
            budget,
            depth + 1,
        )?))),
        Neutral::Project(t, field) => Ok(Term::Project(
            Box::new(quote_neutral(t, level, globals, budget, depth + 1)?),
            field.clone(),
        )),
    }
}

/// Checks beta-eta definitional equality between two semantic values at `level`.
pub fn conv(
    lhs: &Val,
    rhs: &Val,
    level: usize,
    globals: &BTreeMap<String, Val>,
    budget: &mut StepBudget,
    depth: usize,
) -> Result<bool, NbeError> {
    if !budget.tick() {
        return Err(NbeError::StepBudgetExceeded);
    }
    if depth > MAX_DEPTH {
        return Err(NbeError::DepthLimitExceeded);
    }
    match (lhs, rhs) {
        (Val::Universe(a), Val::Universe(b)) => Ok(a == b),
        (Val::PrimType(a), Val::PrimType(b)) => Ok(a == b),
        (Val::ListType(a), Val::ListType(b)) => conv(a, b, level, globals, budget, depth + 1),
        (Val::StrLit(a), Val::StrLit(b)) => Ok(a == b),
        (Val::NatLit(a), Val::NatLit(b)) => Ok(a == b),
        (Val::BoolLit(a), Val::BoolLit(b)) => Ok(a == b),
        (Val::ListLit(a), Val::ListLit(b)) if a.len() == b.len() => {
            for (x, y) in a.iter().zip(b.iter()) {
                if !conv(x, y, level, globals, budget, depth + 1)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (
            Val::Pi {
                mult: m1,
                domain: d1,
                codomain: c1,
                ..
            },
            Val::Pi {
                mult: m2,
                domain: d2,
                codomain: c2,
                ..
            },
        ) => {
            if m1 != m2 || !conv(d1, d2, level, globals, budget, depth + 1)? {
                return Ok(false);
            }
            let var = Val::Neu(Neutral::Var(level));
            let r1 = apply_closure(c1, var.clone(), globals, budget, depth + 1)?;
            let r2 = apply_closure(c2, var, globals, budget, depth + 1)?;
            conv(&r1, &r2, level + 1, globals, budget, depth + 1)
        }
        (
            Val::Sigma {
                mult: m1,
                fst_ty: f1,
                snd_ty: s1,
                ..
            },
            Val::Sigma {
                mult: m2,
                fst_ty: f2,
                snd_ty: s2,
                ..
            },
        ) => {
            if m1 != m2 || !conv(f1, f2, level, globals, budget, depth + 1)? {
                return Ok(false);
            }
            let var = Val::Neu(Neutral::Var(level));
            let r1 = apply_closure(s1, var.clone(), globals, budget, depth + 1)?;
            let r2 = apply_closure(s2, var, globals, budget, depth + 1)?;
            conv(&r1, &r2, level + 1, globals, budget, depth + 1)
        }
        (Val::Lam { body: b1, .. }, Val::Lam { body: b2, .. }) => {
            let var = Val::Neu(Neutral::Var(level));
            let r1 = apply_closure(b1, var.clone(), globals, budget, depth + 1)?;
            let r2 = apply_closure(b2, var, globals, budget, depth + 1)?;
            conv(&r1, &r2, level + 1, globals, budget, depth + 1)
        }
        (Val::Lam { body, .. }, other) | (other, Val::Lam { body, .. }) => {
            let var = Val::Neu(Neutral::Var(level));
            let r1 = apply_closure(body, var.clone(), globals, budget, depth + 1)?;
            let r2 = apply(other.clone(), var, globals, budget, depth + 1)?;
            conv(&r1, &r2, level + 1, globals, budget, depth + 1)
        }
        (Val::Pair(a1, b1), Val::Pair(a2, b2)) => {
            Ok(conv(a1, a2, level, globals, budget, depth + 1)?
                && conv(b1, b2, level, globals, budget, depth + 1)?)
        }
        (
            Val::RecordType {
                fields: f1,
                tail: t1,
            },
            Val::RecordType {
                fields: f2,
                tail: t2,
            },
        ) => {
            if f1.len() != f2.len() {
                return Ok(false);
            }
            for (k, v1) in f1 {
                let Some(v2) = f2.get(k) else {
                    return Ok(false);
                };
                if !conv(v1, v2, level, globals, budget, depth + 1)? {
                    return Ok(false);
                }
            }
            match (t1, t2) {
                (None, None) => Ok(true),
                (Some(a), Some(b)) => conv(a, b, level, globals, budget, depth + 1),
                _ => Ok(false),
            }
        }
        (
            Val::RecordVal {
                fields: f1,
                base: b1,
            },
            Val::RecordVal {
                fields: f2,
                base: b2,
            },
        ) => {
            if f1.len() != f2.len() {
                return Ok(false);
            }
            for (k, v1) in f1 {
                let Some(v2) = f2.get(k) else {
                    return Ok(false);
                };
                if !conv(v1, v2, level, globals, budget, depth + 1)? {
                    return Ok(false);
                }
            }
            match (b1, b2) {
                (None, None) => Ok(true),
                (Some(a), Some(b)) => conv_neutral(a, b, level, globals, budget, depth + 1),
                _ => Ok(false),
            }
        }
        (Val::Neu(n1), Val::Neu(n2)) => conv_neutral(n1, n2, level, globals, budget, depth + 1),
        _ => Ok(false),
    }
}

fn conv_neutral(
    lhs: &Neutral,
    rhs: &Neutral,
    level: usize,
    globals: &BTreeMap<String, Val>,
    budget: &mut StepBudget,
    depth: usize,
) -> Result<bool, NbeError> {
    if !budget.tick() {
        return Err(NbeError::StepBudgetExceeded);
    }
    if depth > MAX_DEPTH {
        return Err(NbeError::DepthLimitExceeded);
    }
    match (lhs, rhs) {
        (Neutral::Var(a), Neutral::Var(b)) => Ok(a == b),
        (Neutral::Global(a), Neutral::Global(b)) => Ok(a == b),
        (Neutral::App(f1, a1), Neutral::App(f2, a2)) => {
            Ok(conv_neutral(f1, f2, level, globals, budget, depth + 1)?
                && conv(a1, a2, level, globals, budget, depth + 1)?)
        }
        (Neutral::Fst(a), Neutral::Fst(b)) | (Neutral::Snd(a), Neutral::Snd(b)) => {
            conv_neutral(a, b, level, globals, budget, depth + 1)
        }
        (Neutral::Project(t1, f1), Neutral::Project(t2, f2)) => {
            Ok(f1 == f2 && conv_neutral(t1, t2, level, globals, budget, depth + 1)?)
        }
        _ => Ok(false),
    }
}

/// Pretty-prints a semantic value for diagnostics and LSP hover responses.
#[must_use]
pub fn format_val(val: &Val) -> String {
    match val {
        Val::Neu(Neutral::Var(lvl)) => format!("v{lvl}"),
        Val::Neu(Neutral::Global(name)) => name.clone(),
        Val::Neu(Neutral::App(f, a)) => {
            format!("{} {}", format_val(&Val::Neu((**f).clone())), format_val(a))
        }
        Val::Neu(Neutral::Fst(p)) => format!("fst {}", format_val(&Val::Neu((**p).clone()))),
        Val::Neu(Neutral::Snd(p)) => format!("snd {}", format_val(&Val::Neu((**p).clone()))),
        Val::Neu(Neutral::Project(t, f)) => {
            format!("{}.{f}", format_val(&Val::Neu((**t).clone())))
        }
        Val::Universe(0) => "Type".to_owned(),
        Val::Universe(l) => format!("Type{l}"),
        Val::PrimType(p) => p.to_string(),
        Val::ListType(e) => format!("List {}", format_val(e)),
        Val::StrLit(s) => format!("{s:?}"),
        Val::NatLit(n) => n.to_string(),
        Val::BoolLit(true) => "True".to_owned(),
        Val::BoolLit(false) => "False".to_owned(),
        Val::ListLit(items) => {
            let inner: Vec<String> = items.iter().map(format_val).collect();
            format!("[{}]", inner.join(", "))
        }
        Val::Pi {
            param,
            mult,
            domain,
            ..
        } => {
            if param == "_" && *mult == Multiplicity::Omega {
                format!("{} -> ...", format_val(domain))
            } else {
                format!("({mult} {param} : {}) -> ...", format_val(domain))
            }
        }
        Val::Sigma {
            param,
            mult,
            fst_ty,
            ..
        } => {
            if param == "_" && *mult == Multiplicity::Omega {
                format!("{} * ...", format_val(fst_ty))
            } else {
                format!("({mult} {param} : {}) ** ...", format_val(fst_ty))
            }
        }
        Val::Lam { param, mult, .. } => format!("\\({mult} {param}) -> ..."),
        Val::Pair(a, b) => format!("({}, {})", format_val(a), format_val(b)),
        Val::RecordType { fields, tail } => {
            let mut parts: Vec<String> = fields
                .iter()
                .map(|(k, v)| format!("{k} : {}", format_val(v)))
                .collect();
            if let Some(t) = tail {
                parts.push(format!("| {}", format_val(t)));
            }
            format!("{{ {} }}", parts.join(", "))
        }
        Val::RecordVal { fields, base } => {
            let mut parts: Vec<String> = fields
                .iter()
                .map(|(k, v)| format!("{k} = {}", format_val(v)))
                .collect();
            if let Some(b) = base {
                parts.push(format!("| {}", format_val(&Val::Neu((**b).clone()))));
            }
            format!("{{ {} }}", parts.join(", "))
        }
    }
}
