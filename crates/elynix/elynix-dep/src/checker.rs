//! Bidirectional dependent type checker, QTT usage enforcement, strict
//! positivity checker, LSP index builder, and deterministic IR lowering.

use std::collections::{BTreeMap, BTreeSet};

use elynix_drv::{Derivation, DrvOutput};
use elynix_typed_ir::{
    InputRef, LicenseTag, LoweringError, PolicyConstraint, TargetTriple, TypedDrv, TypedModule,
    lower_module,
};

use crate::nbe::{Neutral, Term, Val, apply_closure, conv, eval, format_val, project};
use crate::qtt::{MAX_DEPTH, MAX_DIAGNOSTICS, MAX_UNIVERSE_LEVEL, Multiplicity, StepBudget};
use crate::syntax::{Decl, Diagnostic, Expr, ExprKind, Module, PrimKind, Span};

/// Hover metadata recorded during type checking for LSP queries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoverEntry {
    /// Source span of the identifier or expression.
    pub span: Span,
    /// Symbol name.
    pub name: String,
    /// Formatted inferred dependent type.
    pub ty: String,
    /// QTT multiplicity of the binding.
    pub mult: Multiplicity,
}

/// Definition link recorded during type checking for go-to-definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefLink {
    /// Use-site source span.
    pub use_span: Span,
    /// Definition-site source span.
    pub def_span: Span,
    /// Symbol name.
    pub name: String,
}

/// Completion item recorded during type checking for row fields and bindings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletionEntry {
    /// Completed identifier or record field label.
    pub label: String,
    /// Formatted type signature.
    pub ty: String,
    /// Kind detail (`"field"` or `"binding"`).
    pub detail: &'static str,
}

/// Checked module output containing normalized bindings, diagnostics, and LSP indexes.
#[derive(Clone, Debug)]
pub struct CheckedModule {
    /// Module name (defaults to `"main"` if omitted).
    pub name: String,
    /// Collected diagnostics (empty when well-typed).
    pub diagnostics: Vec<Diagnostic>,
    /// Normalized semantic values of top-level definitions.
    pub values: BTreeMap<String, Val>,
    /// Inferred semantic types of top-level definitions.
    pub types: BTreeMap<String, Val>,
    /// Top-level definition spans for go-to-definition.
    pub def_spans: BTreeMap<String, Span>,
    /// Hover records emitted during checking.
    pub hovers: Vec<HoverEntry>,
    /// Go-to-definition links emitted during checking.
    pub defs: Vec<DefLink>,
    /// Known row field completions keyed by expression name or prefix.
    pub row_completions: BTreeMap<String, Vec<CompletionEntry>>,
}

#[derive(Clone)]
struct LocalBinding {
    name: String,
    span: Span,
    ty: Val,
    mult: Multiplicity,
    used: Multiplicity,
}

struct Checker {
    globals_ty: BTreeMap<String, Val>,
    globals_val: BTreeMap<String, Val>,
    def_spans: BTreeMap<String, Span>,
    pending_sigs: BTreeMap<String, (Multiplicity, Val, Span)>,
    locals: Vec<LocalBinding>,
    env: Vec<Val>,
    diagnostics: Vec<Diagnostic>,
    hovers: Vec<HoverEntry>,
    defs: Vec<DefLink>,
    row_completions: BTreeMap<String, Vec<CompletionEntry>>,
    budget: StepBudget,
    erased_mode: bool,
}

impl Checker {
    fn new() -> Self {
        Self {
            globals_ty: BTreeMap::new(),
            globals_val: BTreeMap::new(),
            def_spans: BTreeMap::new(),
            pending_sigs: BTreeMap::new(),
            locals: Vec::new(),
            env: Vec::new(),
            diagnostics: Vec::new(),
            hovers: Vec::new(),
            defs: Vec::new(),
            row_completions: BTreeMap::new(),
            budget: StepBudget::default(),
            erased_mode: false,
        }
    }

    fn diag(&mut self, span: Span, code: &'static str, message: impl Into<String>) {
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            self.diagnostics
                .push(Diagnostic::error(span, code, message));
        }
    }

    fn push_local(&mut self, name: String, span: Span, ty: Val, mult: Multiplicity, val: Val) {
        self.locals.push(LocalBinding {
            name,
            span,
            ty,
            mult,
            used: Multiplicity::Zero,
        });
        self.env.push(val);
    }

    fn pop_local(&mut self, span: Span, check_qtt: bool) {
        self.env.pop();
        if let Some(binding) = self.locals.pop()
            && check_qtt
            && !binding.mult.allows_usage(binding.used)
        {
            self.diag(
                span,
                "E_QTT",
                format!(
                    "binding `{}` declared with multiplicity {} was used with multiplicity {}",
                    binding.name, binding.mult, binding.used
                ),
            );
        }
    }

    fn record_row_fields(&mut self, key: &str, ty: &Val) {
        if let Val::RecordType { fields, .. } = ty {
            let entries: Vec<CompletionEntry> = fields
                .iter()
                .map(|(k, v)| CompletionEntry {
                    label: k.clone(),
                    ty: format_val(v),
                    detail: "field",
                })
                .collect();
            self.row_completions.insert(key.to_owned(), entries);
        }
    }

    fn check_universe_expr(&mut self, expr: &Expr, depth: usize) -> Option<(Term, u32)> {
        let (term, ty) = self.infer(expr, depth, true)?;
        match ty {
            Val::Universe(lvl) if lvl <= MAX_UNIVERSE_LEVEL => Some((term, lvl)),
            Val::Universe(lvl) => {
                self.diag(
                    expr.span,
                    "E_UNIVERSE",
                    format!("universe level {lvl} exceeds {MAX_UNIVERSE_LEVEL}"),
                );
                None
            }
            other => {
                self.diag(
                    expr.span,
                    "E_TYPE",
                    format!("expected a type (universe), found {}", format_val(&other)),
                );
                None
            }
        }
    }

    fn check_ty_eq(&mut self, span: Span, got: &Val, want: &Val) -> bool {
        match conv(
            got,
            want,
            self.env.len(),
            &self.globals_val,
            &mut self.budget,
            0,
        ) {
            Ok(true) => true,
            Ok(false) => {
                self.diag(
                    span,
                    "E_TYPE",
                    format!(
                        "type mismatch: expected {}, found {}",
                        format_val(want),
                        format_val(got)
                    ),
                );
                false
            }
            Err(e) => {
                self.diag(span, "E_BUDGET", e.to_string());
                false
            }
        }
    }

    fn eval_in_ctx(&mut self, span: Span, term: &Term) -> Option<Val> {
        match eval(term, &self.env, &self.globals_val, &mut self.budget, 0) {
            Ok(v) => Some(v),
            Err(e) => {
                self.diag(span, "E_BUDGET", e.to_string());
                None
            }
        }
    }

    fn check(&mut self, expr: &Expr, expected: &Val, depth: usize, erased: bool) -> Option<Term> {
        if depth > MAX_DEPTH {
            self.diag(expr.span, "E_LIMIT", format!("depth exceeds {MAX_DEPTH}"));
            return None;
        }
        match (&expr.kind, expected) {
            (
                ExprKind::Lam {
                    param,
                    param_span,
                    mult,
                    ann,
                    body,
                },
                Val::Pi {
                    mult: pi_mult,
                    domain,
                    codomain,
                    ..
                },
            ) => {
                if let Some(a) = ann {
                    let (at, _) = self.check_universe_expr(a, depth + 1)?;
                    let av = self.eval_in_ctx(a.span, &at)?;
                    self.check_ty_eq(a.span, &av, domain);
                }
                if mult != pi_mult && *mult != Multiplicity::Omega {
                    self.diag(
                        *param_span,
                        "E_QTT",
                        format!(
                            "lambda multiplicity {mult} does not match Pi multiplicity {pi_mult}"
                        ),
                    );
                }
                let eff_mult = *pi_mult;
                let lvl = self.env.len();
                let body_ty = match apply_closure(
                    codomain,
                    Val::Neu(Neutral::Var(lvl)),
                    &self.globals_val,
                    &mut self.budget,
                    0,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        self.diag(expr.span, "E_BUDGET", e.to_string());
                        return None;
                    }
                };
                self.hovers.push(HoverEntry {
                    span: *param_span,
                    name: param.clone(),
                    ty: format_val(domain),
                    mult: eff_mult,
                });
                self.push_local(
                    param.clone(),
                    *param_span,
                    (**domain).clone(),
                    eff_mult,
                    Val::Neu(Neutral::Var(lvl)),
                );
                let bt = self.check(body, &body_ty, depth + 1, erased);
                self.pop_local(*param_span, !erased);
                Some(Term::Lam {
                    param: param.clone(),
                    mult: eff_mult,
                    body: Box::new(bt?),
                })
            }
            (ExprKind::Pair(a, b), Val::Sigma { fst_ty, snd_ty, .. }) => {
                let at = self.check(a, fst_ty, depth + 1, erased)?;
                let av = self.eval_in_ctx(a.span, &at)?;
                let second_ty =
                    match apply_closure(snd_ty, av, &self.globals_val, &mut self.budget, 0) {
                        Ok(v) => v,
                        Err(e) => {
                            self.diag(expr.span, "E_BUDGET", e.to_string());
                            return None;
                        }
                    };
                let bt = self.check(b, &second_ty, depth + 1, erased)?;
                Some(Term::Pair(Box::new(at), Box::new(bt)))
            }
            (ExprKind::ListLit(items), Val::ListType(elem_ty)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.check(item, elem_ty, depth + 1, erased)?);
                }
                Some(Term::ListLit(out))
            }
            (
                ExprKind::RecordVal { fields, base },
                Val::RecordType {
                    fields: exp_fields,
                    tail,
                },
            ) => {
                let mut seen = BTreeSet::new();
                let mut out_fields = Vec::with_capacity(fields.len());
                for f in fields {
                    if !seen.insert(f.name.clone()) {
                        self.diag(
                            f.name_span,
                            "E_ROW",
                            format!("duplicate field `{}` in record literal", f.name),
                        );
                        return None;
                    }
                    let ft = if let Some(exp_ft) = exp_fields.get(&f.name) {
                        self.hovers.push(HoverEntry {
                            span: f.name_span,
                            name: f.name.clone(),
                            ty: format_val(exp_ft),
                            mult: Multiplicity::Omega,
                        });
                        self.check(&f.expr, exp_ft, depth + 1, erased)?
                    } else if tail.is_some() {
                        self.infer(&f.expr, depth + 1, erased)?.0
                    } else {
                        self.diag(
                            f.name_span,
                            "E_ROW",
                            format!("unexpected field `{}` in closed record", f.name),
                        );
                        return None;
                    };
                    out_fields.push((f.name.clone(), ft));
                }
                let base_term = if let Some(b) = base {
                    let (bt, _) = self.infer(b, depth + 1, erased)?;
                    Some(Box::new(bt))
                } else {
                    for req in exp_fields.keys() {
                        if !seen.contains(req) {
                            self.diag(
                                expr.span,
                                "E_ROW",
                                format!("missing required field `{req}` in record literal"),
                            );
                            return None;
                        }
                    }
                    None
                };
                Some(Term::RecordVal {
                    fields: out_fields,
                    base: base_term,
                })
            }
            _ => {
                let (term, inferred) = self.infer(expr, depth + 1, erased)?;
                if !self.check_ty_eq(expr.span, &inferred, expected) {
                    return None;
                }
                Some(term)
            }
        }
    }

    fn infer(&mut self, expr: &Expr, depth: usize, erased: bool) -> Option<(Term, Val)> {
        if depth > MAX_DEPTH {
            self.diag(expr.span, "E_LIMIT", format!("depth exceeds {MAX_DEPTH}"));
            return None;
        }
        let prev_erased = self.erased_mode;
        self.erased_mode = erased;
        let res = self.infer_inner(expr, depth, erased);
        self.erased_mode = prev_erased;
        res
    }

    fn infer_inner(&mut self, expr: &Expr, depth: usize, erased: bool) -> Option<(Term, Val)> {
        match &expr.kind {
            ExprKind::Var(name) => {
                if let Some(pos) = self.locals.iter().rposition(|b| b.name == *name) {
                    let idx = self.locals.len() - 1 - pos;
                    let (ty, mult, def_span) = {
                        let b = &mut self.locals[pos];
                        if !erased {
                            b.used = b.used.add(Multiplicity::One);
                        }
                        (b.ty.clone(), b.mult, b.span)
                    };
                    self.hovers.push(HoverEntry {
                        span: expr.span,
                        name: name.clone(),
                        ty: format_val(&ty),
                        mult,
                    });
                    self.defs.push(DefLink {
                        use_span: expr.span,
                        def_span,
                        name: name.clone(),
                    });
                    self.record_row_fields(name, &ty);
                    return Some((Term::Var(idx), ty));
                }
                if let Some(ty) = self.globals_ty.get(name).cloned() {
                    self.hovers.push(HoverEntry {
                        span: expr.span,
                        name: name.clone(),
                        ty: format_val(&ty),
                        mult: Multiplicity::Omega,
                    });
                    if let Some(&def_span) = self.def_spans.get(name) {
                        self.defs.push(DefLink {
                            use_span: expr.span,
                            def_span,
                            name: name.clone(),
                        });
                    }
                    self.record_row_fields(name, &ty);
                    return Some((Term::Global(name.clone()), ty));
                }
                self.diag(
                    expr.span,
                    "E_UNBOUND",
                    format!("unbound identifier `{name}`"),
                );
                None
            }
            ExprKind::Universe(lvl) => {
                let next = lvl.saturating_add(1);
                if next > MAX_UNIVERSE_LEVEL {
                    self.diag(
                        expr.span,
                        "E_UNIVERSE",
                        format!("universe level {next} exceeds {MAX_UNIVERSE_LEVEL}"),
                    );
                    return None;
                }
                Some((Term::Universe(*lvl), Val::Universe(next)))
            }
            ExprKind::PrimType(p) => Some((Term::PrimType(*p), Val::Universe(0))),
            ExprKind::ListType(elem) => {
                let (et, lvl) = self.check_universe_expr(elem, depth + 1)?;
                Some((Term::ListType(Box::new(et)), Val::Universe(lvl)))
            }
            ExprKind::StrLit(s) => Some((Term::StrLit(s.clone()), Val::PrimType(PrimKind::String))),
            ExprKind::NatLit(n) => Some((Term::NatLit(*n), Val::PrimType(PrimKind::Nat))),
            ExprKind::BoolLit(b) => Some((Term::BoolLit(*b), Val::PrimType(PrimKind::Bool))),
            ExprKind::ListLit(items) => {
                if items.is_empty() {
                    self.diag(
                        expr.span,
                        "E_TYPE",
                        "empty list literal requires a type annotation",
                    );
                    return None;
                }
                let (first_t, first_ty) = self.infer(&items[0], depth + 1, erased)?;
                let mut out = Vec::with_capacity(items.len());
                out.push(first_t);
                for item in &items[1..] {
                    out.push(self.check(item, &first_ty, depth + 1, erased)?);
                }
                Some((Term::ListLit(out), Val::ListType(Box::new(first_ty))))
            }
            ExprKind::Pi {
                param,
                param_span,
                mult,
                domain,
                codomain,
            } => {
                let (dt, dl) = self.check_universe_expr(domain, depth + 1)?;
                let dv = self.eval_in_ctx(domain.span, &dt)?;
                let lvl = self.env.len();
                self.push_local(
                    param.clone(),
                    *param_span,
                    dv,
                    *mult,
                    Val::Neu(Neutral::Var(lvl)),
                );
                let cod_res = self.check_universe_expr(codomain, depth + 1);
                self.pop_local(*param_span, false);
                let (ct, cl) = cod_res?;
                Some((
                    Term::Pi {
                        param: param.clone(),
                        mult: *mult,
                        domain: Box::new(dt),
                        codomain: Box::new(ct),
                    },
                    Val::Universe(dl.max(cl)),
                ))
            }
            ExprKind::Sigma {
                param,
                param_span,
                mult,
                fst_ty,
                snd_ty,
            } => {
                let (ft, fl) = self.check_universe_expr(fst_ty, depth + 1)?;
                let fv = self.eval_in_ctx(fst_ty.span, &ft)?;
                let lvl = self.env.len();
                self.push_local(
                    param.clone(),
                    *param_span,
                    fv,
                    *mult,
                    Val::Neu(Neutral::Var(lvl)),
                );
                let snd_res = self.check_universe_expr(snd_ty, depth + 1);
                self.pop_local(*param_span, false);
                let (st, sl) = snd_res?;
                Some((
                    Term::Sigma {
                        param: param.clone(),
                        mult: *mult,
                        fst_ty: Box::new(ft),
                        snd_ty: Box::new(st),
                    },
                    Val::Universe(fl.max(sl)),
                ))
            }
            ExprKind::Lam {
                param,
                param_span,
                mult,
                ann,
                body,
            } => {
                let Some(ann_expr) = ann else {
                    self.diag(
                        *param_span,
                        "E_TYPE",
                        "unannotated lambda requires an expected Pi type",
                    );
                    return None;
                };
                let (at, _) = self.check_universe_expr(ann_expr, depth + 1)?;
                let av = self.eval_in_ctx(ann_expr.span, &at)?;
                let lvl = self.env.len();
                self.hovers.push(HoverEntry {
                    span: *param_span,
                    name: param.clone(),
                    ty: format_val(&av),
                    mult: *mult,
                });
                self.push_local(
                    param.clone(),
                    *param_span,
                    av.clone(),
                    *mult,
                    Val::Neu(Neutral::Var(lvl)),
                );
                let body_res = self.infer(body, depth + 1, erased);
                self.pop_local(*param_span, !erased);
                let (bt, bty) = body_res?;
                let mut cod_env = self.env.clone();
                let mut cod_body = Term::Universe(0);
                // Re-quote the inferred codomain as a constant or dependent closure.
                if let Ok(q) =
                    crate::nbe::quote(&bty, lvl + 1, &self.globals_val, &mut self.budget, 0)
                {
                    cod_body = q;
                }
                cod_env.truncate(self.env.len());
                let pi = Val::Pi {
                    param: param.clone(),
                    mult: *mult,
                    domain: Box::new(av),
                    codomain: Box::new(crate::nbe::Closure {
                        env: cod_env,
                        body: cod_body,
                    }),
                };
                Some((
                    Term::Lam {
                        param: param.clone(),
                        mult: *mult,
                        body: Box::new(bt),
                    },
                    pi,
                ))
            }
            ExprKind::App(f, a) => {
                let (ft, fty) = self.infer(f, depth + 1, erased)?;
                let Val::Pi {
                    mult,
                    domain,
                    codomain,
                    ..
                } = fty
                else {
                    self.diag(
                        f.span,
                        "E_TYPE",
                        format!("expected function type, found {}", format_val(&fty)),
                    );
                    return None;
                };
                let arg_erased = erased || mult == Multiplicity::Zero;
                let at = self.check(a, &domain, depth + 1, arg_erased)?;
                let av = self.eval_in_ctx(a.span, &at)?;
                let res_ty =
                    match apply_closure(&codomain, av, &self.globals_val, &mut self.budget, 0) {
                        Ok(v) => v,
                        Err(e) => {
                            self.diag(expr.span, "E_BUDGET", e.to_string());
                            return None;
                        }
                    };
                Some((Term::App(Box::new(ft), Box::new(at)), res_ty))
            }
            ExprKind::Pair(a, b) => {
                let (at, aty) = self.infer(a, depth + 1, erased)?;
                let (bt, bty) = self.infer(b, depth + 1, erased)?;
                let Ok(qb) =
                    crate::nbe::quote(&bty, self.env.len(), &self.globals_val, &mut self.budget, 0)
                else {
                    self.diag(b.span, "E_BUDGET", "step budget exceeded quoting pair type");
                    return None;
                };
                // Shift de Bruijn indices by 1 since Sigma binds an unused first variable.
                let sigma = Val::Sigma {
                    param: "_".to_owned(),
                    mult: Multiplicity::Omega,
                    fst_ty: Box::new(aty),
                    snd_ty: Box::new(crate::nbe::Closure {
                        env: self.env.clone(),
                        body: shift_term(qb, 1, 0),
                    }),
                };
                Some((Term::Pair(Box::new(at), Box::new(bt)), sigma))
            }
            ExprKind::Fst(p) => {
                let (pt, pty) = self.infer(p, depth + 1, erased)?;
                match pty {
                    Val::Sigma { fst_ty, .. } => Some((Term::Fst(Box::new(pt)), *fst_ty)),
                    other => {
                        self.diag(
                            p.span,
                            "E_TYPE",
                            format!("expected Sigma pair type, found {}", format_val(&other)),
                        );
                        None
                    }
                }
            }
            ExprKind::Snd(p) => {
                let (pt, pty) = self.infer(p, depth + 1, erased)?;
                match pty {
                    Val::Sigma { snd_ty, .. } => {
                        let pv = self.eval_in_ctx(p.span, &pt)?;
                        let fv = match pv {
                            Val::Pair(a, _) => *a,
                            Val::Neu(n) => Val::Neu(Neutral::Fst(Box::new(n))),
                            other => other,
                        };
                        let sty = match apply_closure(
                            &snd_ty,
                            fv,
                            &self.globals_val,
                            &mut self.budget,
                            0,
                        ) {
                            Ok(v) => v,
                            Err(e) => {
                                self.diag(expr.span, "E_BUDGET", e.to_string());
                                return None;
                            }
                        };
                        Some((Term::Snd(Box::new(pt)), sty))
                    }
                    other => {
                        self.diag(
                            p.span,
                            "E_TYPE",
                            format!("expected Sigma pair type, found {}", format_val(&other)),
                        );
                        None
                    }
                }
            }
            ExprKind::RecordType { fields, tail } => {
                let mut seen = BTreeSet::new();
                let mut max_lvl = 0u32;
                let mut out_fields = Vec::with_capacity(fields.len());
                for f in fields {
                    if !seen.insert(f.name.clone()) {
                        self.diag(
                            f.name_span,
                            "E_ROW",
                            format!("duplicate field `{}` in record type", f.name),
                        );
                        return None;
                    }
                    let (ft, lvl) = self.check_universe_expr(&f.expr, depth + 1)?;
                    max_lvl = max_lvl.max(lvl);
                    out_fields.push((f.name.clone(), ft));
                }
                let tail_term = match tail {
                    Some(t) => {
                        let (tt, lvl) = self.check_universe_expr(t, depth + 1)?;
                        max_lvl = max_lvl.max(lvl);
                        Some(Box::new(tt))
                    }
                    None => None,
                };
                Some((
                    Term::RecordType {
                        fields: out_fields,
                        tail: tail_term,
                    },
                    Val::Universe(max_lvl),
                ))
            }
            ExprKind::RecordVal { fields, base } => {
                let mut seen = BTreeSet::new();
                let mut out_fields = Vec::with_capacity(fields.len());
                let mut ty_fields = BTreeMap::new();
                for f in fields {
                    if !seen.insert(f.name.clone()) {
                        self.diag(
                            f.name_span,
                            "E_ROW",
                            format!("duplicate field `{}` in record literal", f.name),
                        );
                        return None;
                    }
                    let (ft, fty) = self.infer(&f.expr, depth + 1, erased)?;
                    self.hovers.push(HoverEntry {
                        span: f.name_span,
                        name: f.name.clone(),
                        ty: format_val(&fty),
                        mult: Multiplicity::Omega,
                    });
                    ty_fields.insert(f.name.clone(), fty);
                    out_fields.push((f.name.clone(), ft));
                }
                let (base_term, tail) = match base {
                    Some(b) => {
                        let (bt, bty) = self.infer(b, depth + 1, erased)?;
                        match bty {
                            Val::RecordType {
                                fields: bf,
                                tail: btail,
                            } => {
                                for (k, v) in bf {
                                    ty_fields.entry(k).or_insert(v);
                                }
                                (Some(Box::new(bt)), btail)
                            }
                            other => {
                                self.diag(
                                    b.span,
                                    "E_ROW",
                                    format!(
                                        "record extension base must be a record, found {}",
                                        format_val(&other)
                                    ),
                                );
                                return None;
                            }
                        }
                    }
                    None => (None, None),
                };
                Some((
                    Term::RecordVal {
                        fields: out_fields,
                        base: base_term,
                    },
                    Val::RecordType {
                        fields: ty_fields,
                        tail,
                    },
                ))
            }
            ExprKind::Project {
                target,
                field,
                field_span,
            } => {
                let (tt, tty) = self.infer(target, depth + 1, erased)?;
                if let ExprKind::Var(name) = &target.kind {
                    self.record_row_fields(name, &tty);
                }
                match tty {
                    Val::RecordType { fields, .. } => {
                        if let Some(fty) = fields.get(field).cloned() {
                            self.hovers.push(HoverEntry {
                                span: *field_span,
                                name: field.clone(),
                                ty: format_val(&fty),
                                mult: Multiplicity::Omega,
                            });
                            Some((Term::Project(Box::new(tt), field.clone()), fty))
                        } else {
                            self.diag(
                                *field_span,
                                "E_ROW",
                                format!("record has no field `{field}`"),
                            );
                            None
                        }
                    }
                    other => {
                        self.diag(
                            target.span,
                            "E_ROW",
                            format!("cannot project `.{field}` from {}", format_val(&other)),
                        );
                        None
                    }
                }
            }
            ExprKind::Let {
                name,
                name_span,
                mult,
                ann,
                value,
                body,
            } => {
                let val_erased = erased || *mult == Multiplicity::Zero;
                let (vt, vty) = if let Some(a) = ann {
                    let (at, _) = self.check_universe_expr(a, depth + 1)?;
                    let av = self.eval_in_ctx(a.span, &at)?;
                    let vt = self.check(value, &av, depth + 1, val_erased)?;
                    (vt, av)
                } else {
                    self.infer(value, depth + 1, val_erased)?
                };
                let vv = self.eval_in_ctx(value.span, &vt)?;
                self.hovers.push(HoverEntry {
                    span: *name_span,
                    name: name.clone(),
                    ty: format_val(&vty),
                    mult: *mult,
                });
                self.record_row_fields(name, &vty);
                self.push_local(name.clone(), *name_span, vty, *mult, vv);
                let body_res = self.infer(body, depth + 1, erased);
                self.pop_local(*name_span, !erased);
                let (bt, bty) = body_res?;
                Some((
                    Term::Let {
                        value: Box::new(vt),
                        body: Box::new(bt),
                    },
                    bty,
                ))
            }
        }
    }
}

fn shift_term(term: Term, delta: isize, cutoff: usize) -> Term {
    match term {
        Term::Var(i) if i >= cutoff => {
            let shifted = (i as isize + delta).max(0) as usize;
            Term::Var(shifted)
        }
        Term::ListType(e) => Term::ListType(Box::new(shift_term(*e, delta, cutoff))),
        Term::ListLit(items) => Term::ListLit(
            items
                .into_iter()
                .map(|x| shift_term(x, delta, cutoff))
                .collect(),
        ),
        Term::Pi {
            param,
            mult,
            domain,
            codomain,
        } => Term::Pi {
            param,
            mult,
            domain: Box::new(shift_term(*domain, delta, cutoff)),
            codomain: Box::new(shift_term(*codomain, delta, cutoff + 1)),
        },
        Term::Sigma {
            param,
            mult,
            fst_ty,
            snd_ty,
        } => Term::Sigma {
            param,
            mult,
            fst_ty: Box::new(shift_term(*fst_ty, delta, cutoff)),
            snd_ty: Box::new(shift_term(*snd_ty, delta, cutoff + 1)),
        },
        Term::Lam { param, mult, body } => Term::Lam {
            param,
            mult,
            body: Box::new(shift_term(*body, delta, cutoff + 1)),
        },
        Term::App(f, a) => Term::App(
            Box::new(shift_term(*f, delta, cutoff)),
            Box::new(shift_term(*a, delta, cutoff)),
        ),
        Term::Pair(a, b) => Term::Pair(
            Box::new(shift_term(*a, delta, cutoff)),
            Box::new(shift_term(*b, delta, cutoff)),
        ),
        Term::Fst(p) => Term::Fst(Box::new(shift_term(*p, delta, cutoff))),
        Term::Snd(p) => Term::Snd(Box::new(shift_term(*p, delta, cutoff))),
        Term::RecordType { fields, tail } => Term::RecordType {
            fields: fields
                .into_iter()
                .map(|(k, v)| (k, shift_term(v, delta, cutoff)))
                .collect(),
            tail: tail.map(|t| Box::new(shift_term(*t, delta, cutoff))),
        },
        Term::RecordVal { fields, base } => Term::RecordVal {
            fields: fields
                .into_iter()
                .map(|(k, v)| (k, shift_term(v, delta, cutoff)))
                .collect(),
            base: base.map(|b| Box::new(shift_term(*b, delta, cutoff))),
        },
        Term::Project(t, f) => Term::Project(Box::new(shift_term(*t, delta, cutoff)), f),
        Term::Let { value, body } => Term::Let {
            value: Box::new(shift_term(*value, delta, cutoff)),
            body: Box::new(shift_term(*body, delta, cutoff + 1)),
        },
        other => other,
    }
}

/// Returns `true` if `type_name` occurs only strictly positively inside `arg_ty`.
#[must_use]
pub fn is_strictly_positive(type_name: &str, arg_ty: &Expr) -> bool {
    check_pos(type_name, arg_ty, false, 0)
}

fn check_pos(type_name: &str, expr: &Expr, in_negative: bool, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match &expr.kind {
        ExprKind::Var(name) => {
            if name == type_name {
                !in_negative
            } else {
                true
            }
        }
        ExprKind::Pi {
            domain, codomain, ..
        } => {
            if contains_var(type_name, domain, depth + 1) {
                return false;
            }
            check_pos(type_name, codomain, in_negative, depth + 1)
        }
        ExprKind::Sigma { fst_ty, snd_ty, .. } => {
            check_pos(type_name, fst_ty, in_negative, depth + 1)
                && check_pos(type_name, snd_ty, in_negative, depth + 1)
        }
        ExprKind::ListType(elem) => check_pos(type_name, elem, in_negative, depth + 1),
        ExprKind::App(f, a) => {
            check_pos(type_name, f, in_negative, depth + 1)
                && !contains_var(type_name, a, depth + 1)
        }
        ExprKind::RecordType { fields, tail } => {
            fields
                .iter()
                .all(|f| check_pos(type_name, &f.expr, in_negative, depth + 1))
                && tail
                    .as_deref()
                    .is_none_or(|t| check_pos(type_name, t, in_negative, depth + 1))
        }
        _ => true,
    }
}

fn contains_var(target: &str, expr: &Expr, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return true;
    }
    match &expr.kind {
        ExprKind::Var(n) => n == target,
        ExprKind::Pi {
            domain, codomain, ..
        } => contains_var(target, domain, depth + 1) || contains_var(target, codomain, depth + 1),
        ExprKind::Sigma { fst_ty, snd_ty, .. } => {
            contains_var(target, fst_ty, depth + 1) || contains_var(target, snd_ty, depth + 1)
        }
        ExprKind::ListType(e) => contains_var(target, e, depth + 1),
        ExprKind::App(f, a) => {
            contains_var(target, f, depth + 1) || contains_var(target, a, depth + 1)
        }
        ExprKind::RecordType { fields, tail } => {
            fields
                .iter()
                .any(|f| contains_var(target, &f.expr, depth + 1))
                || tail
                    .as_deref()
                    .is_some_and(|t| contains_var(target, t, depth + 1))
        }
        _ => false,
    }
}

/// Type-checks a parsed [`Module`] with QTT, positivity, and bounded NbE checks.
#[must_use]
pub fn check_module(module: &Module) -> CheckedModule {
    let mut checker = Checker::new();
    for decl in &module.decls {
        match decl {
            Decl::Data {
                name,
                span,
                level,
                ctors,
            } => {
                if *level > MAX_UNIVERSE_LEVEL {
                    checker.diag(
                        *span,
                        "E_UNIVERSE",
                        format!("universe level {level} exceeds {MAX_UNIVERSE_LEVEL}"),
                    );
                    continue;
                }
                for ctor in ctors {
                    for arg in &ctor.args {
                        if !is_strictly_positive(name, arg) {
                            checker.diag(
                                ctor.span,
                                "E_POS",
                                format!(
                                    "non-strictly-positive occurrence of `{name}` in constructor `{}`",
                                    ctor.name
                                ),
                            );
                        }
                    }
                }
                checker.def_spans.insert(name.clone(), *span);
                checker
                    .globals_ty
                    .insert(name.clone(), Val::Universe(*level));
                checker
                    .globals_val
                    .insert(name.clone(), Val::Neu(Neutral::Global(name.clone())));
                for ctor in ctors {
                    checker.def_spans.insert(ctor.name.clone(), ctor.span);
                    checker
                        .globals_ty
                        .insert(ctor.name.clone(), Val::Neu(Neutral::Global(name.clone())));
                    checker.globals_val.insert(
                        ctor.name.clone(),
                        Val::Neu(Neutral::Global(ctor.name.clone())),
                    );
                }
            }
            Decl::Sig {
                name,
                span,
                mult,
                ty,
            } => {
                if let Some((term, _)) = checker.check_universe_expr(ty, 0)
                    && let Some(ty_val) = checker.eval_in_ctx(*span, &term)
                {
                    checker.hovers.push(HoverEntry {
                        span: *span,
                        name: name.clone(),
                        ty: format_val(&ty_val),
                        mult: *mult,
                    });
                    checker.record_row_fields(name, &ty_val);
                    checker
                        .pending_sigs
                        .insert(name.clone(), (*mult, ty_val, *span));
                }
            }
            Decl::Def {
                name,
                span,
                ty,
                body,
            } => {
                let expected = if let Some(inline_ty) = ty {
                    checker
                        .check_universe_expr(inline_ty, 0)
                        .and_then(|(t, _)| checker.eval_in_ctx(*span, &t))
                        .map(|v| (Multiplicity::Omega, v, *span))
                } else {
                    checker.pending_sigs.remove(name)
                };
                if let Some((mult, exp_ty, sig_span)) = expected {
                    if let Some(term) = checker.check(body, &exp_ty, 0, mult == Multiplicity::Zero)
                        && let Some(val) = checker.eval_in_ctx(*span, &term)
                    {
                        checker.record_row_fields(name, &exp_ty);
                        checker.hovers.push(HoverEntry {
                            span: *span,
                            name: name.clone(),
                            ty: format_val(&exp_ty),
                            mult,
                        });
                        checker.def_spans.insert(name.clone(), sig_span);
                        checker.globals_ty.insert(name.clone(), exp_ty);
                        checker.globals_val.insert(name.clone(), val);
                    }
                } else if let Some((term, inf_ty)) = checker.infer(body, 0, false)
                    && let Some(val) = checker.eval_in_ctx(*span, &term)
                {
                    checker.record_row_fields(name, &inf_ty);
                    checker.hovers.push(HoverEntry {
                        span: *span,
                        name: name.clone(),
                        ty: format_val(&inf_ty),
                        mult: Multiplicity::Omega,
                    });
                    checker.def_spans.insert(name.clone(), *span);
                    checker.globals_ty.insert(name.clone(), inf_ty);
                    checker.globals_val.insert(name.clone(), val);
                }
            }
        }
    }

    CheckedModule {
        name: module.name.clone().unwrap_or_else(|| "main".to_owned()),
        diagnostics: checker.diagnostics,
        values: checker.globals_val,
        types: checker.globals_ty,
        def_spans: checker.def_spans,
        hovers: checker.hovers,
        defs: checker.defs,
        row_completions: checker.row_completions,
    }
}

/// Errors returned when lowering a checked `elynix-dep` module into `elynix-typed-ir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DepLowerError {
    /// Source module had parser or type/QTT/positivity diagnostics.
    HasDiagnostics(Vec<Diagnostic>),
    /// Derivation record missing required field or wrong field type.
    InvalidRecord(String),
    /// Downstream `elynix-typed-ir` policy/lowering failure.
    Ir(LoweringError),
}

fn parse_target(s: &str) -> Result<TargetTriple, DepLowerError> {
    match s {
        "x86_64-linux" => Ok(TargetTriple::X86_64Linux),
        "aarch64-linux" => Ok(TargetTriple::Aarch64Linux),
        "x86_64-elysia" => Ok(TargetTriple::X86_64Elysia),
        "aarch64-elysia" => Ok(TargetTriple::Aarch64Elysia),
        other => Err(DepLowerError::InvalidRecord(format!(
            "unsupported target triple: {other}"
        ))),
    }
}

fn parse_license(s: &str) -> Result<LicenseTag, DepLowerError> {
    match s {
        "MIT" => Ok(LicenseTag::Mit),
        "Apache-2.0" => Ok(LicenseTag::Apache2),
        "MIT OR Apache-2.0" => Ok(LicenseTag::MitOrApache2),
        "BSD-2-Clause" => Ok(LicenseTag::Bsd2),
        "BSD-3-Clause" => Ok(LicenseTag::Bsd3),
        "ISC" => Ok(LicenseTag::Isc),
        "Restricted" => Ok(LicenseTag::Restricted),
        other => Err(DepLowerError::InvalidRecord(format!(
            "unsupported license tag: {other}"
        ))),
    }
}

fn get_str_field(fields: &BTreeMap<String, Val>, name: &str) -> Result<String, DepLowerError> {
    match fields.get(name) {
        Some(Val::StrLit(s)) => Ok(s.clone()),
        Some(_) => Err(DepLowerError::InvalidRecord(format!(
            "field `{name}` must be a String"
        ))),
        None => Err(DepLowerError::InvalidRecord(format!(
            "missing required field `{name}`"
        ))),
    }
}

fn get_str_list_field(
    fields: &BTreeMap<String, Val>,
    name: &str,
) -> Result<Vec<String>, DepLowerError> {
    let Some(val) = fields.get(name) else {
        return Ok(Vec::new());
    };
    let Val::ListLit(items) = val else {
        return Err(DepLowerError::InvalidRecord(format!(
            "field `{name}` must be a List String"
        )));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Val::StrLit(s) = item else {
            return Err(DepLowerError::InvalidRecord(format!(
                "field `{name}` elements must be String"
            )));
        };
        out.push(s.clone());
    }
    Ok(out)
}

fn val_to_typed_drv(val: &Val) -> Result<Option<TypedDrv>, DepLowerError> {
    let Val::RecordVal { fields, .. } = val else {
        return Ok(None);
    };
    if !fields.contains_key("builder") || !fields.contains_key("name") {
        return Ok(None);
    }
    let name = get_str_field(fields, "name")?;
    let builder = get_str_field(fields, "builder")?;
    let target = match fields.get("target") {
        Some(Val::StrLit(s)) => parse_target(s)?,
        Some(_) => {
            return Err(DepLowerError::InvalidRecord(
                "field `target` must be a String".to_owned(),
            ));
        }
        None => TargetTriple::X86_64Elysia,
    };
    let license = match fields.get("license") {
        Some(Val::StrLit(s)) => parse_license(s)?,
        Some(_) => {
            return Err(DepLowerError::InvalidRecord(
                "field `license` must be a String".to_owned(),
            ));
        }
        None => LicenseTag::MitOrApache2,
    };
    let args = get_str_list_field(fields, "args")?;
    let out_path = match fields.get("out") {
        Some(Val::StrLit(s)) => s.clone(),
        Some(_) => {
            return Err(DepLowerError::InvalidRecord(
                "field `out` must be a String".to_owned(),
            ));
        }
        None => String::new(),
    };
    let requested_caps = match fields.get("caps") {
        Some(Val::NatLit(n)) => *n,
        Some(_) => {
            return Err(DepLowerError::InvalidRecord(
                "field `caps` must be a Nat".to_owned(),
            ));
        }
        None => 0,
    };
    let mut pci_devices = Vec::new();
    for spec in get_str_list_field(fields, "pci")? {
        let Some((v_hex, d_hex)) = spec.split_once(':') else {
            return Err(DepLowerError::InvalidRecord(format!(
                "invalid PCI id `{spec}` (expected vvvv:dddd)"
            )));
        };
        let vendor = u16::from_str_radix(v_hex, 16)
            .map_err(|_| DepLowerError::InvalidRecord(format!("invalid PCI vendor `{v_hex}`")))?;
        let device = u16::from_str_radix(d_hex, 16)
            .map_err(|_| DepLowerError::InvalidRecord(format!("invalid PCI device `{d_hex}`")))?;
        pci_devices.push((vendor, device));
    }
    let mut inputs = Vec::new();
    for dep in get_str_list_field(fields, "inputs")? {
        if let Some(rest) = dep.strip_prefix("ifd:") {
            inputs.push(InputRef::IfdForbidden {
                expr: rest.to_owned(),
            });
        } else {
            inputs.push(InputRef::PureDrvOutput {
                drv_path: dep,
                output: "out".to_owned(),
            });
        }
    }
    let mut env = BTreeMap::new();
    if let Some(ev) = fields.get("env") {
        let Val::RecordVal {
            fields: env_fields, ..
        } = ev
        else {
            return Err(DepLowerError::InvalidRecord(
                "field `env` must be a record".to_owned(),
            ));
        };
        for (k, v) in env_fields {
            let Val::StrLit(s) = v else {
                return Err(DepLowerError::InvalidRecord(format!(
                    "env field `{k}` must be a String"
                )));
            };
            env.insert(k.clone(), s.clone());
        }
    }
    Ok(Some(TypedDrv {
        name,
        target,
        license,
        builder,
        args,
        outputs: vec![DrvOutput {
            name: "out".to_owned(),
            path: out_path,
            hash_algo: String::new(),
            hash: String::new(),
        }],
        inputs,
        env,
        requested_caps,
        pci_devices,
    }))
}

/// Lowers checked record definitions carrying `name` and `builder` into a [`TypedModule`].
pub fn lower_checked_to_typed_module(
    checked: &CheckedModule,
    policy: PolicyConstraint,
) -> Result<TypedModule, DepLowerError> {
    if !checked.diagnostics.is_empty() {
        return Err(DepLowerError::HasDiagnostics(checked.diagnostics.clone()));
    }
    let mut derivations = Vec::new();
    for val in checked.values.values() {
        if let Some(drv) = val_to_typed_drv(val)? {
            derivations.push(drv);
        }
    }
    Ok(TypedModule {
        name: checked.name.clone(),
        policy,
        derivations,
    })
}

/// Lowers a checked module directly to canonical [`Derivation`]s via `elynix_typed_ir::lower_module`.
pub fn lower_checked_to_drvs(
    checked: &CheckedModule,
    policy: PolicyConstraint,
) -> Result<BTreeMap<String, Derivation>, DepLowerError> {
    let module = lower_checked_to_typed_module(checked, policy)?;
    lower_module(&module).map_err(DepLowerError::Ir)
}

/// Convenience helper for projecting a field directly from a checked top-level binding.
#[must_use]
pub fn lookup_field(checked: &CheckedModule, binding: &str, field: &str) -> Option<Val> {
    let val = checked.values.get(binding)?.clone();
    Some(project(val, field))
}
