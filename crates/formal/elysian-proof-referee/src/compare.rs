//! Structural Challenge-vs-Solution theorem comparator.
//!
//! Normalizes declarations to a canonical `pp.all`-equivalent de Bruijn form:
//! universe parameter names map to positional indices, binder names are erased,
//! and `mdata` wrappers are stripped. This ensures renamed binders or extra
//! helper lemmas cannot break valid proofs or conceal weakened statements.

use std::collections::BTreeMap;

use crate::ndjson::{
    DeclKind, Declaration, ExportArtifact, Expr, Level, Literal, MAX_EXPR_DEPTH, RefereeError,
};

/// Alpha-normalized universe level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanonLevel {
    /// Universe zero.
    Zero,
    /// Successor universe.
    Succ(Box<CanonLevel>),
    /// Maximum of two universes.
    Max(Box<CanonLevel>, Box<CanonLevel>),
    /// Impredicative maximum of two universes.
    Imax(Box<CanonLevel>, Box<CanonLevel>),
    /// Positional index in `levelParams` (alpha-equivalent across renames).
    Param(usize),
    /// Non-parameter named universe (preserved verbatim).
    Named(String),
}

/// Alpha-normalized expression with erased binder names and `mdata`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanonExpr {
    /// De Bruijn bound variable index.
    Bvar(u64),
    /// `Sort u`.
    Sort(CanonLevel),
    /// Constant reference with resolved name and normalized levels.
    Const(String, Vec<CanonLevel>),
    /// Function application.
    App(Box<CanonExpr>, Box<CanonExpr>),
    /// Lambda abstraction (binder name erased).
    Lam(Box<CanonExpr>, Box<CanonExpr>),
    /// Dependent product (binder name erased).
    ForallE(Box<CanonExpr>, Box<CanonExpr>),
    /// Let expression (binder name erased).
    LetE(Box<CanonExpr>, Box<CanonExpr>, Box<CanonExpr>),
    /// Literal constant.
    Lit(Literal),
    /// Structure projection.
    Proj(String, u64, Box<CanonExpr>),
}

/// Canonicalized statement signature of one declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonStatement {
    /// Declaration kind (e.g. `thm` cannot be replaced by `axiom`).
    pub kind: DeclKind,
    /// Number of universe parameters.
    pub level_param_count: usize,
    /// Alpha-normalized type expression.
    pub normalized_type: CanonExpr,
}

/// Normalizes a universe level using positional parameter indices.
pub fn normalize_level(
    artifact: &ExportArtifact,
    param_map: &BTreeMap<String, usize>,
    level_idx: usize,
    depth: usize,
) -> Result<CanonLevel, RefereeError> {
    if depth > MAX_EXPR_DEPTH {
        return Err(RefereeError::DepthExceeded);
    }
    let lvl = artifact
        .levels
        .get(&level_idx)
        .ok_or(RefereeError::UnknownIndex {
            table: "level",
            index: level_idx,
        })?;
    match lvl {
        Level::Zero => Ok(CanonLevel::Zero),
        Level::Succ(inner) => Ok(CanonLevel::Succ(Box::new(normalize_level(
            artifact,
            param_map,
            *inner,
            depth + 1,
        )?))),
        Level::Max(a, b) => Ok(CanonLevel::Max(
            Box::new(normalize_level(artifact, param_map, *a, depth + 1)?),
            Box::new(normalize_level(artifact, param_map, *b, depth + 1)?),
        )),
        Level::Imax(a, b) => Ok(CanonLevel::Imax(
            Box::new(normalize_level(artifact, param_map, *a, depth + 1)?),
            Box::new(normalize_level(artifact, param_map, *b, depth + 1)?),
        )),
        Level::Param(name_idx) => {
            let name = artifact
                .names
                .get(name_idx)
                .ok_or(RefereeError::UnknownIndex {
                    table: "name",
                    index: *name_idx,
                })?;
            if let Some(&pos) = param_map.get(name) {
                Ok(CanonLevel::Param(pos))
            } else {
                Ok(CanonLevel::Named(name.clone()))
            }
        }
    }
}

/// Normalizes an expression to canonical alpha-equivalent structure.
pub fn normalize_expr(
    artifact: &ExportArtifact,
    param_map: &BTreeMap<String, usize>,
    expr_idx: usize,
    depth: usize,
) -> Result<CanonExpr, RefereeError> {
    if depth > MAX_EXPR_DEPTH {
        return Err(RefereeError::DepthExceeded);
    }
    let expr = artifact
        .exprs
        .get(&expr_idx)
        .ok_or(RefereeError::UnknownIndex {
            table: "expr",
            index: expr_idx,
        })?;
    match expr {
        Expr::Bvar(i) => Ok(CanonExpr::Bvar(*i)),
        Expr::Sort(lvl) => Ok(CanonExpr::Sort(normalize_level(
            artifact,
            param_map,
            *lvl,
            depth + 1,
        )?)),
        Expr::Const { name, levels } => {
            let cname = artifact.names.get(name).ok_or(RefereeError::UnknownIndex {
                table: "name",
                index: *name,
            })?;
            let mut norm_lvls = Vec::with_capacity(levels.len());
            for &l in levels {
                norm_lvls.push(normalize_level(artifact, param_map, l, depth + 1)?);
            }
            Ok(CanonExpr::Const(cname.clone(), norm_lvls))
        }
        Expr::App { func, arg } => Ok(CanonExpr::App(
            Box::new(normalize_expr(artifact, param_map, *func, depth + 1)?),
            Box::new(normalize_expr(artifact, param_map, *arg, depth + 1)?),
        )),
        Expr::Lam {
            binder_type, body, ..
        } => Ok(CanonExpr::Lam(
            Box::new(normalize_expr(
                artifact,
                param_map,
                *binder_type,
                depth + 1,
            )?),
            Box::new(normalize_expr(artifact, param_map, *body, depth + 1)?),
        )),
        Expr::ForallE {
            binder_type, body, ..
        } => Ok(CanonExpr::ForallE(
            Box::new(normalize_expr(
                artifact,
                param_map,
                *binder_type,
                depth + 1,
            )?),
            Box::new(normalize_expr(artifact, param_map, *body, depth + 1)?),
        )),
        Expr::LetE {
            value_type,
            value,
            body,
            ..
        } => Ok(CanonExpr::LetE(
            Box::new(normalize_expr(artifact, param_map, *value_type, depth + 1)?),
            Box::new(normalize_expr(artifact, param_map, *value, depth + 1)?),
            Box::new(normalize_expr(artifact, param_map, *body, depth + 1)?),
        )),
        Expr::Lit(lit) => Ok(CanonExpr::Lit(lit.clone())),
        Expr::Mdata { expr } => normalize_expr(artifact, param_map, *expr, depth + 1),
        Expr::Proj {
            type_name,
            idx,
            struct_expr,
        } => {
            let tname = artifact
                .names
                .get(type_name)
                .ok_or(RefereeError::UnknownIndex {
                    table: "name",
                    index: *type_name,
                })?;
            Ok(CanonExpr::Proj(
                tname.clone(),
                *idx,
                Box::new(normalize_expr(
                    artifact,
                    param_map,
                    *struct_expr,
                    depth + 1,
                )?),
            ))
        }
    }
}

/// Canonicalizes a declaration's kind, universe arity, and type expression.
pub fn canonicalize_statement(
    artifact: &ExportArtifact,
    decl: &Declaration,
) -> Result<CanonStatement, RefereeError> {
    let mut param_map = BTreeMap::new();
    for (idx, pname) in decl.level_params.iter().enumerate() {
        param_map.insert(pname.clone(), idx);
    }
    let normalized_type = normalize_expr(artifact, &param_map, decl.type_expr, 0)?;
    Ok(CanonStatement {
        kind: decl.kind,
        level_param_count: decl.level_params.len(),
        normalized_type,
    })
}

/// Compares target theorems in `challenge` against declarations in `solution`.
///
/// Extra helper `def`/`thm` lemmas in `solution` are permitted, provided every
/// target theorem exists with matching kind, universe parameter arity,
/// non-unsafe status, and alpha-equivalent normalized type expression.
pub fn compare_challenge_solution(
    challenge: &ExportArtifact,
    solution: &ExportArtifact,
    targets: &[String],
) -> Result<Vec<String>, RefereeError> {
    let selected: Vec<String> = if targets.is_empty() {
        challenge
            .decls
            .values()
            .filter(|d| d.kind == DeclKind::Theorem)
            .map(|d| d.name.clone())
            .collect()
    } else {
        targets.to_vec()
    };

    for tname in &selected {
        let ch_decl = challenge
            .decls
            .get(tname)
            .ok_or_else(|| RefereeError::MissingTheorem(format!("challenge:{tname}")))?;
        let sol_decl = solution
            .decls
            .get(tname)
            .ok_or_else(|| RefereeError::MissingTheorem(tname.clone()))?;

        if sol_decl.kind != DeclKind::Theorem && ch_decl.kind == DeclKind::Theorem {
            return Err(RefereeError::StatementMismatch {
                theorem: tname.clone(),
                reason: format!(
                    "kind mismatch: challenge requires 'thm', solution provides '{}'",
                    sol_decl.kind.as_str()
                ),
            });
        }
        if sol_decl.is_unsafe {
            return Err(RefereeError::StatementMismatch {
                theorem: tname.clone(),
                reason: "solution declaration is marked unsafe".to_string(),
            });
        }

        let ch_stmt = canonicalize_statement(challenge, ch_decl)?;
        let sol_stmt = canonicalize_statement(solution, sol_decl)?;

        if ch_stmt.level_param_count != sol_stmt.level_param_count {
            return Err(RefereeError::StatementMismatch {
                theorem: tname.clone(),
                reason: format!(
                    "universe parameter arity mismatch: {} vs {}",
                    ch_stmt.level_param_count, sol_stmt.level_param_count
                ),
            });
        }
        if ch_stmt.normalized_type != sol_stmt.normalized_type {
            return Err(RefereeError::StatementMismatch {
                theorem: tname.clone(),
                reason: "normalized theorem statement differs from challenge".to_string(),
            });
        }
    }

    Ok(selected)
}
