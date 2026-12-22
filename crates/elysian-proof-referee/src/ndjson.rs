//! Parser for `lean4export` NDJSON format version `3.1.0`.
//!
//! Operates strictly on serialized export data without executing `.olean`
//! files, `lakefile.lean` scripts, or Lean elaborator metaprograms.

use std::collections::{BTreeMap, BTreeSet};

use crate::json::{JsonError, JsonValue, parse_json};

/// Required `lean4export` NDJSON format version string.
pub const SUPPORTED_FORMAT_VERSION: &str = "3.1.0";

/// Maximum depth allowed while normalizing expressions or universe levels.
pub const MAX_EXPR_DEPTH: usize = 256;

/// Universe level AST node in a `lean4export` `3.1.0` export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Level {
    /// Universe zero (`0` / `Prop`).
    Zero,
    /// Successor universe (`l + 1`).
    Succ(usize),
    /// Maximum universe (`max l1 l2`).
    Max(usize, usize),
    /// Impredicative maximum universe (`imax l1 l2`).
    Imax(usize, usize),
    /// Named universe parameter (index into the name table).
    Param(usize),
}

/// Literal expression constant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Literal {
    /// Arbitrary-precision decimal natural literal (stored verbatim).
    Nat(String),
    /// UTF-8 string literal.
    Str(String),
}

/// Lean kernel expression node in a `lean4export` `3.1.0` export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// De Bruijn bound variable index.
    Bvar(u64),
    /// `Sort u` (level index).
    Sort(usize),
    /// Constant reference (`name` index, universe level indices).
    Const {
        /// Index into the name table.
        name: usize,
        /// Universe instantiation level indices.
        levels: Vec<usize>,
    },
    /// Function application `fn arg`.
    App {
        /// Function expression index.
        func: usize,
        /// Argument expression index.
        arg: usize,
    },
    /// Lambda abstraction `fun (name : type) => body`.
    Lam {
        /// Binder name index (erased during alpha normalization).
        binder_name: usize,
        /// Binder type expression index.
        binder_type: usize,
        /// Lambda body expression index.
        body: usize,
    },
    /// Dependent product `forall (name : type), body`.
    ForallE {
        /// Binder name index (erased during alpha normalization).
        binder_name: usize,
        /// Binder type expression index.
        binder_type: usize,
        /// Body expression index.
        body: usize,
    },
    /// Let-binding `let name : type := value in body`.
    LetE {
        /// Binder name index (erased during alpha normalization).
        binder_name: usize,
        /// Binding type expression index.
        value_type: usize,
        /// Bound value expression index.
        value: usize,
        /// Body expression index.
        body: usize,
    },
    /// Literal constant.
    Lit(Literal),
    /// Metadata wrapper (stripped during alpha normalization).
    Mdata {
        /// Inner expression index.
        expr: usize,
    },
    /// Structure projection `structName.idx struct`.
    Proj {
        /// Structure type name index.
        type_name: usize,
        /// Zero-based field index.
        idx: u64,
        /// Target structure expression index.
        struct_expr: usize,
    },
}

/// Declaration kind in a `lean4export` `3.1.0` export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeclKind {
    /// Postulated axiom (`axiom`).
    Axiom,
    /// Executable or logical definition (`def`).
    Def,
    /// Proof-irrelevant theorem (`thm`).
    Theorem,
    /// Opaque constant (`opaque`).
    Opaque,
    /// Inductive type declaration (`inductive`).
    Inductive,
    /// Quotient primitive (`quot`).
    Quot,
}

impl DeclKind {
    /// Returns the canonical lowercase label for reports.
    pub const fn as_str(self) -> &'static str {
        match self {
            DeclKind::Axiom => "axiom",
            DeclKind::Def => "def",
            DeclKind::Theorem => "thm",
            DeclKind::Opaque => "opaque",
            DeclKind::Inductive => "inductive",
            DeclKind::Quot => "quot",
        }
    }
}

/// Parsed top-level declaration record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declaration {
    /// Fully qualified Lean constant name.
    pub name: String,
    /// Declaration kind.
    pub kind: DeclKind,
    /// Ordered universe parameter names.
    pub level_params: Vec<String>,
    /// Type expression index in [`ExportArtifact::exprs`].
    pub type_expr: usize,
    /// Optional proof/value expression index.
    pub value_expr: Option<usize>,
    /// Whether Lean flagged this declaration as unsafe.
    pub is_unsafe: bool,
    /// Direct constant dependencies referenced by type, value, or `deps`.
    pub deps: BTreeSet<String>,
}

/// Parsed `lean4export` NDJSON `3.1.0` artifact.
#[derive(Clone, Debug, Default)]
pub struct ExportArtifact {
    /// Format version confirmed from header (`"3.1.0"`).
    pub format_version: String,
    /// Optional Lean toolchain version from header metadata.
    pub lean_version: Option<String>,
    /// Resolved name table indexed by `in`.
    pub names: BTreeMap<usize, String>,
    /// Universe level table indexed by `il`.
    pub levels: BTreeMap<usize, Level>,
    /// Expression table indexed by `ie`.
    pub exprs: BTreeMap<usize, Expr>,
    /// Top-level declarations keyed by fully qualified name.
    pub decls: BTreeMap<String, Declaration>,
}

/// Errors produced when parsing or verifying a `lean4export` artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefereeError {
    /// Malformed JSON on a 1-based NDJSON line.
    Json {
        /// 1-based NDJSON line number.
        line: usize,
        /// Underlying JSON parser error.
        error: JsonError,
    },
    /// First non-empty line did not contain a `meta` format header.
    MissingMetaHeader,
    /// Header format version did not equal `"3.1.0"`.
    UnsupportedFormatVersion(String),
    /// Referenced index was missing from `names`, `levels`, or `exprs`.
    UnknownIndex {
        /// Table name (`name`, `level`, or `expr`).
        table: &'static str,
        /// Missing numeric index.
        index: usize,
    },
    /// Duplicate name/level/expr index or duplicate declaration name.
    DuplicateEntry {
        /// Entry category.
        kind: &'static str,
        /// Entry identifier.
        id: String,
    },
    /// Required field was absent or had an unexpected JSON type.
    MissingOrInvalidField {
        /// 1-based NDJSON line number.
        line: usize,
        /// Field name.
        field: &'static str,
    },
    /// Unknown record discriminant on a 1-based NDJSON line.
    UnknownRecordKind {
        /// 1-based NDJSON line number.
        line: usize,
        /// Encountered key or kind.
        detail: String,
    },
    /// Expression or universe recursion exceeded [`MAX_EXPR_DEPTH`].
    DepthExceeded,
    /// Cyclic declaration dependency detected.
    CycleDetected(Vec<String>),
    /// Unpermitted axiom encountered in closure.
    ForbiddenAxiom {
        /// Axiom name outside the allowlist.
        axiom: String,
        /// Theorem whose closure pulls in `axiom`.
        theorem: String,
    },
    /// Challenge theorem is absent from the solution export.
    MissingTheorem(String),
    /// Challenge theorem declaration kind or structural statement differed.
    StatementMismatch {
        /// Target theorem name.
        theorem: String,
        /// Human-readable mismatch reason.
        reason: String,
    },
}

impl core::fmt::Display for RefereeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RefereeError::Json { line, error } => {
                write!(f, "NDJSON line {line}: {error}")
            }
            RefereeError::MissingMetaHeader => {
                write!(f, "missing required lean4export meta header")
            }
            RefereeError::UnsupportedFormatVersion(v) => {
                write!(
                    f,
                    "unsupported lean4export format version '{v}' (expected {SUPPORTED_FORMAT_VERSION})"
                )
            }
            RefereeError::UnknownIndex { table, index } => {
                write!(f, "unknown {table} index {index}")
            }
            RefereeError::DuplicateEntry { kind, id } => {
                write!(f, "duplicate {kind} entry '{id}'")
            }
            RefereeError::MissingOrInvalidField { line, field } => {
                write!(f, "NDJSON line {line}: missing or invalid field '{field}'")
            }
            RefereeError::UnknownRecordKind { line, detail } => {
                write!(f, "NDJSON line {line}: unknown record kind '{detail}'")
            }
            RefereeError::DepthExceeded => {
                write!(f, "expression or level depth exceeded {MAX_EXPR_DEPTH}")
            }
            RefereeError::CycleDetected(cycle) => {
                write!(f, "cyclic declaration dependency: {}", cycle.join(" -> "))
            }
            RefereeError::ForbiddenAxiom { axiom, theorem } => {
                write!(f, "forbidden axiom '{axiom}' reachable from '{theorem}'")
            }
            RefereeError::MissingTheorem(name) => {
                write!(f, "challenge theorem '{name}' missing from solution")
            }
            RefereeError::StatementMismatch { theorem, reason } => {
                write!(f, "statement mismatch for '{theorem}': {reason}")
            }
        }
    }
}

fn req_obj<'a>(
    v: &'a JsonValue,
    line: usize,
    field: &'static str,
) -> Result<&'a BTreeMap<String, JsonValue>, RefereeError> {
    v.as_object()
        .ok_or(RefereeError::MissingOrInvalidField { line, field })
}

fn req_usize(
    obj: &BTreeMap<String, JsonValue>,
    line: usize,
    field: &'static str,
) -> Result<usize, RefereeError> {
    obj.get(field)
        .and_then(JsonValue::as_usize)
        .ok_or(RefereeError::MissingOrInvalidField { line, field })
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    line: usize,
    field: &'static str,
) -> Result<&'a str, RefereeError> {
    obj.get(field)
        .and_then(JsonValue::as_str)
        .ok_or(RefereeError::MissingOrInvalidField { line, field })
}

fn opt_usize_vec(
    obj: &BTreeMap<String, JsonValue>,
    line: usize,
    field: &'static str,
) -> Result<Vec<usize>, RefereeError> {
    let Some(val) = obj.get(field) else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or(RefereeError::MissingOrInvalidField { line, field })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(
            item.as_usize()
                .ok_or(RefereeError::MissingOrInvalidField { line, field })?,
        );
    }
    Ok(out)
}

fn resolve_name(names: &BTreeMap<usize, String>, idx: usize) -> Result<String, RefereeError> {
    names.get(&idx).cloned().ok_or(RefereeError::UnknownIndex {
        table: "name",
        index: idx,
    })
}

/// Parses a complete `lean4export` NDJSON `3.1.0` document into an [`ExportArtifact`].
pub fn parse_ndjson(input: &str) -> Result<ExportArtifact, RefereeError> {
    let mut artifact = ExportArtifact::default();
    // Seed name 0 as anonymous empty name per lean4export convention.
    artifact.names.insert(0, String::new());
    // Seed level 0 as Level.zero per lean4export convention.
    artifact.levels.insert(0, Level::Zero);

    let mut saw_meta = false;

    for (zero_idx, raw_line) in input.lines().enumerate() {
        let line_no = zero_idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val = parse_json(trimmed).map_err(|error| RefereeError::Json {
            line: line_no,
            error,
        })?;
        let obj = req_obj(&val, line_no, "<root>")?;

        if !saw_meta {
            let meta_val = obj.get("meta").ok_or(RefereeError::MissingMetaHeader)?;
            let meta_obj = req_obj(meta_val, line_no, "meta")?;
            let format_val = meta_obj
                .get("format")
                .ok_or(RefereeError::MissingOrInvalidField {
                    line: line_no,
                    field: "format",
                })?;
            let format_obj = req_obj(format_val, line_no, "format")?;
            let version = req_str(format_obj, line_no, "version")?;
            if version != SUPPORTED_FORMAT_VERSION {
                return Err(RefereeError::UnsupportedFormatVersion(version.to_string()));
            }
            artifact.format_version = version.to_string();
            artifact.lean_version = meta_obj
                .get("lean")
                .and_then(JsonValue::as_object)
                .and_then(|l| l.get("version"))
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned);
            saw_meta = true;
            continue;
        }

        if let Some(in_idx_val) = obj.get("in") {
            let idx = in_idx_val
                .as_usize()
                .ok_or(RefereeError::MissingOrInvalidField {
                    line: line_no,
                    field: "in",
                })?;
            let resolved = if let Some(s_obj) = obj.get("str").and_then(JsonValue::as_object) {
                let pre = req_usize(s_obj, line_no, "pre")?;
                let seg = req_str(s_obj, line_no, "str")?;
                let parent = resolve_name(&artifact.names, pre)?;
                if parent.is_empty() {
                    seg.to_string()
                } else {
                    format!("{parent}.{seg}")
                }
            } else if let Some(n_obj) = obj.get("num").and_then(JsonValue::as_object) {
                let pre = req_usize(n_obj, line_no, "pre")?;
                let seg = req_str(n_obj, line_no, "i")?;
                let parent = resolve_name(&artifact.names, pre)?;
                if parent.is_empty() {
                    seg.to_string()
                } else {
                    format!("{parent}.{seg}")
                }
            } else {
                return Err(RefereeError::UnknownRecordKind {
                    line: line_no,
                    detail: "in".to_string(),
                });
            };
            if idx != 0 && artifact.names.contains_key(&idx) {
                return Err(RefereeError::DuplicateEntry {
                    kind: "name",
                    id: idx.to_string(),
                });
            }
            artifact.names.insert(idx, resolved);
            continue;
        }

        if let Some(il_idx_val) = obj.get("il") {
            let idx = il_idx_val
                .as_usize()
                .ok_or(RefereeError::MissingOrInvalidField {
                    line: line_no,
                    field: "il",
                })?;
            let lvl = if let Some(succ) = obj.get("succ").and_then(JsonValue::as_usize) {
                Level::Succ(succ)
            } else if let Some(arr) = obj.get("max").and_then(JsonValue::as_array) {
                if arr.len() != 2 {
                    return Err(RefereeError::MissingOrInvalidField {
                        line: line_no,
                        field: "max",
                    });
                }
                let a = arr[0]
                    .as_usize()
                    .ok_or(RefereeError::MissingOrInvalidField {
                        line: line_no,
                        field: "max",
                    })?;
                let b = arr[1]
                    .as_usize()
                    .ok_or(RefereeError::MissingOrInvalidField {
                        line: line_no,
                        field: "max",
                    })?;
                Level::Max(a, b)
            } else if let Some(arr) = obj.get("imax").and_then(JsonValue::as_array) {
                if arr.len() != 2 {
                    return Err(RefereeError::MissingOrInvalidField {
                        line: line_no,
                        field: "imax",
                    });
                }
                let a = arr[0]
                    .as_usize()
                    .ok_or(RefereeError::MissingOrInvalidField {
                        line: line_no,
                        field: "imax",
                    })?;
                let b = arr[1]
                    .as_usize()
                    .ok_or(RefereeError::MissingOrInvalidField {
                        line: line_no,
                        field: "imax",
                    })?;
                Level::Imax(a, b)
            } else if let Some(p) = obj.get("param").and_then(JsonValue::as_usize) {
                Level::Param(p)
            } else if obj.contains_key("zero") {
                Level::Zero
            } else {
                return Err(RefereeError::UnknownRecordKind {
                    line: line_no,
                    detail: "il".to_string(),
                });
            };
            if idx != 0 && artifact.levels.contains_key(&idx) {
                return Err(RefereeError::DuplicateEntry {
                    kind: "level",
                    id: idx.to_string(),
                });
            }
            artifact.levels.insert(idx, lvl);
            continue;
        }

        if let Some(ie_idx_val) = obj.get("ie") {
            let idx = ie_idx_val
                .as_usize()
                .ok_or(RefereeError::MissingOrInvalidField {
                    line: line_no,
                    field: "ie",
                })?;
            let expr = parse_expr_record(obj, line_no)?;
            if artifact.exprs.contains_key(&idx) {
                return Err(RefereeError::DuplicateEntry {
                    kind: "expr",
                    id: idx.to_string(),
                });
            }
            artifact.exprs.insert(idx, expr);
            continue;
        }

        if let Some(decl_val) = obj.get("axiom") {
            let decl = parse_decl(&artifact.names, decl_val, DeclKind::Axiom, line_no)?;
            insert_decl(&mut artifact, decl)?;
        } else if let Some(decl_val) = obj.get("def") {
            let decl = parse_decl(&artifact.names, decl_val, DeclKind::Def, line_no)?;
            insert_decl(&mut artifact, decl)?;
        } else if let Some(decl_val) = obj.get("thm") {
            let decl = parse_decl(&artifact.names, decl_val, DeclKind::Theorem, line_no)?;
            insert_decl(&mut artifact, decl)?;
        } else if let Some(decl_val) = obj.get("opaque") {
            let decl = parse_decl(&artifact.names, decl_val, DeclKind::Opaque, line_no)?;
            insert_decl(&mut artifact, decl)?;
        } else if let Some(decl_val) = obj.get("inductive") {
            let decl = parse_decl(&artifact.names, decl_val, DeclKind::Inductive, line_no)?;
            insert_decl(&mut artifact, decl)?;
        } else if let Some(decl_val) = obj.get("quot") {
            let decl = parse_decl(&artifact.names, decl_val, DeclKind::Quot, line_no)?;
            insert_decl(&mut artifact, decl)?;
        } else {
            let key = obj.keys().next().cloned().unwrap_or_default();
            return Err(RefereeError::UnknownRecordKind {
                line: line_no,
                detail: key,
            });
        }
    }

    if !saw_meta {
        return Err(RefereeError::MissingMetaHeader);
    }

    // Collect transitive constant references from every declaration's type and value.
    let names = artifact.names.clone();
    let exprs = artifact.exprs.clone();
    for decl in artifact.decls.values_mut() {
        collect_expr_deps(&names, &exprs, decl.type_expr, &mut decl.deps)?;
        if let Some(v_idx) = decl.value_expr {
            collect_expr_deps(&names, &exprs, v_idx, &mut decl.deps)?;
        }
    }

    Ok(artifact)
}

fn parse_expr_record(obj: &BTreeMap<String, JsonValue>, line: usize) -> Result<Expr, RefereeError> {
    if let Some(bvar) = obj.get("bvar").and_then(JsonValue::as_u64) {
        return Ok(Expr::Bvar(bvar));
    }
    if let Some(sort) = obj.get("sort").and_then(JsonValue::as_usize) {
        return Ok(Expr::Sort(sort));
    }
    if let Some(c_obj) = obj.get("const").and_then(JsonValue::as_object) {
        let name = req_usize(c_obj, line, "name")?;
        let levels = opt_usize_vec(c_obj, line, "us")?;
        return Ok(Expr::Const { name, levels });
    }
    if let Some(a_obj) = obj.get("app").and_then(JsonValue::as_object) {
        let func = req_usize(a_obj, line, "fn")?;
        let arg = req_usize(a_obj, line, "arg")?;
        return Ok(Expr::App { func, arg });
    }
    if let Some(l_obj) = obj.get("lam").and_then(JsonValue::as_object) {
        let binder_name = l_obj.get("name").and_then(JsonValue::as_usize).unwrap_or(0);
        let binder_type = req_usize(l_obj, line, "type")?;
        let body = req_usize(l_obj, line, "body")?;
        return Ok(Expr::Lam {
            binder_name,
            binder_type,
            body,
        });
    }
    if let Some(f_obj) = obj.get("forallE").and_then(JsonValue::as_object) {
        let binder_name = f_obj.get("name").and_then(JsonValue::as_usize).unwrap_or(0);
        let binder_type = req_usize(f_obj, line, "type")?;
        let body = req_usize(f_obj, line, "body")?;
        return Ok(Expr::ForallE {
            binder_name,
            binder_type,
            body,
        });
    }
    if let Some(le_obj) = obj.get("letE").and_then(JsonValue::as_object) {
        let binder_name = le_obj
            .get("name")
            .and_then(JsonValue::as_usize)
            .unwrap_or(0);
        let value_type = req_usize(le_obj, line, "type")?;
        let value = req_usize(le_obj, line, "value")?;
        let body = req_usize(le_obj, line, "body")?;
        return Ok(Expr::LetE {
            binder_name,
            value_type,
            value,
            body,
        });
    }
    if let Some(lit_obj) = obj.get("lit").and_then(JsonValue::as_object) {
        if let Some(nat) = lit_obj.get("natVal").and_then(JsonValue::as_str) {
            return Ok(Expr::Lit(Literal::Nat(nat.to_string())));
        }
        if let Some(nat_n) = lit_obj.get("natVal").and_then(JsonValue::as_u64) {
            return Ok(Expr::Lit(Literal::Nat(nat_n.to_string())));
        }
        if let Some(s) = lit_obj.get("strVal").and_then(JsonValue::as_str) {
            return Ok(Expr::Lit(Literal::Str(s.to_string())));
        }
        return Err(RefereeError::MissingOrInvalidField { line, field: "lit" });
    }
    if let Some(m_obj) = obj.get("mdata").and_then(JsonValue::as_object) {
        let expr = req_usize(m_obj, line, "expr")?;
        return Ok(Expr::Mdata { expr });
    }
    if let Some(p_obj) = obj.get("proj").and_then(JsonValue::as_object) {
        let type_name = req_usize(p_obj, line, "typeName")?;
        let idx = p_obj
            .get("idx")
            .and_then(JsonValue::as_u64)
            .ok_or(RefereeError::MissingOrInvalidField { line, field: "idx" })?;
        let struct_expr = req_usize(p_obj, line, "struct")?;
        return Ok(Expr::Proj {
            type_name,
            idx,
            struct_expr,
        });
    }
    Err(RefereeError::UnknownRecordKind {
        line,
        detail: "ie".to_string(),
    })
}

fn parse_decl(
    names: &BTreeMap<usize, String>,
    val: &JsonValue,
    kind: DeclKind,
    line: usize,
) -> Result<Declaration, RefereeError> {
    let obj = req_obj(val, line, kind.as_str())?;
    let name_idx = req_usize(obj, line, "name")?;
    let name = resolve_name(names, name_idx)?;
    let level_param_ids = opt_usize_vec(obj, line, "levelParams")?;
    let mut level_params = Vec::with_capacity(level_param_ids.len());
    for pid in level_param_ids {
        level_params.push(resolve_name(names, pid)?);
    }
    let type_expr = req_usize(obj, line, "type")?;
    let value_expr = match obj.get("value") {
        Some(v) => Some(v.as_usize().ok_or(RefereeError::MissingOrInvalidField {
            line,
            field: "value",
        })?),
        None => None,
    };
    let is_unsafe = obj
        .get("isUnsafe")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let mut deps = BTreeSet::new();
    if let Some(d_arr) = obj.get("deps").and_then(JsonValue::as_array) {
        for item in d_arr {
            if let Some(idx) = item.as_usize() {
                deps.insert(resolve_name(names, idx)?);
            } else if let Some(s) = item.as_str() {
                deps.insert(s.to_string());
            } else {
                return Err(RefereeError::MissingOrInvalidField {
                    line,
                    field: "deps",
                });
            }
        }
    }
    Ok(Declaration {
        name,
        kind,
        level_params,
        type_expr,
        value_expr,
        is_unsafe,
        deps,
    })
}

fn insert_decl(artifact: &mut ExportArtifact, decl: Declaration) -> Result<(), RefereeError> {
    if artifact.decls.contains_key(&decl.name) {
        return Err(RefereeError::DuplicateEntry {
            kind: "declaration",
            id: decl.name,
        });
    }
    artifact.decls.insert(decl.name.clone(), decl);
    Ok(())
}

/// Iterative expression traversal extracting every referenced constant name.
fn collect_expr_deps(
    names: &BTreeMap<usize, String>,
    exprs: &BTreeMap<usize, Expr>,
    root: usize,
    out: &mut BTreeSet<String>,
) -> Result<(), RefereeError> {
    let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
    let mut visited: BTreeSet<usize> = BTreeSet::new();
    while let Some((idx, depth)) = stack.pop() {
        if depth > MAX_EXPR_DEPTH {
            return Err(RefereeError::DepthExceeded);
        }
        if !visited.insert(idx) {
            continue;
        }
        let expr = exprs.get(&idx).ok_or(RefereeError::UnknownIndex {
            table: "expr",
            index: idx,
        })?;
        match expr {
            Expr::Bvar(_) | Expr::Sort(_) | Expr::Lit(_) => {}
            Expr::Const { name, .. } => {
                out.insert(resolve_name(names, *name)?);
            }
            Expr::App { func, arg } => {
                stack.push((*func, depth + 1));
                stack.push((*arg, depth + 1));
            }
            Expr::Lam {
                binder_type, body, ..
            }
            | Expr::ForallE {
                binder_type, body, ..
            } => {
                stack.push((*binder_type, depth + 1));
                stack.push((*body, depth + 1));
            }
            Expr::LetE {
                value_type,
                value,
                body,
                ..
            } => {
                stack.push((*value_type, depth + 1));
                stack.push((*value, depth + 1));
                stack.push((*body, depth + 1));
            }
            Expr::Mdata { expr } => {
                stack.push((*expr, depth + 1));
            }
            Expr::Proj {
                type_name,
                struct_expr,
                ..
            } => {
                out.insert(resolve_name(names, *type_name)?);
                stack.push((*struct_expr, depth + 1));
            }
        }
    }
    Ok(())
}
