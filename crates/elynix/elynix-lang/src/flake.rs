//! Helpers for inspecting `flake.nix` ASTs and parsing `flake.lock` JSON.

use std::collections::BTreeMap;

use crate::ast::{AttrKey, Binding, Expr, ExprKind, ParamPattern, StringPart};
use crate::{DEFAULT_MAX_DEPTH, LangError, LangErrorKind, Span, parse_expr};

/// High-level metadata extracted from a `flake.nix` expression.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FlakeMetadata {
    /// Optional top-level `description` string.
    pub description: Option<String>,
    /// Declared inputs keyed by input name.
    pub inputs: BTreeMap<String, FlakeInput>,
    /// Parameter names declared on the `outputs` function (if it is an attr pattern).
    pub output_inputs: Vec<String>,
}

/// A single declared input inside `flake.nix`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FlakeInput {
    /// Optional input URL string.
    pub url: Option<String>,
    /// Whether `flake = false` was specified (defaults to `None` when omitted).
    pub flake: Option<bool>,
    /// Optional `inputs.<name>.follows` target string.
    pub follows: Option<String>,
}

/// Extracts metadata from `flake.nix` source text.
///
/// # Errors
/// Returns [`LangError`] if the source fails to parse or its top-level value is
/// not an attribute set.
pub fn parse_flake_metadata(src: &str) -> Result<FlakeMetadata, LangError> {
    let expr = parse_expr(src)?;
    extract_flake_metadata(&expr)
}

/// Extracts metadata from a parsed `flake.nix` AST.
///
/// # Errors
/// Returns [`LangError`] if `expr` is not an attribute set.
pub fn extract_flake_metadata(expr: &Expr) -> Result<FlakeMetadata, LangError> {
    let ExprKind::Attrs(set) = &expr.kind else {
        return Err(LangError::new(
            LangErrorKind::Flake,
            expr.span,
            "flake.nix top-level expression must be an attribute set",
        ));
    };

    let mut meta = FlakeMetadata::default();
    for binding in &set.bindings {
        let Binding::Attr { path, value, .. } = binding else {
            continue;
        };
        if path.is_empty() {
            continue;
        }
        let Some(AttrKey::Static(head)) = path.first() else {
            continue;
        };
        match head.as_str() {
            "description" if path.len() == 1 => {
                meta.description = as_static_string(value);
            }
            "inputs" => {
                apply_input_binding(&mut meta.inputs, &path[1..], value);
            }
            "outputs" if path.len() == 1 => {
                if let ExprKind::Lambda(lam) = &value.kind
                    && let ParamPattern::Attrs { formals, .. } = &lam.param
                {
                    meta.output_inputs = formals.iter().map(|f| f.name.clone()).collect();
                }
            }
            _ => {}
        }
    }
    Ok(meta)
}

fn apply_input_binding(inputs: &mut BTreeMap<String, FlakeInput>, path: &[AttrKey], value: &Expr) {
    match path {
        [] => {
            if let ExprKind::Attrs(inner) = &value.kind {
                for b in &inner.bindings {
                    if let Binding::Attr {
                        path: p, value: v, ..
                    } = b
                    {
                        apply_input_binding(inputs, p, v);
                    }
                }
            }
        }
        [AttrKey::Static(name)] => {
            let entry = inputs.entry(name.clone()).or_default();
            if let Some(u) = as_static_string(value) {
                entry.url = Some(u);
            } else if let ExprKind::Attrs(inner) = &value.kind {
                for b in &inner.bindings {
                    if let Binding::Attr {
                        path: p, value: v, ..
                    } = b
                    {
                        apply_input_field(entry, p, v);
                    }
                }
            }
        }
        [AttrKey::Static(name), rest @ ..] => {
            let entry = inputs.entry(name.clone()).or_default();
            apply_input_field(entry, rest, value);
        }
        _ => {}
    }
}

fn apply_input_field(entry: &mut FlakeInput, path: &[AttrKey], value: &Expr) {
    match path {
        [AttrKey::Static(field)] if field == "url" => {
            entry.url = as_static_string(value);
        }
        [AttrKey::Static(field)] if field == "flake" => {
            entry.flake = as_static_bool(value);
        }
        [AttrKey::Static(field)] if field == "follows" => {
            entry.follows = as_static_string(value);
        }
        _ => {}
    }
}

fn as_static_string(expr: &Expr) -> Option<String> {
    match &expr.kind {
        ExprKind::Str(parts) if parts.is_empty() => Some(String::new()),
        ExprKind::Str(parts) if parts.len() == 1 => match &parts[0] {
            StringPart::Text(t) => Some(t.clone()),
            StringPart::Interp(_) => None,
        },
        _ => None,
    }
}

fn as_static_bool(expr: &Expr) -> Option<bool> {
    match &expr.kind {
        ExprKind::Ident(s) if s == "true" => Some(true),
        ExprKind::Ident(s) if s == "false" => Some(false),
        _ => None,
    }
}

/// Parsed representation of a Nix `flake.lock` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlakeLock {
    /// Lockfile format version (typically 7).
    pub version: u64,
    /// Name of the root node (typically `"root"`).
    pub root: String,
    /// Named nodes in the lock graph.
    pub nodes: BTreeMap<String, FlakeLockNode>,
}

/// Single node in a `flake.lock` graph.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FlakeLockNode {
    /// Resolved input edges (maps input name to node key).
    pub inputs: BTreeMap<String, String>,
    /// Locked source metadata (absent on the root node).
    pub locked: Option<LockedRef>,
    /// Whether the locked source is a flake (defaults to `true` when absent).
    pub flake: bool,
}

/// Locked revision and narHash fields for a `flake.lock` node.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LockedRef {
    /// Flake reference type (e.g. `"github"`, `"path"`, `"git"`).
    pub kind: Option<String>,
    /// Optional repository owner.
    pub owner: Option<String>,
    /// Optional repository name.
    pub repo: Option<String>,
    /// Optional commit revision.
    pub rev: Option<String>,
    /// Optional SRI `narHash`.
    pub nar_hash: Option<String>,
    /// Optional `lastModified` UNIX timestamp.
    pub last_modified: Option<u64>,
}

/// Parses a `flake.lock` JSON string into a [`FlakeLock`].
///
/// # Errors
/// Returns [`LangError`] if the JSON is malformed or missing required lockfile fields.
pub fn parse_flake_lock(src: &str) -> Result<FlakeLock, LangError> {
    let mut reader = JsonReader::new(src, DEFAULT_MAX_DEPTH);
    let val = reader.parse_value()?;
    reader.skip_ws();
    if reader.pos != reader.bytes.len() {
        return Err(LangError::new(
            LangErrorKind::Flake,
            Span::new(reader.pos, reader.bytes.len()),
            "trailing data after flake.lock JSON",
        ));
    }
    let Some(root_obj) = val.as_obj() else {
        return Err(LangError::new(
            LangErrorKind::Flake,
            Span::new(0, src.len()),
            "flake.lock top-level value must be a JSON object",
        ));
    };
    let version = root_obj
        .get("version")
        .and_then(JsonVal::as_u64)
        .ok_or_else(|| {
            LangError::new(
                LangErrorKind::Flake,
                Span::new(0, 0),
                "flake.lock missing integer `version`",
            )
        })?;
    let root = root_obj
        .get("root")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| {
            LangError::new(
                LangErrorKind::Flake,
                Span::new(0, 0),
                "flake.lock missing string `root`",
            )
        })?
        .to_string();
    let nodes_obj = root_obj
        .get("nodes")
        .and_then(JsonVal::as_obj)
        .ok_or_else(|| {
            LangError::new(
                LangErrorKind::Flake,
                Span::new(0, 0),
                "flake.lock missing object `nodes`",
            )
        })?;

    let mut nodes = BTreeMap::new();
    for (name, node_val) in nodes_obj {
        let Some(node_obj) = node_val.as_obj() else {
            return Err(LangError::new(
                LangErrorKind::Flake,
                Span::new(0, 0),
                format!("flake.lock node `{name}` must be an object"),
            ));
        };
        let mut inputs = BTreeMap::new();
        if let Some(in_obj) = node_obj.get("inputs").and_then(JsonVal::as_obj) {
            for (k, v) in in_obj {
                if let Some(target) = v.as_str() {
                    inputs.insert(k.clone(), target.to_string());
                } else if let Some(arr) = v.as_arr() {
                    // Follows paths are arrays of strings; join with `/`.
                    let joined: Vec<&str> = arr.iter().filter_map(JsonVal::as_str).collect();
                    inputs.insert(k.clone(), joined.join("/"));
                }
            }
        }
        let locked = node_obj
            .get("locked")
            .and_then(JsonVal::as_obj)
            .map(|l| LockedRef {
                kind: l
                    .get("type")
                    .and_then(JsonVal::as_str)
                    .map(ToOwned::to_owned),
                owner: l
                    .get("owner")
                    .and_then(JsonVal::as_str)
                    .map(ToOwned::to_owned),
                repo: l
                    .get("repo")
                    .and_then(JsonVal::as_str)
                    .map(ToOwned::to_owned),
                rev: l
                    .get("rev")
                    .and_then(JsonVal::as_str)
                    .map(ToOwned::to_owned),
                nar_hash: l
                    .get("narHash")
                    .and_then(JsonVal::as_str)
                    .map(ToOwned::to_owned),
                last_modified: l.get("lastModified").and_then(JsonVal::as_u64),
            });
        let flake = node_obj
            .get("flake")
            .and_then(JsonVal::as_bool)
            .unwrap_or(true);
        nodes.insert(
            name.clone(),
            FlakeLockNode {
                inputs,
                locked,
                flake,
            },
        );
    }

    Ok(FlakeLock {
        version,
        root,
        nodes,
    })
}

enum JsonVal {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            Self::Obj(m) => Some(m),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Arr(a) => Some(a),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Num(n) => Some(*n),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

struct JsonReader<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    max_depth: usize,
}

impl<'a> JsonReader<'a> {
    fn new(src: &'a str, max_depth: usize) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
            max_depth,
        }
    }

    fn err(&self, msg: &str) -> LangError {
        LangError::new(LangErrorKind::Flake, Span::new(self.pos, self.pos), msg)
    }

    fn skip_ws(&mut self) {
        while self
            .bytes
            .get(self.pos)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<JsonVal, LangError> {
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(self.err("unexpected EOF in flake.lock JSON"));
        };
        match b {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => Ok(JsonVal::Str(self.parse_str()?)),
            b't' => self.expect_lit(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonVal::Bool(false)),
            b'n' => self.expect_lit(b"null", JsonVal::Null),
            b'0'..=b'9' | b'-' => self.parse_num(),
            _ => Err(self.err("unexpected token in flake.lock JSON")),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, LangError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_obj(&mut self) -> Result<JsonVal, LangError> {
        if self.depth >= self.max_depth {
            return Err(LangError::new(
                LangErrorKind::MaxDepthExceeded,
                Span::new(self.pos, self.pos),
                "flake.lock JSON nesting depth exceeded",
            ));
        }
        self.depth += 1;
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_str()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(self.err("expected `:` in JSON object"));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err(self.err("expected `,` or `}` in JSON object")),
            }
        }
    }

    fn parse_arr(&mut self) -> Result<JsonVal, LangError> {
        if self.depth >= self.max_depth {
            return Err(LangError::new(
                LangErrorKind::MaxDepthExceeded,
                Span::new(self.pos, self.pos),
                "flake.lock JSON nesting depth exceeded",
            ));
        }
        self.depth += 1;
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err(self.err("expected `,` or `]` in JSON array")),
            }
        }
    }

    fn parse_str(&mut self) -> Result<String, LangError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(self.err("expected JSON string"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| self.err("unterminated escape in JSON string"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = self
                            .src
                            .get(self.pos..self.pos + 4)
                            .ok_or_else(|| self.err("short unicode escape"))?;
                        self.pos += 4;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| self.err("invalid unicode escape"))?;
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.err("invalid escape in JSON string")),
                }
            } else {
                let ch = self.src[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| self.err("invalid UTF-8 in JSON string"))?;
                self.pos += ch.len_utf8();
                out.push(ch);
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_num(&mut self) -> Result<JsonVal, LangError> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while self
            .bytes
            .get(self.pos)
            .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
        {
            self.pos += 1;
        }
        let s = &self.src[start..self.pos];
        // Non-integer or negative values are stored as 0 since flake.lock only uses u64 fields.
        let n = s.parse::<u64>().unwrap_or(0);
        Ok(JsonVal::Num(n))
    }
}
