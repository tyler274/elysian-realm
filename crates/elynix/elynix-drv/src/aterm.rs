//! Canonical Nix ATerm `.drv` parser, lossless serializer, and DAG validator.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Errors returned while parsing or validating a derivation ATerm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrvError {
    /// Unexpected end of input while parsing.
    UnexpectedEof,
    /// Expected a specific character or keyword at byte offset.
    Expected {
        /// What the parser expected.
        expected: &'static str,
        /// Byte offset where the mismatch occurred.
        offset: usize,
    },
    /// Invalid string escape sequence at offset.
    InvalidEscape(usize),
    /// Trailing bytes remained after the closing `)` of `Derive(...)`.
    TrailingBytes(usize),
    /// A derivation declared duplicate output names.
    DuplicateOutput(String),
    /// An input derivation referenced in the DAG is missing from the supplied map.
    MissingInputDrv(String),
    /// A cycle was detected in the derivation dependency graph.
    CycleDetected(String),
    /// Derivation inputs or outputs were not sorted canonically.
    UnsortedField(&'static str),
}

impl fmt::Display for DrvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => write!(f, "unexpected EOF in ATerm derivation"),
            Self::Expected { expected, offset } => {
                write!(f, "expected {expected} at offset {offset}")
            }
            Self::InvalidEscape(off) => write!(f, "invalid string escape at offset {off}"),
            Self::TrailingBytes(off) => write!(f, "trailing bytes at offset {off}"),
            Self::DuplicateOutput(o) => write!(f, "duplicate derivation output: {o}"),
            Self::MissingInputDrv(p) => write!(f, "missing input derivation: {p}"),
            Self::CycleDetected(p) => write!(f, "cycle detected in derivation DAG at {p}"),
            Self::UnsortedField(field) => write!(f, "unsorted derivation field: {field}"),
        }
    }
}

impl std::error::Error for DrvError {}

/// Single output declaration inside a Nix derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrvOutput {
    /// Output name (for example `"out"`, `"dev"`, `"lib"`).
    pub name: String,
    /// Output store path (empty for content-addressed / floating outputs).
    pub path: String,
    /// Hash algorithm for fixed-output derivations (e.g. `"sha256"`, `"r:sha256"`).
    pub hash_algo: String,
    /// Expected hex/base32 hash digest for fixed-output derivations.
    pub hash: String,
}

/// Input derivation reference (`("path.drv", ["out", ...])`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputDrv {
    /// Store path to the input `.drv` file.
    pub path: String,
    /// Requested output names of the input derivation.
    pub outputs: Vec<String>,
}

/// Single key/value pair in the derivation environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvVar {
    /// Environment variable name.
    pub key: String,
    /// Environment variable value.
    pub value: String,
}

/// Parsed canonical Nix derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derivation {
    /// Declared outputs (canonically sorted by name).
    pub outputs: Vec<DrvOutput>,
    /// Input derivations (canonically sorted by path).
    pub input_drvs: Vec<InputDrv>,
    /// Input store source paths (canonically sorted).
    pub input_srcs: Vec<String>,
    /// Target system platform string (e.g. `"x86_64-linux"`).
    pub platform: String,
    /// Builder executable path.
    pub builder: String,
    /// Builder argument list.
    pub args: Vec<String>,
    /// Environment variables (canonically sorted by key).
    pub env: Vec<EnvVar>,
}

impl Derivation {
    /// Return `true` if this is a fixed-output derivation (`out` has `hash_algo` and `hash`).
    #[must_use]
    pub fn is_fixed_output(&self) -> bool {
        self.outputs.len() == 1
            && self.outputs[0].name == "out"
            && !self.outputs[0].hash_algo.is_empty()
            && !self.outputs[0].hash.is_empty()
    }

    /// Return `true` if `__structuredAttrs` is set to `"1"`.
    #[must_use]
    pub fn is_structured_attrs(&self) -> bool {
        self.env
            .iter()
            .any(|e| e.key == "__structuredAttrs" && e.value == "1")
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8, label: &'static str) -> Result<(), DrvError> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(_) => Err(DrvError::Expected {
                expected: label,
                offset: self.pos,
            }),
            None => Err(DrvError::UnexpectedEof),
        }
    }

    fn expect_lit(&mut self, lit: &'static str) -> Result<(), DrvError> {
        let lb = lit.as_bytes();
        if self.bytes.len().saturating_sub(self.pos) < lb.len() {
            return Err(DrvError::UnexpectedEof);
        }
        if &self.bytes[self.pos..self.pos + lb.len()] != lb {
            return Err(DrvError::Expected {
                expected: lit,
                offset: self.pos,
            });
        }
        self.pos += lb.len();
        Ok(())
    }

    fn parse_string(&mut self) -> Result<String, DrvError> {
        self.expect_byte(b'"', "\"")?;
        let mut out = Vec::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            if b == b'"' {
                return String::from_utf8(out).map_err(|_| DrvError::InvalidEscape(self.pos));
            }
            if b == b'\\' {
                let esc = self.peek().ok_or(DrvError::UnexpectedEof)?;
                self.pos += 1;
                let decoded = match esc {
                    b'\\' => b'\\',
                    b'"' => b'"',
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    _ => return Err(DrvError::InvalidEscape(self.pos - 1)),
                };
                out.push(decoded);
            } else {
                out.push(b);
            }
        }
        Err(DrvError::UnexpectedEof)
    }

    fn parse_list<T, F>(&mut self, mut parse_elem: F) -> Result<Vec<T>, DrvError>
    where
        F: FnMut(&mut Self) -> Result<T, DrvError>,
    {
        self.expect_byte(b'[', "[")?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            items.push(parse_elem(self)?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                Some(_) => {
                    return Err(DrvError::Expected {
                        expected: "',' or ']'",
                        offset: self.pos,
                    });
                }
                None => return Err(DrvError::UnexpectedEof),
            }
        }
        Ok(items)
    }

    fn parse_output(&mut self) -> Result<DrvOutput, DrvError> {
        self.expect_byte(b'(', "(")?;
        let name = self.parse_string()?;
        self.expect_byte(b',', ",")?;
        let path = self.parse_string()?;
        self.expect_byte(b',', ",")?;
        let hash_algo = self.parse_string()?;
        self.expect_byte(b',', ",")?;
        let hash = self.parse_string()?;
        self.expect_byte(b')', ")")?;
        Ok(DrvOutput {
            name,
            path,
            hash_algo,
            hash,
        })
    }

    fn parse_input_drv(&mut self) -> Result<InputDrv, DrvError> {
        self.expect_byte(b'(', "(")?;
        let path = self.parse_string()?;
        self.expect_byte(b',', ",")?;
        let outputs = self.parse_list(Self::parse_string)?;
        self.expect_byte(b')', ")")?;
        Ok(InputDrv { path, outputs })
    }

    fn parse_env_var(&mut self) -> Result<EnvVar, DrvError> {
        self.expect_byte(b'(', "(")?;
        let key = self.parse_string()?;
        self.expect_byte(b',', ",")?;
        let value = self.parse_string()?;
        self.expect_byte(b')', ")")?;
        Ok(EnvVar { key, value })
    }
}

/// Parse a canonical Nix ATerm derivation string.
pub fn parse_drv(src: &str) -> Result<Derivation, DrvError> {
    let mut p = Parser::new(src);
    p.expect_lit("Derive(")?;
    let outputs = p.parse_list(Parser::parse_output)?;
    p.expect_byte(b',', ",")?;
    let input_drvs = p.parse_list(Parser::parse_input_drv)?;
    p.expect_byte(b',', ",")?;
    let input_srcs = p.parse_list(Parser::parse_string)?;
    p.expect_byte(b',', ",")?;
    let platform = p.parse_string()?;
    p.expect_byte(b',', ",")?;
    let builder = p.parse_string()?;
    p.expect_byte(b',', ",")?;
    let args = p.parse_list(Parser::parse_string)?;
    p.expect_byte(b',', ",")?;
    let env = p.parse_list(Parser::parse_env_var)?;
    p.expect_byte(b')', ")")?;
    if p.pos != p.bytes.len() {
        return Err(DrvError::TrailingBytes(p.pos));
    }

    let mut seen_out = BTreeSet::new();
    for o in &outputs {
        if !seen_out.insert(&o.name) {
            return Err(DrvError::DuplicateOutput(o.name.clone()));
        }
    }

    Ok(Derivation {
        outputs,
        input_drvs,
        input_srcs,
        platform,
        builder,
        args,
        env,
    })
}

fn write_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Serialize a [`Derivation`] back into canonical Nix ATerm syntax.
#[must_use]
pub fn to_aterm(drv: &Derivation) -> String {
    let mut out = String::from("Derive([");
    for (i, o) in drv.outputs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('(');
        write_escaped(&mut out, &o.name);
        out.push(',');
        write_escaped(&mut out, &o.path);
        out.push(',');
        write_escaped(&mut out, &o.hash_algo);
        out.push(',');
        write_escaped(&mut out, &o.hash);
        out.push(')');
    }
    out.push_str("],[");
    for (i, inp) in drv.input_drvs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('(');
        write_escaped(&mut out, &inp.path);
        out.push_str(",[");
        for (j, o) in inp.outputs.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            write_escaped(&mut out, o);
        }
        out.push_str("])");
    }
    out.push_str("],[");
    for (i, src) in drv.input_srcs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_escaped(&mut out, src);
    }
    out.push_str("],");
    write_escaped(&mut out, &drv.platform);
    out.push(',');
    write_escaped(&mut out, &drv.builder);
    out.push_str(",[");
    for (i, arg) in drv.args.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_escaped(&mut out, arg);
    }
    out.push_str("],[");
    for (i, ev) in drv.env.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('(');
        write_escaped(&mut out, &ev.key);
        out.push(',');
        write_escaped(&mut out, &ev.value);
        out.push(')');
    }
    out.push_str("])");
    out
}

/// Validate that a collection of derivations forms an acyclic, canonically sorted DAG.
pub fn validate_dag(drvs: &BTreeMap<String, Derivation>) -> Result<(), DrvError> {
    for (path, drv) in drvs {
        for pair in drv.outputs.windows(2) {
            if pair[0].name >= pair[1].name {
                return Err(DrvError::UnsortedField("outputs"));
            }
        }
        for pair in drv.input_drvs.windows(2) {
            if pair[0].path >= pair[1].path {
                return Err(DrvError::UnsortedField("inputDrvs"));
            }
        }
        for pair in drv.input_srcs.windows(2) {
            if pair[0] >= pair[1] {
                return Err(DrvError::UnsortedField("inputSrcs"));
            }
        }
        for pair in drv.env.windows(2) {
            if pair[0].key >= pair[1].key {
                return Err(DrvError::UnsortedField("env"));
            }
        }
        for inp in &drv.input_drvs {
            if !drvs.contains_key(&inp.path) {
                return Err(DrvError::MissingInputDrv(format!("{path} -> {}", inp.path)));
            }
        }
    }

    let mut state: BTreeMap<&str, u8> = BTreeMap::new(); // 0=unvisited, 1=visiting, 2=done
    fn dfs<'a>(
        node: &'a str,
        drvs: &'a BTreeMap<String, Derivation>,
        state: &mut BTreeMap<&'a str, u8>,
    ) -> Result<(), DrvError> {
        match state.get(node).copied().unwrap_or(0) {
            1 => return Err(DrvError::CycleDetected(node.to_owned())),
            2 => return Ok(()),
            _ => {}
        }
        state.insert(node, 1);
        if let Some(drv) = drvs.get(node) {
            for inp in &drv.input_drvs {
                dfs(&inp.path, drvs, state)?;
            }
        }
        state.insert(node, 2);
        Ok(())
    }
    for path in drvs.keys() {
        dfs(path, drvs, &mut state)?;
    }
    Ok(())
}
