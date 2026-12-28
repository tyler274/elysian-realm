//! Strict canonical JSON wire codec (`elynix-typed-module/v1`) for
//! exchanging [`elynix_typed_ir::TypedModule`] payloads with optional GHC
//! 9.12+ Haskell emitters without external JSON dependencies.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use elynix_drv::DrvOutput;
use elynix_typed_ir::{
    InputRef, LicenseTag, LoweringError, MAX_ENV_VARS, MAX_INPUT_REFS, MAX_MODULE_DRVS,
    MAX_OUTPUTS, PolicyConstraint, TargetTriple, TypedDrv, TypedModule,
};

/// Canonical schema version identifier required on every wire payload.
pub const SCHEMA_ID: &str = "elynix-typed-module/v1";
/// Maximum wire payload size accepted in UTF-8 bytes (`CWE-400`).
pub const MAX_WIRE_BYTES: usize = 262_144;
/// Maximum JSON object/array nesting depth (`CWE-400`).
pub const MAX_JSON_DEPTH: usize = 32;
/// Maximum single JSON string byte length (`CWE-400`).
pub const MAX_STRING_BYTES: usize = 4_096;
/// Maximum JSON value node count (`CWE-400`).
pub const MAX_JSON_NODES: usize = 16_384;

/// Structured error returned by the `elynix-hs` schema codec, GHC bridge, or oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HsBridgeError {
    /// Wire payload exceeded a size, depth, or node count limit.
    LimitExceeded(String),
    /// Malformed JSON syntax or trailing bytes.
    InvalidJson(String),
    /// Duplicate key detected in a JSON object.
    DuplicateKey(String),
    /// Schema identifier missing or unsupported.
    SchemaMismatch(String),
    /// Unknown or invalid field inside a typed-module payload.
    InvalidSchema(String),
    /// Unsafe or invalid executable/script path passed to the GHC bridge.
    InvalidPath(String),
    /// Subprocess execution failed or timed out.
    Subprocess(String),
    /// Downstream `elynix-typed-ir` lowering failed.
    Lowering(LoweringError),
    /// Differential oracle detected cross-frontend `.drv` divergence.
    OracleMismatch(String),
    /// Frontend evaluation failed.
    Frontend(String),
}

impl fmt::Display for HsBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LimitExceeded(m) => write!(f, "limit exceeded: {m}"),
            Self::InvalidJson(m) => write!(f, "invalid JSON: {m}"),
            Self::DuplicateKey(k) => write!(f, "duplicate JSON key: {k}"),
            Self::SchemaMismatch(s) => write!(f, "unsupported schema: {s}"),
            Self::InvalidSchema(m) => write!(f, "invalid typed-module schema: {m}"),
            Self::InvalidPath(p) => write!(f, "invalid bridge path: {p}"),
            Self::Subprocess(m) => write!(f, "GHC subprocess error: {m}"),
            Self::Lowering(e) => write!(f, "lowering error: {e}"),
            Self::OracleMismatch(m) => write!(f, "differential oracle mismatch: {m}"),
            Self::Frontend(m) => write!(f, "frontend error: {m}"),
        }
    }
}

impl std::error::Error for HsBridgeError {}

impl From<LoweringError> for HsBridgeError {
    fn from(value: LoweringError) -> Self {
        Self::Lowering(value)
    }
}

/// Escapes a UTF-8 string as a JSON string literal (without outer quotes).
#[must_use]
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn target_to_str(t: TargetTriple) -> &'static str {
    match t {
        TargetTriple::X86_64Linux => "x86_64-linux",
        TargetTriple::Aarch64Linux => "aarch64-linux",
        TargetTriple::X86_64Elysia => "x86_64-elysia",
        TargetTriple::Aarch64Elysia => "aarch64-elysia",
    }
}

fn parse_target(s: &str) -> Result<TargetTriple, HsBridgeError> {
    match s {
        "x86_64-linux" => Ok(TargetTriple::X86_64Linux),
        "aarch64-linux" => Ok(TargetTriple::Aarch64Linux),
        "x86_64-elysia" => Ok(TargetTriple::X86_64Elysia),
        "aarch64-elysia" => Ok(TargetTriple::Aarch64Elysia),
        other => Err(HsBridgeError::InvalidSchema(format!(
            "unsupported target: {other}"
        ))),
    }
}

fn license_to_str(l: LicenseTag) -> &'static str {
    match l {
        LicenseTag::Mit => "MIT",
        LicenseTag::Apache2 => "Apache-2.0",
        LicenseTag::MitOrApache2 => "MIT OR Apache-2.0",
        LicenseTag::Bsd2 => "BSD-2-Clause",
        LicenseTag::Bsd3 => "BSD-3-Clause",
        LicenseTag::Isc => "ISC",
        LicenseTag::Restricted => "Restricted",
    }
}

fn parse_license(s: &str) -> Result<LicenseTag, HsBridgeError> {
    match s {
        "MIT" => Ok(LicenseTag::Mit),
        "Apache-2.0" => Ok(LicenseTag::Apache2),
        "MIT OR Apache-2.0" => Ok(LicenseTag::MitOrApache2),
        "BSD-2-Clause" => Ok(LicenseTag::Bsd2),
        "BSD-3-Clause" => Ok(LicenseTag::Bsd3),
        "ISC" => Ok(LicenseTag::Isc),
        "Restricted" => Ok(LicenseTag::Restricted),
        other => Err(HsBridgeError::InvalidSchema(format!(
            "unsupported license: {other}"
        ))),
    }
}

/// Serializes a [`TypedModule`] into canonical, deterministically ordered JSON
/// conforming to [`SCHEMA_ID`].
pub fn emit_typed_module_json(module: &TypedModule) -> Result<String, HsBridgeError> {
    let mut drvs = Vec::with_capacity(module.derivations.len());
    for drv in &module.derivations {
        let mut outs: Vec<&DrvOutput> = drv.outputs.iter().collect();
        outs.sort_by(|a, b| a.name.cmp(&b.name));
        let outs_json: Vec<String> = outs
            .into_iter()
            .map(|o| {
                format!(
                    "{{\"hash\":\"{}\",\"hash_algo\":\"{}\",\"name\":\"{}\",\"path\":\"{}\"}}",
                    json_escape(&o.hash),
                    json_escape(&o.hash_algo),
                    json_escape(&o.name),
                    json_escape(&o.path),
                )
            })
            .collect();

        let mut inps: Vec<&InputRef> = drv.inputs.iter().collect();
        inps.sort();
        let inps_json: Vec<String> = inps
            .into_iter()
            .map(|i| match i {
                InputRef::PureStorePath { path, sha256_hex } => format!(
                    "{{\"kind\":\"store\",\"path\":\"{}\",\"sha256\":\"{}\"}}",
                    json_escape(path),
                    json_escape(sha256_hex),
                ),
                InputRef::PureDrvOutput { drv_path, output } => format!(
                    "{{\"drv_path\":\"{}\",\"kind\":\"drv\",\"output\":\"{}\"}}",
                    json_escape(drv_path),
                    json_escape(output),
                ),
                InputRef::IfdForbidden { expr } => {
                    format!("{{\"expr\":\"{}\",\"kind\":\"ifd\"}}", json_escape(expr))
                }
            })
            .collect();

        let args_json: Vec<String> = drv
            .args
            .iter()
            .map(|a| format!("\"{}\"", json_escape(a)))
            .collect();

        let env_json: Vec<String> = drv
            .env
            .iter()
            .map(|(k, v)| format!("\"{}\":\"{}\"", json_escape(k), json_escape(v)))
            .collect();

        let mut pci_sorted = drv.pci_devices.clone();
        pci_sorted.sort_unstable();
        let pci_json: Vec<String> = pci_sorted
            .iter()
            .map(|(v, d)| format!("\"{v:04x}:{d:04x}\""))
            .collect();

        drvs.push(format!(
            "{{\"args\":[{}],\"builder\":\"{}\",\"caps\":{},\"env\":{{{}}},\"inputs\":[{}],\"license\":\"{}\",\"name\":\"{}\",\"outputs\":[{}],\"pci\":[{}],\"target\":\"{}\"}}",
            args_json.join(","),
            json_escape(&drv.builder),
            drv.requested_caps,
            env_json.join(","),
            inps_json.join(","),
            json_escape(license_to_str(drv.license)),
            json_escape(&drv.name),
            outs_json.join(","),
            pci_json.join(","),
            json_escape(target_to_str(drv.target)),
        ));
    }

    let extra_pci: Vec<String> = module
        .policy
        .extra_denied_pci
        .iter()
        .map(|(v, d)| format!("\"{v:04x}:{d:04x}\""))
        .collect();
    let extra_segs: Vec<String> = module
        .policy
        .extra_denied_segments
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();

    let out = format!(
        "{{\"derivations\":[{}],\"name\":\"{}\",\"policy\":{{\"allow_ifd\":{},\"allowed_caps\":{},\"extra_denied_pci\":[{}],\"extra_denied_segments\":[{}],\"max_path_bytes\":{},\"require_permissive_license\":{},\"required_caps\":{}}},\"schema\":\"{}\"}}",
        drvs.join(","),
        json_escape(&module.name),
        module.policy.allow_ifd,
        module.policy.allowed_caps,
        extra_pci.join(","),
        extra_segs.join(","),
        module.policy.max_path_bytes,
        module.policy.require_permissive_license,
        module.policy.required_caps,
        SCHEMA_ID,
    );
    if out.len() > MAX_WIRE_BYTES {
        return Err(HsBridgeError::LimitExceeded(format!(
            "emitted JSON exceeds {MAX_WIRE_BYTES} bytes"
        )));
    }
    Ok(out)
}

#[derive(Debug, Clone)]
enum JVal {
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(BTreeMap<String, JVal>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    src: &'a str,
    pos: usize,
    nodes: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            src,
            pos: 0,
            nodes: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\n' | b'\r' | b'\t')
        {
            self.pos += 1;
        }
    }

    fn parse_val(&mut self, depth: usize) -> Result<JVal, HsBridgeError> {
        if depth > MAX_JSON_DEPTH {
            return Err(HsBridgeError::LimitExceeded(format!(
                "JSON nesting exceeds {MAX_JSON_DEPTH}"
            )));
        }
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err(HsBridgeError::LimitExceeded(format!(
                "JSON node count exceeds {MAX_JSON_NODES}"
            )));
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(HsBridgeError::InvalidJson("unexpected EOF".to_owned()));
        };
        match b {
            b'"' => Ok(JVal::Str(self.parse_str()?)),
            b'{' => self.parse_obj(depth + 1),
            b'[' => self.parse_arr(depth + 1),
            b't' => {
                if self.src[self.pos..].starts_with("true") {
                    self.pos += 4;
                    Ok(JVal::Bool(true))
                } else {
                    Err(HsBridgeError::InvalidJson("expected true".to_owned()))
                }
            }
            b'f' => {
                if self.src[self.pos..].starts_with("false") {
                    self.pos += 5;
                    Ok(JVal::Bool(false))
                } else {
                    Err(HsBridgeError::InvalidJson("expected false".to_owned()))
                }
            }
            b'0'..=b'9' => {
                let start = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                let n = self.src[start..self.pos]
                    .parse::<u64>()
                    .map_err(|_| HsBridgeError::InvalidJson("integer overflow".to_owned()))?;
                Ok(JVal::Num(n))
            }
            other => Err(HsBridgeError::InvalidJson(format!(
                "unexpected byte 0x{other:02x}"
            ))),
        }
    }

    fn parse_str(&mut self) -> Result<String, HsBridgeError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(HsBridgeError::InvalidJson("expected string".to_owned()));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let ch = self.src[self.pos..]
                .chars()
                .next()
                .ok_or_else(|| HsBridgeError::InvalidJson("invalid UTF-8".to_owned()))?;
            if ch == '\\' {
                self.pos += 1;
                let esc = self.src[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| HsBridgeError::InvalidJson("unterminated escape".to_owned()))?;
                self.pos += esc.len_utf8();
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err(HsBridgeError::InvalidJson("short \\u escape".to_owned()));
                        }
                        let hex = &self.src[self.pos..self.pos + 4];
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| HsBridgeError::InvalidJson("bad \\u hex".to_owned()))?;
                        let c = char::from_u32(code).ok_or_else(|| {
                            HsBridgeError::InvalidJson("invalid unicode scalar".to_owned())
                        })?;
                        out.push(c);
                        self.pos += 4;
                    }
                    _ => {
                        return Err(HsBridgeError::InvalidJson(
                            "unsupported JSON escape".to_owned(),
                        ));
                    }
                }
            } else if ch == '"' {
                self.pos += 1;
                return Ok(out);
            } else if (ch as u32) < 0x20 {
                return Err(HsBridgeError::InvalidJson(
                    "unescaped control byte in JSON string".to_owned(),
                ));
            } else {
                out.push(ch);
                self.pos += ch.len_utf8();
            }
            if out.len() > MAX_STRING_BYTES {
                return Err(HsBridgeError::LimitExceeded(format!(
                    "string exceeds {MAX_STRING_BYTES} bytes"
                )));
            }
        }
        Err(HsBridgeError::InvalidJson(
            "unterminated JSON string".to_owned(),
        ))
    }

    fn parse_arr(&mut self, depth: usize) -> Result<JVal, HsBridgeError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JVal::Arr(items));
        }
        loop {
            items.push(self.parse_val(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JVal::Arr(items));
                }
                _ => {
                    return Err(HsBridgeError::InvalidJson(
                        "expected ',' or ']' in array".to_owned(),
                    ));
                }
            }
        }
    }

    fn parse_obj(&mut self, depth: usize) -> Result<JVal, HsBridgeError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_str()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(HsBridgeError::InvalidJson(
                    "expected ':' after object key".to_owned(),
                ));
            }
            self.pos += 1;
            let val = self.parse_val(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(HsBridgeError::DuplicateKey(key));
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JVal::Obj(map));
                }
                _ => {
                    return Err(HsBridgeError::InvalidJson(
                        "expected ',' or '}' in object".to_owned(),
                    ));
                }
            }
        }
    }
}

fn check_allowed_keys(obj: &BTreeMap<String, JVal>, allowed: &[&str]) -> Result<(), HsBridgeError> {
    let set: BTreeSet<&str> = allowed.iter().copied().collect();
    for k in obj.keys() {
        if !set.contains(k.as_str()) {
            return Err(HsBridgeError::InvalidSchema(format!("unknown key `{k}`")));
        }
    }
    Ok(())
}

fn req_str<'a>(obj: &'a BTreeMap<String, JVal>, key: &str) -> Result<&'a str, HsBridgeError> {
    match obj.get(key) {
        Some(JVal::Str(s)) => Ok(s.as_str()),
        _ => Err(HsBridgeError::InvalidSchema(format!(
            "missing or non-string key `{key}`"
        ))),
    }
}

fn opt_str<'a>(obj: &'a BTreeMap<String, JVal>, key: &str) -> Result<&'a str, HsBridgeError> {
    match obj.get(key) {
        Some(JVal::Str(s)) => Ok(s.as_str()),
        None => Ok(""),
        _ => Err(HsBridgeError::InvalidSchema(format!(
            "non-string key `{key}`"
        ))),
    }
}

fn req_obj<'a>(
    obj: &'a BTreeMap<String, JVal>,
    key: &str,
) -> Result<&'a BTreeMap<String, JVal>, HsBridgeError> {
    match obj.get(key) {
        Some(JVal::Obj(m)) => Ok(m),
        _ => Err(HsBridgeError::InvalidSchema(format!(
            "missing or non-object key `{key}`"
        ))),
    }
}

fn req_arr<'a>(obj: &'a BTreeMap<String, JVal>, key: &str) -> Result<&'a [JVal], HsBridgeError> {
    match obj.get(key) {
        Some(JVal::Arr(a)) => Ok(a.as_slice()),
        _ => Err(HsBridgeError::InvalidSchema(format!(
            "missing or non-array key `{key}`"
        ))),
    }
}

fn parse_pci_pair(spec: &str) -> Result<(u16, u16), HsBridgeError> {
    let Some((v, d)) = spec.split_once(':') else {
        return Err(HsBridgeError::InvalidSchema(format!(
            "invalid PCI id `{spec}`"
        )));
    };
    if v.len() != 4 || d.len() != 4 {
        return Err(HsBridgeError::InvalidSchema(format!(
            "PCI id `{spec}` must be 4:4 hex digits"
        )));
    }
    let vendor = u16::from_str_radix(v, 16)
        .map_err(|_| HsBridgeError::InvalidSchema(format!("bad PCI vendor `{v}`")))?;
    let device = u16::from_str_radix(d, 16)
        .map_err(|_| HsBridgeError::InvalidSchema(format!("bad PCI device `{d}`")))?;
    Ok((vendor, device))
}

fn parse_policy(obj: &BTreeMap<String, JVal>) -> Result<PolicyConstraint, HsBridgeError> {
    check_allowed_keys(
        obj,
        &[
            "allow_ifd",
            "allowed_caps",
            "extra_denied_pci",
            "extra_denied_segments",
            "max_path_bytes",
            "require_permissive_license",
            "required_caps",
        ],
    )?;
    let mut policy = PolicyConstraint::default();
    if let Some(JVal::Bool(b)) = obj.get("allow_ifd") {
        policy.allow_ifd = *b;
    }
    if let Some(JVal::Num(n)) = obj.get("allowed_caps") {
        policy.allowed_caps = *n;
    }
    if let Some(JVal::Num(n)) = obj.get("required_caps") {
        policy.required_caps = *n;
    }
    if let Some(JVal::Num(n)) = obj.get("max_path_bytes") {
        policy.max_path_bytes = usize::try_from(*n)
            .unwrap_or(elynix_typed_ir::MAX_PATH_BYTES)
            .min(elynix_typed_ir::MAX_PATH_BYTES);
    }
    if let Some(JVal::Bool(b)) = obj.get("require_permissive_license") {
        policy.require_permissive_license = *b;
    }
    if let Some(JVal::Arr(arr)) = obj.get("extra_denied_pci") {
        for item in arr {
            let JVal::Str(s) = item else {
                return Err(HsBridgeError::InvalidSchema(
                    "extra_denied_pci entries must be strings".to_owned(),
                ));
            };
            policy.extra_denied_pci.push(parse_pci_pair(s)?);
        }
    }
    if let Some(JVal::Arr(arr)) = obj.get("extra_denied_segments") {
        for item in arr {
            let JVal::Str(s) = item else {
                return Err(HsBridgeError::InvalidSchema(
                    "extra_denied_segments entries must be strings".to_owned(),
                ));
            };
            policy.extra_denied_segments.push(s.clone());
        }
    }
    Ok(policy)
}

fn parse_drv(val: &JVal) -> Result<TypedDrv, HsBridgeError> {
    let JVal::Obj(obj) = val else {
        return Err(HsBridgeError::InvalidSchema(
            "derivation entry must be an object".to_owned(),
        ));
    };
    check_allowed_keys(
        obj,
        &[
            "args", "builder", "caps", "env", "inputs", "license", "name", "outputs", "pci",
            "target",
        ],
    )?;
    let name = req_str(obj, "name")?.to_owned();
    let builder = req_str(obj, "builder")?.to_owned();
    let target = parse_target(req_str(obj, "target")?)?;
    let license = parse_license(req_str(obj, "license")?)?;
    let requested_caps = match obj.get("caps") {
        Some(JVal::Num(n)) => *n,
        None => 0,
        _ => {
            return Err(HsBridgeError::InvalidSchema(
                "caps must be unsigned integer".to_owned(),
            ));
        }
    };

    let mut args = Vec::new();
    if let Some(JVal::Arr(arr)) = obj.get("args") {
        for item in arr {
            let JVal::Str(s) = item else {
                return Err(HsBridgeError::InvalidSchema(
                    "args entries must be strings".to_owned(),
                ));
            };
            args.push(s.clone());
        }
    }

    let out_arr = req_arr(obj, "outputs")?;
    if out_arr.len() > MAX_OUTPUTS {
        return Err(HsBridgeError::LimitExceeded(
            "outputs exceeds MAX_OUTPUTS".to_owned(),
        ));
    }
    let mut outputs = Vec::with_capacity(out_arr.len());
    for item in out_arr {
        let JVal::Obj(o) = item else {
            return Err(HsBridgeError::InvalidSchema(
                "output entry must be an object".to_owned(),
            ));
        };
        check_allowed_keys(o, &["hash", "hash_algo", "name", "path"])?;
        outputs.push(DrvOutput {
            name: req_str(o, "name")?.to_owned(),
            path: opt_str(o, "path")?.to_owned(),
            hash_algo: opt_str(o, "hash_algo")?.to_owned(),
            hash: opt_str(o, "hash")?.to_owned(),
        });
    }

    let mut inputs = Vec::new();
    if let Some(JVal::Arr(arr)) = obj.get("inputs") {
        if arr.len() > MAX_INPUT_REFS {
            return Err(HsBridgeError::LimitExceeded(
                "inputs exceeds MAX_INPUT_REFS".to_owned(),
            ));
        }
        for item in arr {
            let JVal::Obj(iobj) = item else {
                return Err(HsBridgeError::InvalidSchema(
                    "input entry must be an object".to_owned(),
                ));
            };
            match req_str(iobj, "kind")? {
                "store" => {
                    check_allowed_keys(iobj, &["kind", "path", "sha256"])?;
                    inputs.push(InputRef::PureStorePath {
                        path: req_str(iobj, "path")?.to_owned(),
                        sha256_hex: req_str(iobj, "sha256")?.to_owned(),
                    });
                }
                "drv" => {
                    check_allowed_keys(iobj, &["drv_path", "kind", "output"])?;
                    inputs.push(InputRef::PureDrvOutput {
                        drv_path: req_str(iobj, "drv_path")?.to_owned(),
                        output: req_str(iobj, "output")?.to_owned(),
                    });
                }
                "ifd" => {
                    check_allowed_keys(iobj, &["expr", "kind"])?;
                    inputs.push(InputRef::IfdForbidden {
                        expr: req_str(iobj, "expr")?.to_owned(),
                    });
                }
                other => {
                    return Err(HsBridgeError::InvalidSchema(format!(
                        "unknown input kind `{other}`"
                    )));
                }
            }
        }
    }

    let mut env = BTreeMap::new();
    if let Some(JVal::Obj(eobj)) = obj.get("env") {
        if eobj.len() > MAX_ENV_VARS {
            return Err(HsBridgeError::LimitExceeded(
                "env exceeds MAX_ENV_VARS".to_owned(),
            ));
        }
        for (k, v) in eobj {
            let JVal::Str(s) = v else {
                return Err(HsBridgeError::InvalidSchema(format!(
                    "env value for `{k}` must be string"
                )));
            };
            env.insert(k.clone(), s.clone());
        }
    }

    let mut pci_devices = Vec::new();
    if let Some(JVal::Arr(arr)) = obj.get("pci") {
        for item in arr {
            let JVal::Str(s) = item else {
                return Err(HsBridgeError::InvalidSchema(
                    "pci entries must be strings".to_owned(),
                ));
            };
            pci_devices.push(parse_pci_pair(s)?);
        }
    }

    Ok(TypedDrv {
        name,
        target,
        license,
        builder,
        args,
        outputs,
        inputs,
        env,
        requested_caps,
        pci_devices,
    })
}

/// Strictly parses and validates a JSON payload conforming to [`SCHEMA_ID`] into
/// a [`TypedModule`]. Rejects duplicate keys, unknown keys, trailing bytes,
/// control characters, and oversized inputs.
pub fn parse_typed_module_json(src: &str) -> Result<TypedModule, HsBridgeError> {
    if src.len() > MAX_WIRE_BYTES {
        return Err(HsBridgeError::LimitExceeded(format!(
            "wire payload exceeds {MAX_WIRE_BYTES} bytes"
        )));
    }
    let mut parser = JsonParser::new(src);
    let root = parser.parse_val(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(HsBridgeError::InvalidJson(
            "trailing bytes after root JSON value".to_owned(),
        ));
    }
    let JVal::Obj(obj) = root else {
        return Err(HsBridgeError::InvalidSchema(
            "root value must be a JSON object".to_owned(),
        ));
    };
    check_allowed_keys(&obj, &["derivations", "name", "policy", "schema"])?;
    let schema = req_str(&obj, "schema")?;
    if schema != SCHEMA_ID {
        return Err(HsBridgeError::SchemaMismatch(schema.to_owned()));
    }
    let name = req_str(&obj, "name")?.to_owned();
    let policy = match obj.get("policy") {
        Some(_) => parse_policy(req_obj(&obj, "policy")?)?,
        None => PolicyConstraint::default(),
    };
    let drv_arr = req_arr(&obj, "derivations")?;
    if drv_arr.len() > MAX_MODULE_DRVS {
        return Err(HsBridgeError::LimitExceeded(
            "derivations exceeds MAX_MODULE_DRVS".to_owned(),
        ));
    }
    let mut derivations = Vec::with_capacity(drv_arr.len());
    for item in drv_arr {
        derivations.push(parse_drv(item)?);
    }
    Ok(TypedModule {
        name,
        policy,
        derivations,
    })
}
