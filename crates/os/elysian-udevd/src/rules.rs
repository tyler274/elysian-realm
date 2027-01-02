//! Clean-room declarative `.rules` parser and bounded evaluator.
//!
//! Shell execution directives (`RUN`, `PROGRAM`, `IMPORT`) fail closed with
//! `UdevError::DisallowedDirective`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::UdevError;
use crate::devnode::{DEVNODE_MODE_MASK, validate_devnode_path};
use crate::sysfs::SysfsDevice;
use crate::uevent::{Uevent, validate_prop_key, validate_prop_value};

/// Maximum byte size of a parsed rules file.
pub const MAX_RULES_BYTES: usize = 65_536;
/// Maximum number of rules in one `RuleSet`.
pub const MAX_RULES: usize = 1_024;
/// Maximum comma-separated tokens allowed on one rule line.
pub const MAX_RULE_TOKENS: usize = 32;
/// Maximum matcher steps allowed for one glob evaluation.
pub const MAX_GLOB_STEPS: usize = 4_096;
/// Maximum number of tags attached to a device by rules.
pub const MAX_TAGS: usize = 64;
/// Maximum number of `/dev` symlinks attached to a device by rules.
pub const MAX_DEVLINKS: usize = 64;
/// Maximum number of `ENV{...}` assignments produced by rules.
pub const MAX_ENV_OVERRIDES: usize = 128;

/// Match operators in declarative udev rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchOp {
    /// Equality match (`==`).
    Eq,
    /// Inequality match (`!=`).
    Ne,
}

/// Assignment operators in declarative udev rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssignOp {
    /// Overwrite value (`=`).
    Set,
    /// Append value (`+=`).
    Append,
    /// Set final immutable value (`:=`).
    SetFinal,
}

/// One match clause on a declarative rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleMatch {
    /// Clause key (for example `SUBSYSTEM`, `KERNEL`, `ENV{ID_FS_LABEL}`).
    pub key: String,
    /// Comparison operator.
    pub op: MatchOp,
    /// Glob pattern matched against the device field.
    pub pattern: String,
}

/// One assignment clause on a declarative rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleAssign {
    /// Assignment key (for example `SYMLINK`, `MODE`, `TAG`, `ENV{FOO}`).
    pub key: String,
    /// Assignment operator.
    pub op: AssignOp,
    /// Assigned string value.
    pub value: String,
}

/// One parsed declarative rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Zero or more match clauses (all must match).
    pub matches: Vec<RuleMatch>,
    /// One or more assignment clauses applied when all matches succeed.
    pub assigns: Vec<RuleAssign>,
}

/// Outcome produced by evaluating a `RuleSet` against a device and uevent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleOutcome {
    /// Optional `/dev`-relative device node override (`NAME`).
    pub name: Option<String>,
    /// Optional octal permissions mode (`MODE`, masked to `0o777`).
    pub mode: Option<u32>,
    /// Optional owner name (`OWNER`).
    pub owner: Option<String>,
    /// Optional group name (`GROUP`).
    pub group: Option<String>,
    /// `/dev`-relative symlinks requested (`SYMLINK`).
    pub symlinks: Vec<String>,
    /// Device tags requested (`TAG`).
    pub tags: Vec<String>,
    /// `ENV{key}` assignments requested.
    pub env: BTreeMap<String, String>,
    /// Keys locked by `:=`.
    pub final_keys: Vec<String>,
    /// Number of rules that matched.
    pub matched_rules: usize,
}

/// Bounded iterative glob matcher (`*`, `?`) with explicit step limit
/// to prevent catastrophic backtracking.
pub fn glob_match_bounded(pattern: &str, text: &str, max_steps: usize) -> Result<bool, UdevError> {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    let mut steps = 0usize;

    while ti < t.len() {
        steps += 1;
        if steps > max_steps {
            return Err(UdevError::LimitExceeded(
                "glob matcher step budget exceeded",
            ));
        }
        if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return Ok(false);
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        steps += 1;
        if steps > max_steps {
            return Err(UdevError::LimitExceeded(
                "glob matcher step budget exceeded",
            ));
        }
        pi += 1;
    }
    Ok(pi == p.len())
}

fn validate_owner_group(val: &str) -> Result<(), UdevError> {
    if val.is_empty() || val.len() > 64 {
        return Err(UdevError::InvalidRule("owner/group length out of bounds"));
    }
    if !val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(UdevError::InvalidRule("owner/group contains invalid byte"));
    }
    Ok(())
}

fn split_tokens(line: &str) -> Result<Vec<&str>, UdevError> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut start = 0usize;
    let mut in_quote = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' && in_quote {
            escaped = true;
            continue;
        }
        if b == b'"' {
            in_quote = !in_quote;
        } else if b == b',' && !in_quote {
            let tok = line[start..i].trim();
            if !tok.is_empty() {
                out.push(tok);
                if out.len() > MAX_RULE_TOKENS {
                    return Err(UdevError::LimitExceeded("too many tokens in rule"));
                }
            }
            start = i + 1;
        }
    }
    if in_quote {
        return Err(UdevError::InvalidRule("unterminated quote in rule"));
    }
    let tail = line[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
        if out.len() > MAX_RULE_TOKENS {
            return Err(UdevError::LimitExceeded("too many tokens in rule"));
        }
    }
    Ok(out)
}

fn unquote(raw: &str) -> Result<String, UdevError> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .ok_or(UdevError::InvalidRule("rule value must be double-quoted"))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let next = chars
                .next()
                .ok_or(UdevError::InvalidRule("dangling escape in rule value"))?;
            out.push(next);
        } else {
            out.push(ch);
        }
    }
    if out.bytes().any(|b| b == 0) {
        return Err(UdevError::InvalidRule("rule value contains NUL byte"));
    }
    Ok(out)
}

fn parse_clause(tok: &str) -> Result<Result<RuleMatch, RuleAssign>, UdevError> {
    let parsed = if let Some((k, v)) = tok.split_once("==") {
        Ok((k.trim(), "==", v.trim()))
    } else if let Some((k, v)) = tok.split_once("!=") {
        Ok((k.trim(), "!=", v.trim()))
    } else if let Some((k, v)) = tok.split_once("+=") {
        Err((k.trim(), "+=", v.trim()))
    } else if let Some((k, v)) = tok.split_once(":=") {
        Err((k.trim(), ":=", v.trim()))
    } else if let Some((k, v)) = tok.split_once('=') {
        Err((k.trim(), "=", v.trim()))
    } else {
        return Err(UdevError::InvalidRule("missing operator in rule clause"));
    };

    match parsed {
        Ok((key, op_str, raw_val)) => {
            if key.is_empty() {
                return Err(UdevError::InvalidRule("empty rule match key"));
            }
            let val = unquote(raw_val)?;
            let op = match op_str {
                "==" => MatchOp::Eq,
                _ => MatchOp::Ne,
            };
            Ok(Ok(RuleMatch {
                key: key.to_string(),
                op,
                pattern: val,
            }))
        }
        Err((key, op_str, raw_val)) => {
            if key.is_empty() {
                return Err(UdevError::InvalidRule("empty rule assign key"));
            }
            if key == "RUN"
                || key.starts_with("RUN{")
                || key == "PROGRAM"
                || key == "IMPORT"
                || key.starts_with("IMPORT{")
            {
                return Err(UdevError::DisallowedDirective(
                    "shell execution directives are disabled",
                ));
            }
            let val = unquote(raw_val)?;
            let op = match op_str {
                "+=" => AssignOp::Append,
                ":=" => AssignOp::SetFinal,
                _ => AssignOp::Set,
            };
            match key {
                "MODE" => {
                    let parsed_mode = u32::from_str_radix(val.trim_start_matches('0'), 8)
                        .or_else(|_| {
                            if val == "0" || val == "0000" {
                                Ok(0)
                            } else {
                                Err(())
                            }
                        })
                        .map_err(|_| UdevError::InvalidRule("invalid octal MODE"))?;
                    if parsed_mode > DEVNODE_MODE_MASK {
                        return Err(UdevError::InvalidMode(parsed_mode));
                    }
                }
                "OWNER" | "GROUP" => validate_owner_group(&val)?,
                "NAME" | "SYMLINK" => validate_devnode_path(&val)?,
                "TAG" => validate_prop_key(&val)?,
                k if k.starts_with("ENV{") && k.ends_with('}') => {
                    let env_k = &k[4..k.len() - 1];
                    validate_prop_key(env_k)?;
                    validate_prop_value(&val)?;
                }
                "OPTIONS" => validate_prop_value(&val)?,
                _ => return Err(UdevError::InvalidRule("unsupported rule assignment key")),
            }
            Ok(Err(RuleAssign {
                key: key.to_string(),
                op,
                value: val,
            }))
        }
    }
}

/// Ordered collection of validated declarative rules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleSet {
    rules: Vec<Rule>,
}

impl RuleSet {
    /// Parses a `.rules` document into a bounded `RuleSet`.
    pub fn parse(src: &str) -> Result<Self, UdevError> {
        if src.len() > MAX_RULES_BYTES {
            return Err(UdevError::LimitExceeded("rules file exceeds maximum size"));
        }
        let mut rules = Vec::new();
        for raw_line in src.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if rules.len() >= MAX_RULES {
                return Err(UdevError::LimitExceeded("too many rules in ruleset"));
            }
            let tokens = split_tokens(line)?;
            let mut matches = Vec::new();
            let mut assigns = Vec::new();
            for tok in tokens {
                match parse_clause(tok)? {
                    Ok(m) => matches.push(m),
                    Err(a) => assigns.push(a),
                }
            }
            if assigns.is_empty() {
                return Err(UdevError::InvalidRule("rule has no assignment clause"));
            }
            rules.push(Rule { matches, assigns });
        }
        Ok(Self { rules })
    }

    /// Returns the number of parsed rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Returns `true` if no rules are present.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Appends rules from `other`, failing closed if the merged set exceeds `MAX_RULES`.
    pub fn extend(&mut self, other: RuleSet) -> Result<(), UdevError> {
        if self.rules.len().saturating_add(other.rules.len()) > MAX_RULES {
            return Err(UdevError::LimitExceeded("merged ruleset exceeds MAX_RULES"));
        }
        self.rules.extend(other.rules);
        Ok(())
    }

    /// Evaluates all rules in order against `device` and `uevent`.
    pub fn evaluate(
        &self,
        device: &SysfsDevice,
        uevent: &Uevent,
    ) -> Result<RuleOutcome, UdevError> {
        let mut outcome = RuleOutcome::default();
        for rule in &self.rules {
            let mut matched = true;
            for m in &rule.matches {
                let actual = lookup_match_value(&m.key, device, uevent, &outcome);
                let hit = match actual {
                    Some(v) => glob_match_bounded(&m.pattern, v, MAX_GLOB_STEPS)?,
                    None => false,
                };
                let ok = match m.op {
                    MatchOp::Eq => hit,
                    MatchOp::Ne => !hit,
                };
                if !ok {
                    matched = false;
                    break;
                }
            }
            if !matched {
                continue;
            }
            outcome.matched_rules += 1;
            for a in &rule.assigns {
                if outcome.final_keys.iter().any(|k| k == &a.key) {
                    continue;
                }
                match a.key.as_str() {
                    "NAME" => outcome.name = Some(a.value.clone()),
                    "MODE" => {
                        let mode = if a.value == "0" || a.value == "0000" {
                            0
                        } else {
                            u32::from_str_radix(a.value.trim_start_matches('0'), 8)
                                .map_err(|_| UdevError::InvalidRule("invalid octal MODE"))?
                        };
                        if mode > DEVNODE_MODE_MASK {
                            return Err(UdevError::InvalidMode(mode));
                        }
                        outcome.mode = Some(mode);
                    }
                    "OWNER" => outcome.owner = Some(a.value.clone()),
                    "GROUP" => outcome.group = Some(a.value.clone()),
                    "SYMLINK" => {
                        if a.op == AssignOp::Set || a.op == AssignOp::SetFinal {
                            outcome.symlinks.clear();
                        }
                        if !outcome.symlinks.iter().any(|s| s == &a.value) {
                            if outcome.symlinks.len() >= MAX_DEVLINKS {
                                return Err(UdevError::LimitExceeded("too many SYMLINK entries"));
                            }
                            outcome.symlinks.push(a.value.clone());
                        }
                    }
                    "TAG" => {
                        if a.op == AssignOp::Set || a.op == AssignOp::SetFinal {
                            outcome.tags.clear();
                        }
                        if !outcome.tags.iter().any(|t| t == &a.value) {
                            if outcome.tags.len() >= MAX_TAGS {
                                return Err(UdevError::LimitExceeded("too many TAG entries"));
                            }
                            outcome.tags.push(a.value.clone());
                        }
                    }
                    k if k.starts_with("ENV{") && k.ends_with('}') => {
                        let env_k = &k[4..k.len() - 1];
                        if !outcome.env.contains_key(env_k)
                            && outcome.env.len() >= MAX_ENV_OVERRIDES
                        {
                            return Err(UdevError::LimitExceeded("too many ENV overrides"));
                        }
                        outcome.env.insert(env_k.to_string(), a.value.clone());
                    }
                    _ => {}
                }
                if a.op == AssignOp::SetFinal {
                    outcome.final_keys.push(a.key.clone());
                }
            }
        }
        Ok(outcome)
    }
}

fn lookup_match_value<'a>(
    key: &str,
    device: &'a SysfsDevice,
    uevent: &'a Uevent,
    outcome: &'a RuleOutcome,
) -> Option<&'a str> {
    match key {
        "ACTION" => Some(uevent.action.as_str()),
        "DEVPATH" => Some(device.devpath.as_str()),
        "KERNEL" => Some(device.sysname()),
        "SUBSYSTEM" => Some(device.subsystem.as_str()),
        "DEVTYPE" => device.devtype.as_deref().or(uevent.devtype.as_deref()),
        "DRIVER" => device.driver.as_deref(),
        k if k.starts_with("ENV{") && k.ends_with('}') => {
            let env_k = &k[4..k.len() - 1];
            outcome
                .env
                .get(env_k)
                .map(String::as_str)
                .or_else(|| uevent.properties.get(env_k).map(String::as_str))
                .or_else(|| device.properties.get(env_k).map(String::as_str))
        }
        k if k.starts_with("ATTR{") && k.ends_with('}') => {
            let attr_k = &k[5..k.len() - 1];
            device.sysattrs.get(attr_k).map(String::as_str)
        }
        _ => None,
    }
}

/// Loads and merges all regular `.rules` files inside `dir` in deterministic
/// lexicographic filename order, rejecting symlinks and oversized files.
pub fn load_rules_dir(dir: &Path) -> Result<RuleSet, UdevError> {
    let meta = fs::symlink_metadata(dir).map_err(|e| UdevError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(UdevError::InvalidPath(
            "rules directory must be a real directory",
        ));
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| UdevError::Io(e.to_string()))? {
        let entry = entry.map_err(|e| UdevError::Io(e.to_string()))?;
        let path = entry.path();
        let emeta = fs::symlink_metadata(&path).map_err(|e| UdevError::Io(e.to_string()))?;
        if emeta.file_type().is_symlink() {
            return Err(UdevError::InvalidPath(
                "symlink rejected in rules directory",
            ));
        }
        if !emeta.file_type().is_file() {
            continue;
        }
        let is_rules = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext == "rules");
        if !is_rules {
            continue;
        }
        if emeta.len() > MAX_RULES_BYTES as u64 {
            return Err(UdevError::LimitExceeded("rules file exceeds maximum size"));
        }
        files.push(path);
    }
    files.sort();
    let mut merged = RuleSet::default();
    for file in files {
        let content = fs::read_to_string(&file).map_err(|e| UdevError::Io(e.to_string()))?;
        let parsed = RuleSet::parse(&content)?;
        merged.extend(parsed)?;
    }
    Ok(merged)
}
