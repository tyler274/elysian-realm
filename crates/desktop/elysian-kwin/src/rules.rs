//! Declarative KWin-style window rules matcher and symlink-safe loader.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::geometry::{QuickTileZone, Rect};
use crate::workspace::{ActivityId, DesktopId, StackLayer, Window};
use crate::{KwinError, MAX_WINDOW_RULES};

/// Maximum accepted byte size for a declarative window-rules file.
pub const MAX_RULE_FILE_BYTES: usize = 65_536;
/// Maximum matcher step budget per glob comparison (guards against ReDoS).
pub const MAX_GLOB_STEPS: usize = 1_024;
/// Maximum byte length accepted for rule names and match patterns.
pub const MAX_RULE_PATTERN_BYTES: usize = 256;
/// Maximum nesting depth allowed in JSON window-rules documents.
pub const MAX_JSON_DEPTH: usize = 8;
/// Schema identifier emitted by `nix/modules/elysian-kwin.nix`.
pub const WINDOW_RULES_JSON_SCHEMA: &str = "elysian-kwin-window-rules/v1";

/// Comparison operator for a window-rule match clause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchOp {
    /// Exact string equality.
    Exact,
    /// Case-sensitive substring match.
    Contains,
    /// Prefix match.
    Prefix,
    /// Bounded `*`/`?` glob match.
    Glob,
}

impl MatchOp {
    /// Parses a matcher operator token.
    pub fn parse(raw: &str) -> Result<Self, KwinError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "exact" | "==" | "=" => Ok(Self::Exact),
            "contains" | "substring" => Ok(Self::Contains),
            "prefix" => Ok(Self::Prefix),
            "glob" | "wildcard" => Ok(Self::Glob),
            _ => Err(KwinError::InvalidRule("unknown rule match operator")),
        }
    }
}

/// Property selector matched by a window rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleMatch {
    /// Optional `app_id` matcher.
    pub app_id: Option<(MatchOp, String)>,
    /// Optional window title matcher.
    pub title: Option<(MatchOp, String)>,
    /// Optional X11/Wayland window role matcher.
    pub window_role: Option<(MatchOp, String)>,
    /// When `Some`, requires `window.is_xwayland == flag`.
    pub is_xwayland: Option<bool>,
}

impl RuleMatch {
    /// Evaluates whether `window` satisfies every specified predicate.
    pub fn matches(&self, window: &Window) -> Result<bool, KwinError> {
        if let Some((op, pat)) = &self.app_id
            && !match_str(*op, pat, &window.app_id)?
        {
            return Ok(false);
        }
        if let Some((op, pat)) = &self.title
            && !match_str(*op, pat, &window.title)?
        {
            return Ok(false);
        }
        if let Some((op, pat)) = &self.window_role
            && !match_str(*op, pat, window.window_role.as_deref().unwrap_or(""))?
        {
            return Ok(false);
        }
        if let Some(want_x11) = self.is_xwayland
            && window.is_xwayland != want_x11
        {
            return Ok(false);
        }
        Ok(true)
    }
}

/// Declarative overrides applied when a window rule matches.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleAction {
    /// Forced virtual desktop identifier.
    pub desktop: Option<DesktopId>,
    /// Forced activity identifier.
    pub activity: Option<ActivityId>,
    /// Forced stacking layer.
    pub layer: Option<StackLayer>,
    /// Forced opacity in permille (`0..=1000`).
    pub opacity_permille: Option<u16>,
    /// Forced window geometry.
    pub geometry: Option<Rect>,
    /// Forced fullscreen state.
    pub fullscreen: Option<bool>,
    /// Forced maximized state.
    pub maximized: Option<bool>,
    /// Forced server-side border suppression.
    pub no_border: Option<bool>,
    /// Forced keep-above flag.
    pub keep_above: Option<bool>,
    /// Forced keep-below flag.
    pub keep_below: Option<bool>,
    /// Forced taskbar suppression flag.
    pub skip_taskbar: Option<bool>,
    /// Forced direct-scanout opt-in/opt-out override.
    pub direct_scanout: Option<bool>,
    /// Forced floating window override (`true` clears maximized/tile state).
    pub floating: Option<bool>,
    /// Forced initial Quick Tile placement override.
    pub quick_tile: Option<QuickTileZone>,
}

/// One named declarative window rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowRule {
    /// Human-readable unique rule identifier.
    pub name: String,
    /// Match predicates (all specified fields must match).
    pub matcher: RuleMatch,
    /// Overrides applied on match.
    pub action: RuleAction,
}

impl WindowRule {
    /// Validates rule bounds and invariants.
    pub fn validate(&self) -> Result<(), KwinError> {
        if self.name.is_empty() || self.name.len() > MAX_RULE_PATTERN_BYTES {
            return Err(KwinError::InvalidRule("rule name length out of bounds"));
        }
        if self.name.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(KwinError::InvalidRule("rule name contains control byte"));
        }
        for pat in [
            self.matcher.app_id.as_ref().map(|(_, p)| p.as_str()),
            self.matcher.title.as_ref().map(|(_, p)| p.as_str()),
            self.matcher.window_role.as_ref().map(|(_, p)| p.as_str()),
        ]
        .into_iter()
        .flatten()
        {
            if pat.is_empty() || pat.len() > MAX_RULE_PATTERN_BYTES {
                return Err(KwinError::InvalidRule("rule pattern length out of bounds"));
            }
            if pat.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(KwinError::InvalidRule("rule pattern contains control byte"));
            }
        }
        if let Some(opacity) = self.action.opacity_permille
            && opacity > 1000
        {
            return Err(KwinError::InvalidRule(
                "opacity_permille must be within 0..=1000",
            ));
        }
        if let Some(geom) = self.action.geometry
            && !geom.is_non_empty()
        {
            return Err(KwinError::InvalidRule("forced geometry must be non-empty"));
        }
        Ok(())
    }

    /// Applies this rule's overrides to `window` when the matcher matches.
    pub fn apply_if_match(&self, window: &mut Window) -> Result<bool, KwinError> {
        if !self.matcher.matches(window)? {
            return Ok(false);
        }
        if let Some(desktop) = self.action.desktop {
            window.desktop = desktop;
        }
        if let Some(activity) = self.action.activity {
            window.activity = activity;
        }
        if let Some(layer) = self.action.layer {
            window.layer = layer;
        }
        if let Some(opacity) = self.action.opacity_permille {
            window.state.opacity_permille = opacity.min(1000);
        }
        if let Some(geom) = self.action.geometry {
            window.geometry = geom;
        }
        if let Some(fullscreen) = self.action.fullscreen {
            window.state.fullscreen = fullscreen;
            if fullscreen {
                window.layer = StackLayer::ActiveFullscreen;
            }
        }
        if let Some(maximized) = self.action.maximized {
            window.state.maximized = maximized;
        }
        if let Some(no_border) = self.action.no_border {
            window.state.no_border = no_border;
        }
        if let Some(keep_above) = self.action.keep_above {
            window.state.keep_above = keep_above;
            if keep_above && window.layer == StackLayer::Normal {
                window.layer = StackLayer::Above;
            }
        }
        if let Some(keep_below) = self.action.keep_below {
            window.state.keep_below = keep_below;
            if keep_below && window.layer == StackLayer::Normal {
                window.layer = StackLayer::Below;
            }
        }
        if let Some(skip_taskbar) = self.action.skip_taskbar {
            window.state.skip_taskbar = skip_taskbar;
        }
        if let Some(direct_scanout) = self.action.direct_scanout {
            window.state.direct_scanout_override = Some(direct_scanout);
        }
        if let Some(floating) = self.action.floating
            && floating
        {
            window.state.maximized = false;
            window.state.tile_zone = QuickTileZone::None;
        }
        if let Some(zone) = self.action.quick_tile {
            window.state.tile_zone = zone;
            window.state.maximized = matches!(zone, QuickTileZone::Maximize);
        }
        Ok(true)
    }
}

/// Ordered, bounded collection of declarative window rules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleSet {
    rules: Vec<WindowRule>,
}

impl RuleSet {
    /// Creates an empty rule set.
    pub const fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Appends a validated rule, failing closed when exceeding `MAX_WINDOW_RULES`.
    pub fn push(&mut self, rule: WindowRule) -> Result<(), KwinError> {
        rule.validate()?;
        if self.rules.len() >= MAX_WINDOW_RULES {
            return Err(KwinError::LimitExceeded(
                "window rule count exceeds MAX_WINDOW_RULES",
            ));
        }
        self.rules.push(rule);
        Ok(())
    }

    /// Number of rules stored in this set.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Returns `true` when no rules are configured.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Iterates over all rules in evaluation order.
    pub fn iter(&self) -> impl Iterator<Item = &WindowRule> {
        self.rules.iter()
    }

    /// Evaluates every rule in order against `window`, returning how many matched.
    pub fn apply_to_window(&self, window: &mut Window) -> Result<usize, KwinError> {
        let mut applied = 0usize;
        for rule in &self.rules {
            if rule.apply_if_match(window)? {
                applied += 1;
            }
        }
        Ok(applied)
    }

    /// Parses a bounded INI-like window-rules text document.
    ///
    /// Format:
    /// ```text
    /// [rule-name]
    /// app_id=glob:org.example.*
    /// title=contains:Player
    /// desktop=2
    /// layer=above
    /// fullscreen=true
    /// opacity_permille=950
    /// geometry=10,20,1280,720
    /// ```
    pub fn parse_text(src: &str) -> Result<Self, KwinError> {
        if src.len() > MAX_RULE_FILE_BYTES {
            return Err(KwinError::LimitExceeded(
                "rules document exceeds MAX_RULE_FILE_BYTES",
            ));
        }
        let mut set = Self::new();
        let mut current: Option<WindowRule> = None;

        for raw_line in src.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                if let Some(prev) = current.take() {
                    set.push(prev)?;
                }
                current = Some(WindowRule {
                    name: name.trim().to_string(),
                    matcher: RuleMatch {
                        app_id: None,
                        title: None,
                        window_role: None,
                        is_xwayland: None,
                    },
                    action: RuleAction::default(),
                });
                continue;
            }
            let Some(rule) = current.as_mut() else {
                return Err(KwinError::InvalidRule(
                    "rule directive appears before [section] header",
                ));
            };
            let (k, v) = line
                .split_once('=')
                .ok_or(KwinError::InvalidRule("rule line missing '='"))?;
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            apply_kv_directive(rule, &key, val)?;
        }

        if let Some(last) = current.take() {
            set.push(last)?;
        }
        Ok(set)
    }
}

fn parse_match_spec(raw: &str) -> Result<(MatchOp, String), KwinError> {
    if let Some((op_raw, pat)) = raw.split_once(':')
        && let Ok(op) = MatchOp::parse(op_raw)
    {
        return Ok((op, pat.trim().to_string()));
    }
    Ok((MatchOp::Exact, raw.trim().to_string()))
}

fn parse_bool(raw: &str) -> Result<bool, KwinError> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(KwinError::InvalidRule("invalid boolean value in rule")),
    }
}

fn parse_rect(raw: &str) -> Result<Rect, KwinError> {
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.len() != 4 {
        return Err(KwinError::InvalidRule("geometry must be x,y,width,height"));
    }
    let x = parts[0]
        .parse::<i32>()
        .map_err(|_| KwinError::InvalidRule("invalid geometry x"))?;
    let y = parts[1]
        .parse::<i32>()
        .map_err(|_| KwinError::InvalidRule("invalid geometry y"))?;
    let width = parts[2]
        .parse::<u32>()
        .map_err(|_| KwinError::InvalidRule("invalid geometry width"))?;
    let height = parts[3]
        .parse::<u32>()
        .map_err(|_| KwinError::InvalidRule("invalid geometry height"))?;
    Ok(Rect::new(x, y, width, height))
}

fn apply_kv_directive(rule: &mut WindowRule, key: &str, val: &str) -> Result<(), KwinError> {
    match key {
        "app_id" | "wm_class" => rule.matcher.app_id = Some(parse_match_spec(val)?),
        "title" => rule.matcher.title = Some(parse_match_spec(val)?),
        "window_role" => rule.matcher.window_role = Some(parse_match_spec(val)?),
        "is_xwayland" => rule.matcher.is_xwayland = Some(parse_bool(val)?),
        "desktop" => {
            let id = val
                .parse::<u32>()
                .map_err(|_| KwinError::InvalidRule("invalid desktop id"))?;
            rule.action.desktop = Some(DesktopId(id));
        }
        "activity" => {
            let id = val
                .parse::<u32>()
                .map_err(|_| KwinError::InvalidRule("invalid activity id"))?;
            rule.action.activity = Some(ActivityId(id));
        }
        "layer" => rule.action.layer = Some(StackLayer::parse(val)?),
        "opacity_permille" | "opacity" => {
            let op = val
                .parse::<u16>()
                .map_err(|_| KwinError::InvalidRule("invalid opacity_permille"))?;
            rule.action.opacity_permille = Some(op);
        }
        "geometry" => rule.action.geometry = Some(parse_rect(val)?),
        "fullscreen" => rule.action.fullscreen = Some(parse_bool(val)?),
        "maximized" => rule.action.maximized = Some(parse_bool(val)?),
        "no_border" => rule.action.no_border = Some(parse_bool(val)?),
        "keep_above" => rule.action.keep_above = Some(parse_bool(val)?),
        "keep_below" => rule.action.keep_below = Some(parse_bool(val)?),
        "skip_taskbar" => rule.action.skip_taskbar = Some(parse_bool(val)?),
        "direct_scanout" => rule.action.direct_scanout = Some(parse_bool(val)?),
        "floating" => rule.action.floating = Some(parse_bool(val)?),
        "quick_tile" => rule.action.quick_tile = Some(QuickTileZone::parse(val)?),
        _ => return Err(KwinError::InvalidRule("unknown rule directive key")),
    }
    Ok(())
}

impl RuleSet {
    /// Parses either `elysian-kwin-window-rules/v1` JSON (when `path` ends in
    /// `.json` or trimmed input starts with `{`) or INI-style text rules.
    pub fn parse_auto(src: &str, path: Option<&Path>) -> Result<Self, KwinError> {
        if src.len() > MAX_RULE_FILE_BYTES {
            return Err(KwinError::LimitExceeded(
                "rules document exceeds MAX_RULE_FILE_BYTES",
            ));
        }
        let is_json_ext = path
            .and_then(|p| p.extension())
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        if is_json_ext || src.trim_start().starts_with('{') {
            Self::parse_json(src)
        } else {
            Self::parse_text(src)
        }
    }

    /// Parses a bounded `elysian-kwin-window-rules/v1` JSON document emitted by
    /// `nix/modules/elysian-kwin.nix` without external JSON dependencies.
    pub fn parse_json(src: &str) -> Result<Self, KwinError> {
        if src.len() > MAX_RULE_FILE_BYTES {
            return Err(KwinError::LimitExceeded(
                "rules document exceeds MAX_RULE_FILE_BYTES",
            ));
        }
        let mut p = JsonParser::new(src);
        let root = p.parse_value(0)?;
        p.skip_ws();
        if !p.is_eof() {
            return Err(KwinError::InvalidRule("trailing bytes after JSON document"));
        }
        let JsonValue::Object(entries) = root else {
            return Err(KwinError::InvalidRule("rules JSON root must be an object"));
        };
        let mut schema: Option<String> = None;
        let mut raw_rules: Option<Vec<JsonValue>> = None;
        for (k, v) in entries {
            match k.as_str() {
                "schema" => match v {
                    JsonValue::String(s) => schema = Some(s),
                    _ => return Err(KwinError::InvalidRule("JSON schema must be a string")),
                },
                "rules" => match v {
                    JsonValue::Array(arr) => raw_rules = Some(arr),
                    _ => return Err(KwinError::InvalidRule("JSON rules must be an array")),
                },
                _ => return Err(KwinError::InvalidRule("unknown top-level JSON rule key")),
            }
        }
        if schema.as_deref() != Some(WINDOW_RULES_JSON_SCHEMA) {
            return Err(KwinError::InvalidRule(
                "unsupported JSON window-rules schema",
            ));
        }
        let Some(items) = raw_rules else {
            return Err(KwinError::InvalidRule("JSON missing rules array"));
        };
        let mut set = Self::new();
        for item in items {
            let rule = decode_json_rule(item)?;
            set.push(rule)?;
        }
        Ok(set)
    }
}

fn decode_json_rule(val: JsonValue) -> Result<WindowRule, KwinError> {
    let JsonValue::Object(fields) = val else {
        return Err(KwinError::InvalidRule("each JSON rule must be an object"));
    };
    let mut name: Option<String> = None;
    let mut matcher = RuleMatch {
        app_id: None,
        title: None,
        window_role: None,
        is_xwayland: None,
    };
    let mut action = RuleAction::default();
    for (k, v) in fields {
        match k.as_str() {
            "name" => match v {
                JsonValue::String(s) => name = Some(s),
                _ => return Err(KwinError::InvalidRule("JSON rule name must be a string")),
            },
            "matchAppId" => {
                if let Some(s) = expect_null_or_str(v, "matchAppId")? {
                    matcher.app_id = Some(parse_match_spec(&s)?);
                }
            }
            "matchTitle" => {
                if let Some(s) = expect_null_or_str(v, "matchTitle")? {
                    matcher.title = Some(parse_match_spec(&s)?);
                }
            }
            "desktop" => match v {
                JsonValue::Null => {}
                JsonValue::Int(n) if (1..=i64::from(u32::MAX)).contains(&n) => {
                    action.desktop = Some(DesktopId(n as u32));
                }
                _ => {
                    return Err(KwinError::InvalidRule(
                        "JSON rule desktop must be null or positive integer",
                    ));
                }
            },
            "floating" => action.floating = expect_null_or_bool(v, "floating")?,
            "fullscreen" => action.fullscreen = expect_null_or_bool(v, "fullscreen")?,
            "above" => action.keep_above = expect_null_or_bool(v, "above")?,
            "skipTaskbar" => action.skip_taskbar = expect_null_or_bool(v, "skipTaskbar")?,
            "directScanout" => action.direct_scanout = expect_null_or_bool(v, "directScanout")?,
            "quickTile" => {
                if let Some(s) = expect_null_or_str(v, "quickTile")? {
                    action.quick_tile = Some(QuickTileZone::parse(&s)?);
                }
            }
            _ => return Err(KwinError::InvalidRule("unknown JSON window rule field")),
        }
    }
    let Some(rule_name) = name else {
        return Err(KwinError::InvalidRule("JSON rule missing name"));
    };
    if matcher.app_id.is_none() && matcher.title.is_none() {
        return Err(KwinError::InvalidRule(
            "JSON rule must specify matchAppId or matchTitle",
        ));
    }
    Ok(WindowRule {
        name: rule_name,
        matcher,
        action,
    })
}

fn expect_null_or_str(val: JsonValue, _field: &str) -> Result<Option<String>, KwinError> {
    match val {
        JsonValue::Null => Ok(None),
        JsonValue::String(s) => Ok(Some(s)),
        _ => Err(KwinError::InvalidRule(
            "expected null or string in JSON rule",
        )),
    }
}

fn expect_null_or_bool(val: JsonValue, _field: &str) -> Result<Option<bool>, KwinError> {
    match val {
        JsonValue::Null => Ok(None),
        JsonValue::Bool(b) => Ok(Some(b)),
        _ => Err(KwinError::InvalidRule(
            "expected null or boolean in JSON rule",
        )),
    }
}

#[derive(Clone, Debug)]
enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, KwinError> {
        if depth > MAX_JSON_DEPTH {
            return Err(KwinError::LimitExceeded(
                "JSON rules nesting exceeds MAX_JSON_DEPTH",
            ));
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(KwinError::InvalidRule("unexpected EOF in JSON rules"));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.expect_lit(b"true", JsonValue::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonValue::Bool(false)),
            b'n' => self.expect_lit(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_int().map(JsonValue::Int),
            _ => Err(KwinError::InvalidRule("unexpected token in JSON rules")),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, KwinError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(KwinError::InvalidRule("invalid JSON literal"))
        }
    }

    fn parse_int(&mut self) -> Result<i64, KwinError> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| KwinError::InvalidRule("invalid JSON integer"))?;
        s.parse::<i64>()
            .map_err(|_| KwinError::InvalidRule("invalid JSON integer"))
    }

    fn parse_string(&mut self) -> Result<String, KwinError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(KwinError::InvalidRule("expected JSON string"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(KwinError::InvalidRule("unterminated JSON escape"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let end = self.pos.saturating_add(4);
                            let hex = self
                                .bytes
                                .get(self.pos..end)
                                .ok_or(KwinError::InvalidRule("truncated \\u escape"))?;
                            let hex_s = core::str::from_utf8(hex)
                                .map_err(|_| KwinError::InvalidRule("invalid \\u escape"))?;
                            let code = u32::from_str_radix(hex_s, 16)
                                .map_err(|_| KwinError::InvalidRule("invalid \\u hex"))?;
                            let ch = char::from_u32(code)
                                .ok_or(KwinError::InvalidRule("invalid Unicode scalar"))?;
                            out.push(ch);
                            self.pos = end;
                        }
                        _ => return Err(KwinError::InvalidRule("unsupported JSON escape")),
                    }
                }
                c if c < 0x20 => {
                    return Err(KwinError::InvalidRule(
                        "unescaped control byte in JSON string",
                    ));
                }
                _ => {
                    let rest = core::str::from_utf8(&self.bytes[self.pos - 1..])
                        .map_err(|_| KwinError::InvalidRule("invalid UTF-8 in JSON string"))?;
                    let Some(ch) = rest.chars().next() else {
                        return Err(KwinError::InvalidRule("invalid UTF-8 in JSON string"));
                    };
                    out.push(ch);
                    self.pos += ch.len_utf8() - 1;
                }
            }
            if out.len() > MAX_RULE_PATTERN_BYTES * 2 {
                return Err(KwinError::LimitExceeded("JSON string exceeds limit"));
            }
        }
        Err(KwinError::InvalidRule("unterminated JSON string"))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, KwinError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            if items.len() >= MAX_WINDOW_RULES {
                return Err(KwinError::LimitExceeded(
                    "JSON rules array exceeds MAX_WINDOW_RULES",
                ));
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(KwinError::InvalidRule("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, KwinError> {
        self.pos += 1;
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(KwinError::InvalidRule("duplicate key in JSON object"));
            }
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(KwinError::InvalidRule("expected ':' in JSON object"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => return Err(KwinError::InvalidRule("expected ',' or '}' in JSON object")),
            }
        }
    }
}

fn ensure_path_no_traversal_or_symlinks(path: &Path) -> Result<(), KwinError> {
    let raw = path
        .to_str()
        .ok_or(KwinError::InvalidPath("rules path must be valid UTF-8"))?;
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(KwinError::InvalidPath(
            "rules path contains empty or control byte",
        ));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(KwinError::InvalidPath(
            "rules path traversal '..' is forbidden",
        ));
    }
    let mut cur = std::path::PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(KwinError::InvalidPath("symlink rejected along rules path"));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(KwinError::Io(err.to_string()));
            }
            Err(err) => return Err(KwinError::Io(err.to_string())),
        }
    }
    Ok(())
}

/// Loads a bounded declarative window-rules file (INI or
/// `elysian-kwin-window-rules/v1` JSON), rejecting symlinks, traversal,
/// non-regular files, and oversized inputs.
pub fn load_rules_file(path: &Path) -> Result<RuleSet, KwinError> {
    ensure_path_no_traversal_or_symlinks(path)?;
    let meta = fs::symlink_metadata(path).map_err(|e| KwinError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(KwinError::InvalidPath("rules path must be a regular file"));
    }
    if meta.len() > MAX_RULE_FILE_BYTES as u64 {
        return Err(KwinError::LimitExceeded(
            "rules file exceeds MAX_RULE_FILE_BYTES",
        ));
    }
    let content = fs::read_to_string(path).map_err(|e| KwinError::Io(e.to_string()))?;
    RuleSet::parse_auto(&content, Some(path))
}

/// Loads a window-rules file strictly confined inside `rules_dir`.
///
/// Rejects `..` traversal, control bytes, symlinks on both the directory and
/// file (including all ancestors), and any canonicalized path escaping
/// `rules_dir`.
pub fn load_rules_file_confined(path: &Path, rules_dir: &Path) -> Result<RuleSet, KwinError> {
    ensure_path_no_traversal_or_symlinks(rules_dir)?;
    let dir_meta = fs::symlink_metadata(rules_dir).map_err(|e| KwinError::Io(e.to_string()))?;
    if !dir_meta.file_type().is_dir() {
        return Err(KwinError::InvalidPath(
            "configured rules_dir must be a real directory",
        ));
    }
    let raw = path
        .to_str()
        .ok_or(KwinError::InvalidPath("rules path must be valid UTF-8"))?;
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(KwinError::InvalidPath(
            "rules path contains empty or control byte",
        ));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(KwinError::InvalidPath(
            "rules override path traversal '..' is forbidden",
        ));
    }
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else {
        rules_dir.join(path)
    };
    ensure_path_no_traversal_or_symlinks(&candidate)?;
    let canon_dir = fs::canonicalize(rules_dir).map_err(|e| KwinError::Io(e.to_string()))?;
    let canon_file = fs::canonicalize(&candidate).map_err(|e| KwinError::Io(e.to_string()))?;
    if !canon_file.starts_with(&canon_dir) {
        return Err(KwinError::InvalidPath(
            "rules override escapes configured rules_dir",
        ));
    }
    load_rules_file(&canon_file)
}

fn match_str(op: MatchOp, pattern: &str, text: &str) -> Result<bool, KwinError> {
    match op {
        MatchOp::Exact => Ok(text == pattern),
        MatchOp::Contains => Ok(text.contains(pattern)),
        MatchOp::Prefix => Ok(text.starts_with(pattern)),
        MatchOp::Glob => glob_match_bounded(pattern, text, MAX_GLOB_STEPS),
    }
}

/// Iterative bounded `*`/`?` glob matcher with guaranteed termination.
pub fn glob_match_bounded(pattern: &str, text: &str, max_steps: usize) -> Result<bool, KwinError> {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;
    let mut steps = 0usize;

    while ti < t.len() {
        steps += 1;
        if steps > max_steps {
            return Err(KwinError::LimitExceeded(
                "glob matcher step budget exceeded",
            ));
        }
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(star) = star_idx {
            pi = star + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return Ok(false);
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        steps += 1;
        if steps > max_steps {
            return Err(KwinError::LimitExceeded(
                "glob matcher step budget exceeded",
            ));
        }
        pi += 1;
    }
    Ok(pi == p.len())
}
