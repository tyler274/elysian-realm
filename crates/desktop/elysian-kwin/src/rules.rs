//! Declarative KWin-style window rules matcher and symlink-safe loader.

use std::path::Path;

use crate::geometry::Rect;
use crate::workspace::{ActivityId, DesktopId, StackLayer, Window};
use crate::{KwinError, MAX_WINDOW_RULES};

/// Maximum accepted byte size for a declarative window-rules file.
pub const MAX_RULE_FILE_BYTES: usize = 65_536;
/// Maximum matcher step budget per glob comparison (guards against ReDoS).
pub const MAX_GLOB_STEPS: usize = 1_024;
/// Maximum byte length accepted for rule names and match patterns.
pub const MAX_RULE_PATTERN_BYTES: usize = 256;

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
        _ => return Err(KwinError::InvalidRule("unknown rule directive key")),
    }
    Ok(())
}

/// Loads a bounded declarative window-rules file, rejecting symlinks,
/// non-regular files, and oversized inputs.
pub fn load_rules_file(path: &Path) -> Result<RuleSet, KwinError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| KwinError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(KwinError::InvalidPath("rules path must be a regular file"));
    }
    if meta.len() > MAX_RULE_FILE_BYTES as u64 {
        return Err(KwinError::LimitExceeded(
            "rules file exceeds MAX_RULE_FILE_BYTES",
        ));
    }
    let content = std::fs::read_to_string(path).map_err(|e| KwinError::Io(e.to_string()))?;
    RuleSet::parse_text(&content)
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
