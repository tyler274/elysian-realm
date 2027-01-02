//! Bounded `%` specifier expansion rejecting control bytes and path traversal.

use crate::{MAX_SPECIFIER_OUTPUT_BYTES, UnitError};

/// Values supplied to [`expand_specifiers`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SpecifierContext {
    /// Full unit name (`%n`), e.g. `sshd@main.service`.
    pub unit_name: String,
    /// Unit name without suffix (`%N`).
    pub unit_stem: String,
    /// Prefix before `@` (`%p`).
    pub prefix: String,
    /// Instance name after `@` (`%i`).
    pub instance: String,
    /// Unescaped instance name (`%I`).
    pub unescaped_instance: String,
    /// User name (`%u`).
    pub user: String,
    /// User home directory (`%h`).
    pub home: String,
    /// Runtime directory (`%t`).
    pub runtime_dir: String,
    /// Configuration directory (`%E`).
    pub config_dir: String,
    /// State directory (`%S`).
    pub state_dir: String,
    /// Cache directory (`%C`).
    pub cache_dir: String,
    /// Log directory (`%L`).
    pub log_dir: String,
}

/// Return `true` when `val` contains no NUL/C0/DEL control bytes and no `..`
/// path traversal segments.
#[must_use]
pub fn is_safe_specifier_value(val: &str) -> bool {
    if val.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    if val == ".." || val.contains('\\') {
        return false;
    }
    for seg in val.split('/') {
        if seg == ".." {
            return false;
        }
    }
    true
}

/// Expand `%` specifiers inside `input` with strict safety and length bounds.
pub fn expand_specifiers(input: &str, ctx: &SpecifierContext) -> Result<String, UnitError> {
    if let Some(ctrl) = input.bytes().find(|&b| b < 0x20 || b == 0x7f) {
        return Err(UnitError::UnsafeSpecifierValue(ctrl as char));
    }
    let mut out = String::with_capacity(input.len().min(MAX_SPECIFIER_OUTPUT_BYTES));
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            push_bounded(&mut out, ch)?;
            continue;
        }
        let spec = chars.next().ok_or(UnitError::TruncatedSpecifier)?;
        if spec == '%' {
            push_bounded(&mut out, '%')?;
            continue;
        }
        let replacement = match spec {
            'n' => ctx.unit_name.as_str(),
            'N' => ctx.unit_stem.as_str(),
            'p' => ctx.prefix.as_str(),
            'i' => ctx.instance.as_str(),
            'I' => ctx.unescaped_instance.as_str(),
            'u' => ctx.user.as_str(),
            'h' => ctx.home.as_str(),
            't' => ctx.runtime_dir.as_str(),
            'E' => ctx.config_dir.as_str(),
            'S' => ctx.state_dir.as_str(),
            'C' => ctx.cache_dir.as_str(),
            'L' => ctx.log_dir.as_str(),
            other => return Err(UnitError::UnknownSpecifier(other)),
        };
        if !is_safe_specifier_value(replacement) {
            return Err(UnitError::UnsafeSpecifierValue(spec));
        }
        for rc in replacement.chars() {
            push_bounded(&mut out, rc)?;
        }
    }
    Ok(out)
}

fn push_bounded(out: &mut String, ch: char) -> Result<(), UnitError> {
    let next = out.len().saturating_add(ch.len_utf8());
    if next > MAX_SPECIFIER_OUTPUT_BYTES {
        return Err(UnitError::LimitExceeded("specifier output bytes"));
    }
    out.push(ch);
    Ok(())
}
