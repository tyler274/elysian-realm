//! Clean-room bounded `SDC`/`XDC` constraint parser.
//!
//! All parsing is strictly iterative (zero recursion), rejects control bytes
//! and command chaining (`;`, `$`, backticks), enforces explicit byte, line,
//! token, nesting, and constraint caps, and converts numeric values directly
//! into exact integer picoseconds (`i64`) or femtofarads (`u32`).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Maximum accepted `SDC`/`XDC` input size in bytes.
pub const MAX_SDC_INPUT_BYTES: usize = 65_536;
/// Maximum accepted number of lines in a single `SDC`/`XDC` input.
pub const MAX_SDC_LINES: usize = 2_048;
/// Maximum accepted byte length of a single line.
pub const MAX_SDC_LINE_BYTES: usize = 1_024;
/// Maximum accepted tokens on a single line.
pub const MAX_SDC_TOKENS_PER_LINE: usize = 64;
/// Maximum accepted total tokens across an entire `SDC`/`XDC` document.
pub const MAX_SDC_TOTAL_TOKENS: usize = 8_192;
/// Maximum accepted bracket/brace nesting depth.
pub const MAX_SDC_NESTING_DEPTH: usize = 8;
/// Maximum accepted parsed constraints in a document.
pub const MAX_SDC_CONSTRAINTS: usize = 512;
/// Maximum accepted byte length for any clock, port, or corner identifier.
pub const MAX_SDC_NAME_BYTES: usize = 128;
/// Maximum accepted clock period in picoseconds (10 microseconds).
pub const MAX_CLOCK_PERIOD_PS: i64 = 10_000_000;
/// Maximum accepted magnitude for delay/uncertainty values in picoseconds.
pub const MAX_DELAY_MAGNITUDE_PS: i64 = 10_000_000;
/// Maximum accepted multicycle path factor.
pub const MAX_MULTICYCLE_FACTOR: u32 = 64;

/// Typed errors emitted by the bounded `SDC`/`XDC` parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdcError {
    /// Input exceeds [`MAX_SDC_INPUT_BYTES`].
    InputTooLarge,
    /// Line count exceeds [`MAX_SDC_LINES`].
    TooManyLines,
    /// A line exceeds [`MAX_SDC_LINE_BYTES`].
    LineTooLong,
    /// Tokens on a line exceed [`MAX_SDC_TOKENS_PER_LINE`].
    TooManyLineTokens,
    /// Total tokens exceed [`MAX_SDC_TOTAL_TOKENS`].
    TooManyTotalTokens,
    /// Bracket/brace nesting exceeds [`MAX_SDC_NESTING_DEPTH`].
    NestingTooDeep,
    /// Constraint count exceeds [`MAX_SDC_CONSTRAINTS`].
    TooManyConstraints,
    /// Identifier is empty, too long, or contains disallowed characters.
    InvalidIdentifier,
    /// Input contains disallowed control characters or command chaining syntax.
    ForbiddenSyntax,
    /// Unbalanced quotes, brackets, or braces.
    UnbalancedDelimiter,
    /// Unrecognized `SDC`/`XDC` command.
    UnknownCommand,
    /// Required flag or argument is missing or unexpected.
    MalformedCommand,
    /// Numeric literal is malformed, non-finite, or out of allowed bounds.
    InvalidNumber,
    /// Clock period is non-positive or waveform violates `0 <= rise < fall <= period`.
    InvalidClockSpec,
}

impl fmt::Display for SdcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InputTooLarge => "SDC input exceeds MAX_SDC_INPUT_BYTES",
            Self::TooManyLines => "SDC input exceeds MAX_SDC_LINES",
            Self::LineTooLong => "SDC line exceeds MAX_SDC_LINE_BYTES",
            Self::TooManyLineTokens => "SDC line exceeds MAX_SDC_TOKENS_PER_LINE",
            Self::TooManyTotalTokens => "SDC input exceeds MAX_SDC_TOTAL_TOKENS",
            Self::NestingTooDeep => "SDC nesting depth exceeds MAX_SDC_NESTING_DEPTH",
            Self::TooManyConstraints => "SDC constraints exceed MAX_SDC_CONSTRAINTS",
            Self::InvalidIdentifier => "SDC identifier is invalid",
            Self::ForbiddenSyntax => "SDC contains forbidden control or shell syntax",
            Self::UnbalancedDelimiter => "SDC contains unbalanced delimiter",
            Self::UnknownCommand => "SDC command is unsupported",
            Self::MalformedCommand => "SDC command is malformed",
            Self::InvalidNumber => "SDC numeric value is invalid or out of range",
            Self::InvalidClockSpec => "SDC clock period or waveform is invalid",
        };
        f.write_str(msg)
    }
}

/// Validates global `SDC`/`XDC` resource bounds against hard caps.
#[must_use]
pub const fn validate_sdc_bounds(
    input_bytes: usize,
    lines: usize,
    total_tokens: usize,
    max_depth: usize,
) -> bool {
    input_bytes <= MAX_SDC_INPUT_BYTES
        && lines <= MAX_SDC_LINES
        && total_tokens <= MAX_SDC_TOTAL_TOKENS
        && max_depth <= MAX_SDC_NESTING_DEPTH
}

/// Delay bound selector (`-max` late or `-min` early).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelayBound {
    /// Late/setup bound (`-max`).
    Max,
    /// Early/hold bound (`-min`).
    Min,
    /// Applies to both `-max` and `-min` when omitted.
    Both,
}

/// Parsed `SDC`/`XDC` constraint statement with integer-scaled units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdcConstraint {
    /// `create_clock` definition in picoseconds.
    CreateClock {
        /// Logical clock name.
        name: String,
        /// Clock period in picoseconds (`> 0`).
        period_ps: i64,
        /// Rising edge offset in picoseconds.
        rise_ps: i64,
        /// Falling edge offset in picoseconds.
        fall_ps: i64,
        /// Optional target port or pin name.
        port: Option<String>,
    },
    /// `set_input_delay` constraint in picoseconds.
    InputDelay {
        /// Reference clock name.
        clock: String,
        /// Delay bound (`Max`, `Min`, or `Both`).
        bound: DelayBound,
        /// Delay value in picoseconds.
        delay_ps: i64,
        /// Input port name.
        port: String,
    },
    /// `set_output_delay` constraint in picoseconds.
    OutputDelay {
        /// Reference clock name.
        clock: String,
        /// Delay bound (`Max`, `Min`, or `Both`).
        bound: DelayBound,
        /// Delay value in picoseconds.
        delay_ps: i64,
        /// Output port name.
        port: String,
    },
    /// `set_clock_uncertainty` constraint in picoseconds.
    ClockUncertainty {
        /// Optional clock scope (`None` = global).
        clock: Option<String>,
        /// Setup (`Max`), hold (`Min`), or both.
        bound: DelayBound,
        /// Uncertainty in picoseconds (`>= 0`).
        uncertainty_ps: i64,
    },
    /// `set_false_path` timing exception.
    FalsePath {
        /// Source endpoint pattern.
        from: String,
        /// Destination endpoint pattern.
        to: String,
    },
    /// `set_multicycle_path` timing exception.
    MulticyclePath {
        /// Setup (`Max`), hold (`Min`), or both.
        bound: DelayBound,
        /// Path cycle multiplier (`1..=MAX_MULTICYCLE_FACTOR`).
        factor: u32,
        /// Source endpoint pattern.
        from: String,
        /// Destination endpoint pattern.
        to: String,
    },
    /// `set_max_delay` exception in picoseconds.
    MaxDelay {
        /// Maximum allowed path delay in picoseconds.
        delay_ps: i64,
        /// Source endpoint pattern.
        from: String,
        /// Destination endpoint pattern.
        to: String,
    },
    /// `set_min_delay` exception in picoseconds.
    MinDelay {
        /// Minimum allowed path delay in picoseconds.
        delay_ps: i64,
        /// Source endpoint pattern.
        from: String,
        /// Destination endpoint pattern.
        to: String,
    },
    /// `set_load` port capacitance in femtofarads.
    Load {
        /// Load capacitance in femtofarads (`fF`).
        cap_ff: u32,
        /// Target port name.
        port: String,
    },
    /// `set_operating_conditions` PVT corner selector.
    OperatingConditions {
        /// Corner name.
        corner: String,
    },
}

/// Parsed `SDC`/`XDC` document preserving exact constraint order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SdcDocument {
    /// Ordered list of parsed constraints.
    pub constraints: Vec<SdcConstraint>,
    /// Total non-empty non-comment lines processed.
    pub line_count: usize,
    /// Total tokens processed across the document.
    pub token_count: usize,
    /// Maximum bracket/brace nesting depth encountered.
    pub max_depth: usize,
}

fn is_valid_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b'-' | b'.' | b'/' | b':' | b'[' | b']' | b'*' | b'?'
        )
}

fn validate_identifier(raw: &str) -> Result<String, SdcError> {
    if raw.is_empty() || raw.len() > MAX_SDC_NAME_BYTES {
        return Err(SdcError::InvalidIdentifier);
    }
    if !raw.bytes().all(is_valid_ident_byte) {
        return Err(SdcError::InvalidIdentifier);
    }
    Ok(String::from(raw))
}

/// Unwraps a simple `[get_ports foo]`, `[get_clocks bar]`, or `{foo}` wrapper.
fn unwrap_endpoint(tok: &str) -> Result<String, SdcError> {
    let trimmed = tok.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let mut parts = inner.split_ascii_whitespace();
        let func = parts.next().ok_or(SdcError::MalformedCommand)?;
        if !matches!(func, "get_ports" | "get_pins" | "get_clocks" | "get_cells") {
            return Err(SdcError::MalformedCommand);
        }
        let target = parts.next().ok_or(SdcError::MalformedCommand)?;
        if parts.next().is_some() {
            return Err(SdcError::MalformedCommand);
        }
        return validate_identifier(target.trim_matches('{').trim_matches('}'));
    }
    if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        return validate_identifier(inner.trim());
    }
    validate_identifier(trimmed)
}

/// Parses a decimal real number (interpreted as nanoseconds) into exact integer
/// picoseconds (`1 ns = 1000 ps`). Rejects non-finite tokens, scientific
/// notation beyond supported precision, and overflow outside `MAX_DELAY_MAGNITUDE_PS`.
fn parse_ns_to_ps(tok: &str) -> Result<i64, SdcError> {
    let s = tok.trim();
    if s.is_empty() || s.len() > 24 {
        return Err(SdcError::InvalidNumber);
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    if rest.is_empty() {
        return Err(SdcError::InvalidNumber);
    }
    let (int_part, frac_part) = match rest.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') {
                return Err(SdcError::InvalidNumber);
            }
            (i, f)
        }
        None => (rest, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return Err(SdcError::InvalidNumber);
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(SdcError::InvalidNumber);
    }
    let mut whole: i64 = 0;
    for b in int_part.bytes() {
        whole = whole
            .checked_mul(10)
            .and_then(|v| v.checked_add(i64::from(b - b'0')))
            .ok_or(SdcError::InvalidNumber)?;
        if whole > MAX_DELAY_MAGNITUDE_PS / 1000 {
            return Err(SdcError::InvalidNumber);
        }
    }
    let mut ps = whole.checked_mul(1000).ok_or(SdcError::InvalidNumber)?;
    let mut scale: i64 = 100;
    for b in frac_part.bytes() {
        if scale == 0 {
            // Truncate sub-picosecond digits deterministically; disallow huge junk strings.
            continue;
        }
        let digit = i64::from(b - b'0');
        ps = ps
            .checked_add(digit * scale)
            .ok_or(SdcError::InvalidNumber)?;
        scale /= 10;
    }
    if ps > MAX_DELAY_MAGNITUDE_PS {
        return Err(SdcError::InvalidNumber);
    }
    Ok(if neg { -ps } else { ps })
}

/// Parses a non-negative capacitance in picofarads (`pF`) to femtofarads (`fF`).
fn parse_pf_to_ff(tok: &str) -> Result<u32, SdcError> {
    let ps_scaled = parse_ns_to_ps(tok)?;
    if ps_scaled < 0 {
        return Err(SdcError::InvalidNumber);
    }
    u32::try_from(ps_scaled).map_err(|_| SdcError::InvalidNumber)
}

fn parse_u32_bounded(tok: &str, min: u32, max: u32) -> Result<u32, SdcError> {
    if tok.is_empty() || tok.len() > 10 || !tok.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SdcError::InvalidNumber);
    }
    let mut v: u32 = 0;
    for b in tok.bytes() {
        v = v
            .checked_mul(10)
            .and_then(|x| x.checked_add(u32::from(b - b'0')))
            .ok_or(SdcError::InvalidNumber)?;
    }
    if v < min || v > max {
        return Err(SdcError::InvalidNumber);
    }
    Ok(v)
}

/// Tokenizes a single bounded line while preserving `[...]`, `{...}`, and `"..."` groups.
fn tokenize_line(line: &str) -> Result<(Vec<String>, usize), SdcError> {
    let bytes = line.as_bytes();
    if bytes.len() > MAX_SDC_LINE_BYTES {
        return Err(SdcError::LineTooLong);
    }
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut max_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b' ' || b == b'\t' {
            i += 1;
            continue;
        }
        if b == b'#' {
            break;
        }
        if b < 0x20 || b == 0x7f || matches!(b, b';' | b'$' | b'`') {
            return Err(SdcError::ForbiddenSyntax);
        }
        if tokens.len() >= MAX_SDC_TOKENS_PER_LINE {
            return Err(SdcError::TooManyLineTokens);
        }

        let start = i;
        let mut depth = 0usize;
        let mut in_quotes = false;
        let mut stack: [u8; MAX_SDC_NESTING_DEPTH] = [0; MAX_SDC_NESTING_DEPTH];

        while i < bytes.len() {
            let c = bytes[i];
            if c < 0x20 || c == 0x7f || matches!(c, b';' | b'$' | b'`') {
                return Err(SdcError::ForbiddenSyntax);
            }
            if c == b'"' {
                in_quotes = !in_quotes;
                i += 1;
                continue;
            }
            if !in_quotes {
                if c == b'[' || c == b'{' {
                    if depth >= MAX_SDC_NESTING_DEPTH {
                        return Err(SdcError::NestingTooDeep);
                    }
                    stack[depth] = if c == b'[' { b']' } else { b'}' };
                    depth += 1;
                    if depth > max_depth {
                        max_depth = depth;
                    }
                    i += 1;
                    continue;
                }
                if c == b']' || c == b'}' {
                    if depth == 0 || stack[depth - 1] != c {
                        return Err(SdcError::UnbalancedDelimiter);
                    }
                    depth -= 1;
                    i += 1;
                    continue;
                }
                if depth == 0 && (c == b' ' || c == b'\t') {
                    break;
                }
            }
            i += 1;
        }

        if in_quotes || depth != 0 {
            return Err(SdcError::UnbalancedDelimiter);
        }
        let raw = &line[start..i];
        let cleaned = if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            inner
        } else {
            raw
        };
        tokens.push(String::from(cleaned));
    }

    Ok((tokens, max_depth))
}

fn parse_waveform(tok: &str, period_ps: i64) -> Result<(i64, i64), SdcError> {
    let inner = tok
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or(SdcError::InvalidClockSpec)?;
    let mut parts = inner.split_ascii_whitespace();
    let rise = parse_ns_to_ps(parts.next().ok_or(SdcError::InvalidClockSpec)?)?;
    let fall = parse_ns_to_ps(parts.next().ok_or(SdcError::InvalidClockSpec)?)?;
    if parts.next().is_some() {
        return Err(SdcError::InvalidClockSpec);
    }
    if rise < 0 || rise >= fall || fall > period_ps {
        return Err(SdcError::InvalidClockSpec);
    }
    Ok((rise, fall))
}

fn parse_constraint(tokens: &[String]) -> Result<SdcConstraint, SdcError> {
    let cmd = tokens[0].as_str();
    match cmd {
        "create_clock" => {
            let mut name: Option<String> = None;
            let mut period_ps: Option<i64> = None;
            let mut waveform: Option<(i64, i64)> = None;
            let mut port: Option<String> = None;
            let mut i = 1usize;
            while i < tokens.len() {
                match tokens[i].as_str() {
                    "-name" => {
                        i += 1;
                        name = Some(validate_identifier(
                            tokens.get(i).ok_or(SdcError::MalformedCommand)?,
                        )?);
                    }
                    "-period" => {
                        i += 1;
                        let p = parse_ns_to_ps(tokens.get(i).ok_or(SdcError::MalformedCommand)?)?;
                        if p <= 0 || p > MAX_CLOCK_PERIOD_PS {
                            return Err(SdcError::InvalidClockSpec);
                        }
                        period_ps = Some(p);
                    }
                    "-waveform" => {
                        i += 1;
                        let p = period_ps.ok_or(SdcError::InvalidClockSpec)?;
                        waveform = Some(parse_waveform(
                            tokens.get(i).ok_or(SdcError::MalformedCommand)?,
                            p,
                        )?);
                    }
                    other if other.starts_with('-') => return Err(SdcError::MalformedCommand),
                    other => {
                        if port.is_some() {
                            return Err(SdcError::MalformedCommand);
                        }
                        port = Some(unwrap_endpoint(other)?);
                    }
                }
                i += 1;
            }
            let period_ps = period_ps.ok_or(SdcError::MalformedCommand)?;
            let name = match (name, &port) {
                (Some(n), _) => n,
                (None, Some(p)) => p.clone(),
                (None, None) => return Err(SdcError::MalformedCommand),
            };
            let (rise_ps, fall_ps) = waveform.unwrap_or((0, period_ps / 2));
            if rise_ps >= fall_ps || fall_ps > period_ps {
                return Err(SdcError::InvalidClockSpec);
            }
            Ok(SdcConstraint::CreateClock {
                name,
                period_ps,
                rise_ps,
                fall_ps,
                port,
            })
        }
        "set_input_delay" | "set_output_delay" => {
            let mut clock: Option<String> = None;
            let mut bound = DelayBound::Both;
            let mut delay_ps: Option<i64> = None;
            let mut port: Option<String> = None;
            let mut i = 1usize;
            while i < tokens.len() {
                match tokens[i].as_str() {
                    "-clock" => {
                        i += 1;
                        clock = Some(unwrap_endpoint(
                            tokens.get(i).ok_or(SdcError::MalformedCommand)?,
                        )?);
                    }
                    "-max" => bound = DelayBound::Max,
                    "-min" => bound = DelayBound::Min,
                    other if other.starts_with('-') => return Err(SdcError::MalformedCommand),
                    other => {
                        if delay_ps.is_none() {
                            delay_ps = Some(parse_ns_to_ps(other)?);
                        } else if port.is_none() {
                            port = Some(unwrap_endpoint(other)?);
                        } else {
                            return Err(SdcError::MalformedCommand);
                        }
                    }
                }
                i += 1;
            }
            let clock = clock.ok_or(SdcError::MalformedCommand)?;
            let delay_ps = delay_ps.ok_or(SdcError::MalformedCommand)?;
            let port = port.ok_or(SdcError::MalformedCommand)?;
            if cmd == "set_input_delay" {
                Ok(SdcConstraint::InputDelay {
                    clock,
                    bound,
                    delay_ps,
                    port,
                })
            } else {
                Ok(SdcConstraint::OutputDelay {
                    clock,
                    bound,
                    delay_ps,
                    port,
                })
            }
        }
        "set_clock_uncertainty" => {
            let mut bound = DelayBound::Both;
            let mut uncertainty_ps: Option<i64> = None;
            let mut clock: Option<String> = None;
            let mut i = 1usize;
            while i < tokens.len() {
                match tokens[i].as_str() {
                    "-setup" => bound = DelayBound::Max,
                    "-hold" => bound = DelayBound::Min,
                    other if other.starts_with('-') => return Err(SdcError::MalformedCommand),
                    other => {
                        if uncertainty_ps.is_none() {
                            let u = parse_ns_to_ps(other)?;
                            if u < 0 {
                                return Err(SdcError::InvalidNumber);
                            }
                            uncertainty_ps = Some(u);
                        } else if clock.is_none() {
                            clock = Some(unwrap_endpoint(other)?);
                        } else {
                            return Err(SdcError::MalformedCommand);
                        }
                    }
                }
                i += 1;
            }
            Ok(SdcConstraint::ClockUncertainty {
                clock,
                bound,
                uncertainty_ps: uncertainty_ps.ok_or(SdcError::MalformedCommand)?,
            })
        }
        "set_false_path" => {
            let (from, to) = parse_from_to(&tokens[1..])?;
            Ok(SdcConstraint::FalsePath { from, to })
        }
        "set_multicycle_path" => {
            let mut bound = DelayBound::Both;
            let mut factor: Option<u32> = None;
            let mut from: Option<String> = None;
            let mut to: Option<String> = None;
            let mut i = 1usize;
            while i < tokens.len() {
                match tokens[i].as_str() {
                    "-setup" => bound = DelayBound::Max,
                    "-hold" => bound = DelayBound::Min,
                    "-from" => {
                        i += 1;
                        from = Some(unwrap_endpoint(
                            tokens.get(i).ok_or(SdcError::MalformedCommand)?,
                        )?);
                    }
                    "-to" => {
                        i += 1;
                        to = Some(unwrap_endpoint(
                            tokens.get(i).ok_or(SdcError::MalformedCommand)?,
                        )?);
                    }
                    other if other.starts_with('-') => return Err(SdcError::MalformedCommand),
                    other => {
                        if factor.is_some() {
                            return Err(SdcError::MalformedCommand);
                        }
                        factor = Some(parse_u32_bounded(other, 1, MAX_MULTICYCLE_FACTOR)?);
                    }
                }
                i += 1;
            }
            Ok(SdcConstraint::MulticyclePath {
                bound,
                factor: factor.ok_or(SdcError::MalformedCommand)?,
                from: from.ok_or(SdcError::MalformedCommand)?,
                to: to.ok_or(SdcError::MalformedCommand)?,
            })
        }
        "set_max_delay" | "set_min_delay" => {
            let mut delay_ps: Option<i64> = None;
            let mut from: Option<String> = None;
            let mut to: Option<String> = None;
            let mut i = 1usize;
            while i < tokens.len() {
                match tokens[i].as_str() {
                    "-from" => {
                        i += 1;
                        from = Some(unwrap_endpoint(
                            tokens.get(i).ok_or(SdcError::MalformedCommand)?,
                        )?);
                    }
                    "-to" => {
                        i += 1;
                        to = Some(unwrap_endpoint(
                            tokens.get(i).ok_or(SdcError::MalformedCommand)?,
                        )?);
                    }
                    other if other.starts_with('-') => return Err(SdcError::MalformedCommand),
                    other => {
                        if delay_ps.is_some() {
                            return Err(SdcError::MalformedCommand);
                        }
                        delay_ps = Some(parse_ns_to_ps(other)?);
                    }
                }
                i += 1;
            }
            let delay_ps = delay_ps.ok_or(SdcError::MalformedCommand)?;
            let from = from.ok_or(SdcError::MalformedCommand)?;
            let to = to.ok_or(SdcError::MalformedCommand)?;
            if cmd == "set_max_delay" {
                Ok(SdcConstraint::MaxDelay { delay_ps, from, to })
            } else {
                Ok(SdcConstraint::MinDelay { delay_ps, from, to })
            }
        }
        "set_load" => {
            if tokens.len() != 3 {
                return Err(SdcError::MalformedCommand);
            }
            let cap_ff = parse_pf_to_ff(&tokens[1])?;
            let port = unwrap_endpoint(&tokens[2])?;
            Ok(SdcConstraint::Load { cap_ff, port })
        }
        "set_operating_conditions" => {
            if tokens.len() != 2 {
                return Err(SdcError::MalformedCommand);
            }
            Ok(SdcConstraint::OperatingConditions {
                corner: validate_identifier(&tokens[1])?,
            })
        }
        _ => Err(SdcError::UnknownCommand),
    }
}

fn parse_from_to(args: &[String]) -> Result<(String, String), SdcError> {
    let mut from: Option<String> = None;
    let mut to: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-from" => {
                i += 1;
                from = Some(unwrap_endpoint(
                    args.get(i).ok_or(SdcError::MalformedCommand)?,
                )?);
            }
            "-to" => {
                i += 1;
                to = Some(unwrap_endpoint(
                    args.get(i).ok_or(SdcError::MalformedCommand)?,
                )?);
            }
            _ => return Err(SdcError::MalformedCommand),
        }
        i += 1;
    }
    Ok((
        from.ok_or(SdcError::MalformedCommand)?,
        to.ok_or(SdcError::MalformedCommand)?,
    ))
}

/// Parses an `SDC`/`XDC` document under strict bounded-resource and syntax rules.
pub fn parse_sdc(input: &str) -> Result<SdcDocument, SdcError> {
    if input.len() > MAX_SDC_INPUT_BYTES {
        return Err(SdcError::InputTooLarge);
    }
    let mut doc = SdcDocument::default();
    let mut raw_line_count = 0usize;

    for raw_line in input.split('\n') {
        raw_line_count += 1;
        if raw_line_count > MAX_SDC_LINES {
            return Err(SdcError::TooManyLines);
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let (tokens, line_depth) = tokenize_line(line)?;
        if tokens.is_empty() {
            continue;
        }
        doc.line_count += 1;
        doc.token_count = doc
            .token_count
            .checked_add(tokens.len())
            .ok_or(SdcError::TooManyTotalTokens)?;
        if line_depth > doc.max_depth {
            doc.max_depth = line_depth;
        }
        if !validate_sdc_bounds(input.len(), raw_line_count, doc.token_count, doc.max_depth) {
            return Err(SdcError::TooManyTotalTokens);
        }
        if doc.constraints.len() >= MAX_SDC_CONSTRAINTS {
            return Err(SdcError::TooManyConstraints);
        }
        doc.constraints.push(parse_constraint(&tokens)?);
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_sdc_constraints_in_exact_ps() {
        let sdc = r#"
# Example design constraints
create_clock -name sys_clk -period 2.500 -waveform {0.0 1.250} [get_ports clk]
set_input_delay -clock sys_clk -max 0.400 [get_ports din]
set_output_delay -clock sys_clk -min 0.125 [get_ports dout]
set_clock_uncertainty -setup 0.050 sys_clk
set_multicycle_path -setup 2 -from [get_pins reg_a] -to [get_pins reg_b]
set_false_path -from [get_ports rst_n] -to [get_pins reg_b]
set_load 0.035 [get_ports dout]
set_operating_conditions ss_0p85v_125c
"#;
        let doc = parse_sdc(sdc).expect("valid SDC must parse");
        assert_eq!(doc.constraints.len(), 8);
        assert_eq!(
            doc.constraints[0],
            SdcConstraint::CreateClock {
                name: String::from("sys_clk"),
                period_ps: 2_500,
                rise_ps: 0,
                fall_ps: 1_250,
                port: Some(String::from("clk")),
            }
        );
        assert_eq!(
            doc.constraints[6],
            SdcConstraint::Load {
                cap_ff: 35,
                port: String::from("dout"),
            }
        );
    }

    #[test]
    fn rejects_command_chaining_nesting_and_oversized_inputs() {
        assert_eq!(
            parse_sdc("create_clock -name c -period 1.0; exec id"),
            Err(SdcError::ForbiddenSyntax)
        );
        assert_eq!(
            parse_sdc("create_clock -name $evil -period 1.0"),
            Err(SdcError::ForbiddenSyntax)
        );
        assert_eq!(
            parse_sdc("create_clock -name c -period -1.0"),
            Err(SdcError::InvalidClockSpec)
        );
        assert_eq!(
            parse_sdc("create_clock -name c -period 2.0 -waveform {1.5 1.0}"),
            Err(SdcError::InvalidClockSpec)
        );
        assert_eq!(
            parse_sdc("create_clock -name c -period 1.0 [[[[[[[[[x]]]]]]]]]"),
            Err(SdcError::NestingTooDeep)
        );
        let huge = "a".repeat(MAX_SDC_INPUT_BYTES + 1);
        assert_eq!(parse_sdc(&huge), Err(SdcError::InputTooLarge));
    }

    #[test]
    fn rejects_unbalanced_and_non_finite_tokens() {
        assert_eq!(
            parse_sdc("create_clock -name c -period NaN"),
            Err(SdcError::InvalidNumber)
        );
        assert_eq!(
            parse_sdc("create_clock -name c -period 1.0 [get_ports clk"),
            Err(SdcError::UnbalancedDelimiter)
        );
        assert_eq!(
            parse_sdc("set_multicycle_path -setup 0 -from a -to b"),
            Err(SdcError::InvalidNumber)
        );
        assert_eq!(
            parse_sdc("set_max_delay 1.0 -from a -to b\nunknown_cmd"),
            Err(SdcError::UnknownCommand)
        );
    }
}
