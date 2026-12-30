// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict zero-panic TAP 13/14 parser, summary calculator, and formatter.

use crate::HarnessError;

/// Maximum basis points representing 100.00%.
pub const BPS_SCALE: u16 = 10_000;

/// Supported TAP specification versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TapVersion {
    /// TAP version 13.
    V13,
    /// TAP version 14.
    V14,
}

/// Top-level line category used for zero-allocation classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TapLineKind {
    /// Empty or whitespace-only line.
    Blank,
    /// `TAP version ...` header.
    Version,
    /// `1..N` plan line.
    Plan,
    /// `ok ...` test point.
    Ok,
    /// `not ok ...` test point.
    NotOk,
    /// `Bail out!...` fatal abort.
    BailOut,
    /// `# ...` diagnostic comment.
    Diagnostic,
    /// Indented subtest or YAML diagnostic block line.
    Indented,
    /// Unrecognized line.
    Unknown,
}

/// Directive attached to a TAP test point (`# SKIP` or `# TODO`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TapDirective {
    /// No directive present.
    None,
    /// Test was skipped with an optional reason.
    Skip(String),
    /// Test is marked TODO (expected failure / pending work).
    Todo(String),
}

/// Declared TAP test plan (`1..N`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TapPlan {
    /// Starting test number (must be `1`).
    pub start: u64,
    /// Ending test number (`0` indicates skip-all `1..0`).
    pub end: u64,
    /// Optional `# SKIP <reason>` attached to a `1..0` plan.
    pub skip_reason: Option<String>,
}

/// Single parsed TAP test point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TapTestResult {
    /// `true` for `ok`, `false` for `not ok`.
    pub ok: bool,
    /// Optional explicit test point number.
    pub number: Option<u64>,
    /// Human-readable description with directive stripped.
    pub description: String,
    /// Optional `# SKIP` or `# TODO` directive.
    pub directive: TapDirective,
}

/// Parsed TAP 13/14 stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TapStream {
    /// Optional declared TAP version header.
    pub version: Option<TapVersion>,
    /// Declared test plan (required when not bailing out).
    pub plan: Option<TapPlan>,
    /// Top-level parsed test points.
    pub results: Vec<TapTestResult>,
    /// Optional `Bail out!` reason string.
    pub bail_out: Option<String>,
    /// Collected `#` diagnostic lines.
    pub diagnostics: Vec<String>,
    /// Number of indented subtest `ok`/`not ok` lines observed.
    pub subtest_count: u64,
}

/// Aggregate summary computed from a [`TapStream`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TapSummary {
    /// Total top-level test points.
    pub total: u64,
    /// Passing non-skip, non-todo test points (`ok`).
    pub passed: u64,
    /// Failing non-todo test points (`not ok`).
    pub failed: u64,
    /// Skipped test points (`# SKIP`).
    pub skipped: u64,
    /// TODO test points (`# TODO`, whether `ok` or `not ok`).
    pub todo: u64,
    /// Whether `Bail out!` occurred.
    pub bailed_out: bool,
    /// Pass rate in basis points (`0..=10_000`) over non-skipped test points.
    pub pass_rate_bps: u16,
}

impl TapStream {
    /// Compute aggregate counts and basis-point pass rate for this stream.
    #[must_use]
    pub fn summary(&self) -> TapSummary {
        let mut passed = 0u64;
        let mut failed = 0u64;
        let mut skipped = 0u64;
        let mut todo = 0u64;
        for res in &self.results {
            match res.directive {
                TapDirective::Skip(_) => skipped = skipped.saturating_add(1),
                TapDirective::Todo(_) => todo = todo.saturating_add(1),
                TapDirective::None => {
                    if res.ok {
                        passed = passed.saturating_add(1);
                    } else {
                        failed = failed.saturating_add(1);
                    }
                }
            }
        }
        let total = self.results.len() as u64;
        let effective = passed.saturating_add(failed).saturating_add(todo);
        let pass_rate_bps = compute_pass_rate_bps(passed, effective);
        TapSummary {
            total,
            passed,
            failed,
            skipped,
            todo,
            bailed_out: self.bail_out.is_some(),
            pass_rate_bps,
        }
    }
}

/// Zero-allocation basis-point pass rate (`0..=10_000`).
///
/// When `effective_total == 0`, returns `0` (fail-closed: zero executed tests
/// do not imply 100% pass rate).
#[must_use]
pub const fn compute_pass_rate_bps(passed: u64, effective_total: u64) -> u16 {
    if effective_total == 0 {
        return 0;
    }
    let clamped = if passed > effective_total {
        effective_total
    } else {
        passed
    };
    let numerator = (clamped as u128) * (BPS_SCALE as u128);
    let rate = numerator / (effective_total as u128);
    if rate > BPS_SCALE as u128 {
        BPS_SCALE
    } else {
        rate as u16
    }
}

/// Zero-allocation byte classifier for a single TAP line (without trailing LF).
#[must_use]
pub const fn classify_tap_line(line: &[u8]) -> TapLineKind {
    if line.is_empty() {
        return TapLineKind::Blank;
    }
    if line[0] == b' ' || line[0] == b'\t' {
        let mut i = 0;
        while i < line.len() {
            if line[i] != b' ' && line[i] != b'\t' {
                return TapLineKind::Indented;
            }
            i += 1;
        }
        return TapLineKind::Blank;
    }
    if line[0] == b'#' {
        return TapLineKind::Diagnostic;
    }
    if starts_with_bytes(line, b"TAP version ") {
        return TapLineKind::Version;
    }
    if starts_with_bytes(line, b"Bail out!") {
        return TapLineKind::BailOut;
    }
    if starts_with_bytes(line, b"ok") && (line.len() == 2 || line[2] == b' ' || line[2] == b'\t') {
        return TapLineKind::Ok;
    }
    if starts_with_bytes(line, b"not ok")
        && (line.len() == 6 || line[6] == b' ' || line[6] == b'\t')
    {
        return TapLineKind::NotOk;
    }
    if is_plan_prefix(line) {
        return TapLineKind::Plan;
    }
    TapLineKind::Unknown
}

const fn starts_with_bytes(haystack: &[u8], prefix: &[u8]) -> bool {
    if haystack.len() < prefix.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if haystack[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn is_plan_prefix(line: &[u8]) -> bool {
    let mut i = 0;
    while i < line.len() && line[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 || i + 1 >= line.len() {
        return false;
    }
    line[i] == b'.' && line[i + 1] == b'.'
}

/// Parse an unsigned ASCII decimal integer without overflow or panics.
#[must_use]
pub const fn parse_u64_ascii_bytes(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return None;
        }
        let digit = (b - b'0') as u64;
        let Some(next) = acc.checked_mul(10) else {
            return None;
        };
        let Some(sum) = next.checked_add(digit) else {
            return None;
        };
        acc = sum;
        i += 1;
    }
    Some(acc)
}

/// Parse the numeric `start..end` prefix of a TAP plan line without allocation.
#[must_use]
pub const fn parse_plan_bytes(bytes: &[u8]) -> Option<(u64, u64)> {
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 || i + 2 >= bytes.len() {
        return None;
    }
    if bytes[i] != b'.' || bytes[i + 1] != b'.' {
        return None;
    }
    let start_slice = slice_range(bytes, 0, i);
    let rest_start = i + 2;
    let mut j = rest_start;
    while j < bytes.len() && bytes[j].is_ascii_digit() {
        j += 1;
    }
    if j == rest_start {
        return None;
    }
    if j < bytes.len() && bytes[j] != b' ' && bytes[j] != b'\t' && bytes[j] != b'#' {
        return None;
    }
    let end_slice = slice_range(bytes, rest_start, j);
    let Some(start) = parse_u64_ascii_bytes(start_slice) else {
        return None;
    };
    let Some(end) = parse_u64_ascii_bytes(end_slice) else {
        return None;
    };
    if start != 1 {
        return None;
    }
    Some((start, end))
}

const fn slice_range(bytes: &[u8], start: usize, end: usize) -> &[u8] {
    let (_, tail) = bytes.split_at(start);
    let (mid, _) = tail.split_at(end - start);
    mid
}

/// Parse a TAP 13/14 stream strictly without panicking on malformed input.
pub fn parse_tap(input: &str) -> Result<TapStream, HarnessError> {
    let mut version: Option<TapVersion> = None;
    let mut plan: Option<TapPlan> = None;
    let mut results: Vec<TapTestResult> = Vec::new();
    let mut bail_out: Option<String> = None;
    let mut diagnostics: Vec<String> = Vec::new();
    let mut subtest_count = 0u64;
    let mut saw_content = false;
    let mut in_yaml = false;
    let mut expected_next_num = 1u64;

    for (line_idx, raw_line) in input.lines().enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line_no = line_idx + 1;

        if in_yaml {
            let trimmed = line.trim();
            if trimmed == "..." {
                in_yaml = false;
                continue;
            }
            if line.starts_with(' ') || line.starts_with('\t') {
                continue;
            }
            return Err(HarnessError::InvalidTap(format!(
                "line {line_no}: unterminated YAML diagnostic block"
            )));
        }

        let kind = classify_tap_line(line.as_bytes());
        match kind {
            TapLineKind::Blank => continue,
            TapLineKind::Version => {
                if saw_content || version.is_some() {
                    return Err(HarnessError::InvalidTap(format!(
                        "line {line_no}: TAP version header must appear first and only once"
                    )));
                }
                let ver_str = line["TAP version ".len()..].trim();
                version = match ver_str {
                    "13" => Some(TapVersion::V13),
                    "14" => Some(TapVersion::V14),
                    _ => {
                        return Err(HarnessError::InvalidTap(format!(
                            "line {line_no}: unsupported TAP version '{ver_str}'"
                        )));
                    }
                };
                saw_content = true;
            }
            TapLineKind::Plan => {
                if plan.is_some() {
                    return Err(HarnessError::PlanMismatch(format!(
                        "line {line_no}: duplicate TAP plan"
                    )));
                }
                let parsed = parse_plan_line(line, line_no)?;
                plan = Some(parsed);
                saw_content = true;
            }
            TapLineKind::Ok | TapLineKind::NotOk => {
                let ok = kind == TapLineKind::Ok;
                let rest = if ok { &line[2..] } else { &line[6..] };
                let result = parse_test_point(ok, rest, line_no)?;
                if let Some(num) = result.number {
                    if num != expected_next_num {
                        return Err(HarnessError::PlanMismatch(format!(
                            "line {line_no}: expected test number {expected_next_num}, got {num}"
                        )));
                    }
                    expected_next_num = expected_next_num.saturating_add(1);
                } else {
                    expected_next_num = expected_next_num.saturating_add(1);
                }
                results.push(result);
                saw_content = true;
            }
            TapLineKind::BailOut => {
                let reason = line["Bail out!".len()..].trim().to_string();
                bail_out = Some(reason);
                break;
            }
            TapLineKind::Diagnostic => {
                let text = line[1..].trim().to_string();
                diagnostics.push(text);
                saw_content = true;
            }
            TapLineKind::Indented => {
                let trimmed = line.trim_start();
                if trimmed == "---" {
                    in_yaml = true;
                } else if matches!(
                    classify_tap_line(trimmed.as_bytes()),
                    TapLineKind::Ok | TapLineKind::NotOk
                ) {
                    subtest_count = subtest_count.saturating_add(1);
                }
                saw_content = true;
            }
            TapLineKind::Unknown => {
                return Err(HarnessError::InvalidTap(format!(
                    "line {line_no}: unrecognized TAP line"
                )));
            }
        }
    }

    if in_yaml {
        return Err(HarnessError::InvalidTap(
            "unterminated YAML diagnostic block at EOF".to_string(),
        ));
    }

    if bail_out.is_none() {
        let Some(ref declared) = plan else {
            return Err(HarnessError::PlanMismatch(
                "missing TAP plan line".to_string(),
            ));
        };
        let actual = results.len() as u64;
        if actual != declared.end {
            return Err(HarnessError::PlanMismatch(format!(
                "plan declared {} test(s), observed {}",
                declared.end, actual
            )));
        }
    }

    Ok(TapStream {
        version,
        plan,
        results,
        bail_out,
        diagnostics,
        subtest_count,
    })
}

fn parse_plan_line(line: &str, line_no: usize) -> Result<TapPlan, HarnessError> {
    let Some((start, end)) = parse_plan_bytes(line.as_bytes()) else {
        return Err(HarnessError::InvalidTap(format!(
            "line {line_no}: malformed TAP plan '{line}'"
        )));
    };
    let mut skip_reason = None;
    if let Some(hash_idx) = line.find('#') {
        let after_hash = line[hash_idx + 1..].trim();
        let (kw, reason) = split_directive_keyword(after_hash);
        if kw.eq_ignore_ascii_case("skip") {
            if end != 0 {
                return Err(HarnessError::InvalidTap(format!(
                    "line {line_no}: plan SKIP directive requires 1..0"
                )));
            }
            skip_reason = Some(reason.to_string());
        } else {
            return Err(HarnessError::InvalidTap(format!(
                "line {line_no}: unsupported plan directive '# {after_hash}'"
            )));
        }
    } else if let Some(dot_idx) = line.find("..") {
        let after_dots = &line[dot_idx + 2..];
        let digits_len = after_dots.bytes().take_while(u8::is_ascii_digit).count();
        let trailing = after_dots[digits_len..].trim();
        if !trailing.is_empty() {
            return Err(HarnessError::InvalidTap(format!(
                "line {line_no}: unexpected trailing tokens on plan line"
            )));
        }
    }
    Ok(TapPlan {
        start,
        end,
        skip_reason,
    })
}

fn parse_test_point(ok: bool, rest: &str, line_no: usize) -> Result<TapTestResult, HarnessError> {
    let mut cursor = rest.trim_start();
    let number = if cursor.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        let digits_len = cursor.bytes().take_while(u8::is_ascii_digit).count();
        let digits = &cursor[..digits_len];
        let num = parse_u64_ascii_bytes(digits.as_bytes()).ok_or_else(|| {
            HarnessError::InvalidTap(format!("line {line_no}: invalid test number '{digits}'"))
        })?;
        if num == 0 {
            return Err(HarnessError::InvalidTap(format!(
                "line {line_no}: test number must be >= 1"
            )));
        }
        cursor = cursor[digits_len..].trim_start();
        Some(num)
    } else {
        None
    };

    if let Some(after_dash) = cursor.strip_prefix('-') {
        cursor = after_dash.trim_start();
    }

    let (description, directive) = parse_directive_suffix(cursor);
    Ok(TapTestResult {
        ok,
        number,
        description,
        directive,
    })
}

fn parse_directive_suffix(text: &str) -> (String, TapDirective) {
    let bytes = text.as_bytes();
    for (idx, b) in bytes.iter().enumerate() {
        if *b == b'#' {
            // Skip escaped \# characters in descriptions.
            if idx > 0 && bytes[idx - 1] == b'\\' {
                continue;
            }
            let after_hash = text[idx + 1..].trim();
            let (kw, reason) = split_directive_keyword(after_hash);
            if kw.eq_ignore_ascii_case("skip") {
                let desc = text[..idx].trim().to_string();
                return (desc, TapDirective::Skip(reason.to_string()));
            }
            if kw.eq_ignore_ascii_case("todo") {
                let desc = text[..idx].trim().to_string();
                return (desc, TapDirective::Todo(reason.to_string()));
            }
        }
    }
    (text.trim().to_string(), TapDirective::None)
}

fn split_directive_keyword(text: &str) -> (&str, &str) {
    match text.find(|c: char| c.is_ascii_whitespace()) {
        Some(pos) => (&text[..pos], text[pos..].trim()),
        None => (text, ""),
    }
}

/// Format a list of test results and diagnostics into a strict TAP 14 stream.
#[must_use]
pub fn format_tap14(results: &[TapTestResult], diagnostics: &[String]) -> String {
    let mut out = String::new();
    out.push_str("TAP version 14\n");
    for diag in diagnostics {
        out.push_str("# ");
        out.push_str(&diag.replace(['\r', '\n'], " "));
        out.push('\n');
    }
    out.push_str(&format!("1..{}\n", results.len()));
    for (idx, res) in results.iter().enumerate() {
        let status = if res.ok { "ok" } else { "not ok" };
        let num = res.number.unwrap_or((idx + 1) as u64);
        let desc = res.description.replace(['\r', '\n'], " ");
        match &res.directive {
            TapDirective::None => {
                out.push_str(&format!("{status} {num} - {desc}\n"));
            }
            TapDirective::Skip(reason) => {
                let clean = reason.replace(['\r', '\n'], " ");
                out.push_str(&format!("{status} {num} - {desc} # SKIP {clean}\n"));
            }
            TapDirective::Todo(reason) => {
                let clean = reason.replace(['\r', '\n'], " ");
                out.push_str(&format!("{status} {num} - {desc} # TODO {clean}\n"));
            }
        }
    }
    out
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn parses_tap14_with_directives_yaml_and_subtest() {
        let input = "\
TAP version 14
# differential run
1..4
ok 1 - oid header parity
not ok 2 - symlink corner # TODO pending follow-up
ok 3 - ssh integration # SKIP offline test
ok 4 - subtest group
    1..1
    ok 1 - inner check
    ---
    duration_ms: 2
    ...
";
        let stream = parse_tap(input).expect("valid TAP 14");
        assert_eq!(stream.version, Some(TapVersion::V14));
        assert_eq!(stream.subtest_count, 1);
        assert_eq!(stream.diagnostics, vec!["differential run"]);
        let s = stream.summary();
        assert_eq!(s.total, 4);
        assert_eq!(s.passed, 2);
        assert_eq!(s.failed, 0);
        assert_eq!(s.skipped, 1);
        assert_eq!(s.todo, 1);
        assert!(!s.bailed_out);
        assert_eq!(s.pass_rate_bps, 6666);
    }

    #[test]
    fn parses_skip_all_plan() {
        let stream = parse_tap("TAP version 13\n1..0 # SKIP no hardware\n").expect("skip-all");
        let plan = stream.plan.as_ref().expect("plan");
        assert_eq!(plan.end, 0);
        assert_eq!(plan.skip_reason.as_deref(), Some("no hardware"));
        assert_eq!(stream.summary().pass_rate_bps, 0);
    }

    #[test]
    fn parses_bail_out_without_plan() {
        let stream = parse_tap("TAP version 14\nok 1 - start\nBail out! boom\n").expect("bail");
        assert_eq!(stream.bail_out.as_deref(), Some("boom"));
        assert!(stream.summary().bailed_out);
        assert_eq!(stream.results.len(), 1);
    }

    #[test]
    fn rejects_malformed_streams_without_panicking() {
        let bad_inputs = [
            "",
            "TAP version 12\n1..0\n",
            "1..1\nTAP version 14\nok 1\n",
            "1..2\nok 1\n",
            "1..1\n1..1\nok 1\n",
            "1..1\nok 2 - wrong number\n",
            "1..1\nok 0 - zero number\n",
            "2..3\nok 1\n",
            "1..1 # SKIP nonzero\nok 1\n",
            "1..1\nok 1\n    ---\n    open: true\n",
            "garbage line\n",
        ];
        for bad in bad_inputs {
            assert!(parse_tap(bad).is_err(), "expected error for: {bad:?}");
        }
    }

    #[test]
    fn tap14_round_trips_strictly() {
        let results = vec![
            TapTestResult {
                ok: true,
                number: Some(1),
                description: "alpha".to_string(),
                directive: TapDirective::None,
            },
            TapTestResult {
                ok: true,
                number: Some(2),
                description: "beta".to_string(),
                directive: TapDirective::Skip("not applicable".to_string()),
            },
        ];
        let text = format_tap14(&results, &["header".to_string()]);
        let parsed = parse_tap(&text).expect("round-trip");
        assert_eq!(parsed.results, results);
        assert_eq!(parsed.diagnostics, vec!["header"]);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_classify_tap_line_total() {
        let buf: [u8; 6] = kani::any();
        let kind = classify_tap_line(&buf);
        assert!(matches!(
            kind,
            TapLineKind::Blank
                | TapLineKind::Version
                | TapLineKind::Plan
                | TapLineKind::Ok
                | TapLineKind::NotOk
                | TapLineKind::BailOut
                | TapLineKind::Diagnostic
                | TapLineKind::Indented
                | TapLineKind::Unknown
        ));
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_parse_plan_bytes_bounds() {
        let buf: [u8; 4] = kani::any();
        if let Some((start, end)) = parse_plan_bytes(&buf) {
            assert!(start == 1);
            assert!(end <= 9);
        }
    }

    #[kani::proof]
    fn kani_compute_pass_rate_bps_bounded() {
        let passed: u64 = kani::any();
        let total: u64 = kani::any();
        let bps = compute_pass_rate_bps(passed, total);
        assert!(bps <= BPS_SCALE);
        if total == 0 {
            assert!(bps == 0);
        }
    }
}
