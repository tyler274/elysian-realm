//! Zero-dependency strict flat-JSON parser and non-regressing baseline scorer.

use crate::error::DevQaError;
use crate::suite::{MAX_SCORE_BP, ProbeSuite, ProbeTarget, SCHEMA_VERSION, SUITE_COUNT};

/// Maximum accepted byte length of a single flat-JSON QA report payload (16 KiB).
pub const MAX_REPORT_JSON_BYTES: usize = 16_384;
/// Maximum accepted byte length of a baseline budget JSON file (32 KiB).
pub const MAX_BASELINE_JSON_BYTES: usize = 32_768;
/// Maximum number of `(suite, target)` entries permitted in one baseline file.
pub const MAX_BASELINE_ENTRIES: usize = SUITE_COUNT * 2;
/// Maximum permitted string token byte length in parsed flat JSON.
pub const MAX_TOKEN_BYTES: usize = 128;

/// Parsed flat-JSON output emitted by one QA probe suite run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QaSample {
    /// Schema version (must equal [`SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Probe suite that produced this sample.
    pub suite: ProbeSuite,
    /// Target tier (`l1` or `l2`).
    pub target: ProbeTarget,
    /// Count of passed assertions within the suite.
    pub passed_checks: u32,
    /// Count of failed assertions within the suite.
    pub failed_checks: u32,
    /// Measured p95 latency in microseconds.
    pub p95_latency_us: u64,
    /// Idle CPU usage in permille (`0..=1000` per logical CPU; multi-core sum allowed).
    pub idle_cpu_permille: u64,
    /// Measured idle syscalls per second.
    pub idle_syscalls_per_sec: u64,
    /// Count of `<defunct>` zombie tasks observed.
    pub zombies: u32,
    /// Count of dropped stdout frames observed.
    pub dropped_stdout: u32,
    /// Reported free root filesystem headroom in MiB.
    pub free_mib: u64,
    /// Whether reboot durability (new `boot_id`, ESP intact, rollback entry present) passed.
    pub reboot_durability_ok: bool,
}

/// Non-regressing budget entry for one `(suite, target)` pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QaBaselineEntry {
    /// Probe suite identifier.
    pub suite: ProbeSuite,
    /// Target tier (`l1` or `l2`).
    pub target: ProbeTarget,
    /// Minimum required passed assertions (`>=`).
    pub min_passed_checks: u32,
    /// Maximum allowed failed assertions (`<=`).
    pub max_failed_checks: u32,
    /// Maximum allowed p95 latency in microseconds (`<=`).
    pub max_p95_latency_us: u64,
    /// Maximum allowed idle CPU usage in permille (`<=`).
    pub max_idle_cpu_permille: u64,
    /// Maximum allowed idle syscalls per second (`<=`).
    pub max_idle_syscalls_per_sec: u64,
    /// Maximum allowed `<defunct>` zombie count (`<=`).
    pub max_zombies: u32,
    /// Maximum allowed dropped stdout count (`<=`).
    pub max_dropped_stdout: u32,
    /// Minimum required free root filesystem headroom in MiB (`>=`).
    pub min_free_mib: u64,
    /// Whether `reboot_durability_ok` must be `true`.
    pub require_reboot_durability: bool,
}

/// Parsed baseline file containing up to [`MAX_BASELINE_ENTRIES`] records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QaBaselineFile {
    /// Schema version (must equal [`SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Fixed storage array; only `entries[..len]` are populated.
    pub entries: [Option<QaBaselineEntry>; MAX_BASELINE_ENTRIES],
    /// Number of populated entries.
    pub len: usize,
}

impl QaBaselineFile {
    /// Looks up the budget for `(suite, target)`.
    #[must_use]
    pub fn find(&self, suite: ProbeSuite, target: ProbeTarget) -> Option<QaBaselineEntry> {
        let mut i = 0usize;
        while i < self.len {
            if let Some(entry) = self.entries[i]
                && entry.suite == suite
                && entry.target == target
            {
                return Some(entry);
            }
            i += 1;
        }
        None
    }
}

/// Per-suite regression verdict produced by [`compare_against_baseline`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteScore {
    /// Suite evaluated.
    pub suite: ProbeSuite,
    /// Target tier evaluated.
    pub target: ProbeTarget,
    /// `true` iff every non-regressing budget condition passed.
    pub passed: bool,
    /// `passed_checks < min_passed_checks`.
    pub checks_regressed: bool,
    /// `failed_checks > max_failed_checks`.
    pub failures_regressed: bool,
    /// `p95_latency_us > max_p95_latency_us`.
    pub latency_regressed: bool,
    /// `idle_cpu_permille > max_idle_cpu_permille`.
    pub cpu_regressed: bool,
    /// `idle_syscalls_per_sec > max_idle_syscalls_per_sec`.
    pub syscalls_regressed: bool,
    /// `zombies > max_zombies`.
    pub zombies_regressed: bool,
    /// `dropped_stdout > max_dropped_stdout`.
    pub stdout_regressed: bool,
    /// `free_mib < min_free_mib`.
    pub free_space_regressed: bool,
    /// `require_reboot_durability && !reboot_durability_ok`.
    pub durability_regressed: bool,
}

/// Aggregate basis-point QA summary across evaluated suites.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QaScoreSummary {
    /// Total suites evaluated.
    pub total_suites: u32,
    /// Number of suites that passed with zero regressions.
    pub passed_suites: u32,
    /// Basis-point score in `0..=10_000` (`floor(passed * 10_000 / total)`).
    pub score_bp: u32,
    /// `true` iff `total_suites > 0 && passed_suites == total_suites`.
    pub all_passed: bool,
}

/// Computes `floor(passed * 10_000 / total)` clamped to `0..=MAX_SCORE_BP`.
#[must_use]
pub const fn compute_score_bp(passed: u32, total: u32) -> u32 {
    if total == 0 {
        return 0;
    }
    let clamped = if passed > total { total } else { passed };
    ((clamped as u64 * MAX_SCORE_BP as u64) / total as u64) as u32
}

/// Compares a single [`QaSample`] against its non-regressing [`QaBaselineEntry`].
///
/// Fails closed if `(suite, target)` or `schema_version` do not match.
pub fn compare_against_baseline(
    sample: &QaSample,
    budget: &QaBaselineEntry,
) -> Result<SuiteScore, DevQaError> {
    if sample.schema_version != SCHEMA_VERSION {
        return Err(DevQaError::SchemaMismatch);
    }
    if sample.suite != budget.suite || sample.target != budget.target {
        return Err(DevQaError::InvalidFieldValue);
    }

    let checks_regressed = sample.passed_checks < budget.min_passed_checks;
    let failures_regressed = sample.failed_checks > budget.max_failed_checks;
    let latency_regressed = sample.p95_latency_us > budget.max_p95_latency_us;
    let cpu_regressed = sample.idle_cpu_permille > budget.max_idle_cpu_permille;
    let syscalls_regressed = sample.idle_syscalls_per_sec > budget.max_idle_syscalls_per_sec;
    let zombies_regressed = sample.zombies > budget.max_zombies;
    let stdout_regressed = sample.dropped_stdout > budget.max_dropped_stdout;
    let free_space_regressed = sample.free_mib < budget.min_free_mib;
    let durability_regressed = budget.require_reboot_durability && !sample.reboot_durability_ok;

    let passed = !(checks_regressed
        || failures_regressed
        || latency_regressed
        || cpu_regressed
        || syscalls_regressed
        || zombies_regressed
        || stdout_regressed
        || free_space_regressed
        || durability_regressed);

    Ok(SuiteScore {
        suite: sample.suite,
        target: sample.target,
        passed,
        checks_regressed,
        failures_regressed,
        latency_regressed,
        cpu_regressed,
        syscalls_regressed,
        zombies_regressed,
        stdout_regressed,
        free_space_regressed,
        durability_regressed,
    })
}

/// Aggregates a slice of [`SuiteScore`] verdicts into a [`QaScoreSummary`].
#[must_use]
pub fn summarize_scores(scores: &[SuiteScore]) -> QaScoreSummary {
    let mut passed_suites = 0u32;
    let mut total_suites = 0u32;
    for score in scores {
        total_suites = total_suites.saturating_add(1);
        if score.passed {
            passed_suites = passed_suites.saturating_add(1);
        }
    }
    let score_bp = compute_score_bp(passed_suites, total_suites);
    QaScoreSummary {
        total_suites,
        passed_suites,
        score_bp,
        all_passed: total_suites > 0 && passed_suites == total_suites,
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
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

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, expected: u8) -> Result<(), DevQaError> {
        self.skip_ws();
        match self.bytes.get(self.pos) {
            Some(&b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(DevQaError::MalformedJson),
        }
    }

    fn parse_str(&mut self) -> Result<&'a str, DevQaError> {
        self.skip_ws();
        self.expect(b'"')?;
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                let slice = &self.bytes[start..self.pos];
                if slice.len() > MAX_TOKEN_BYTES {
                    return Err(DevQaError::InputTooLarge);
                }
                self.pos += 1;
                return core::str::from_utf8(slice).map_err(|_| DevQaError::InvalidUtf8);
            }
            // Reject control characters and escape sequences in strict flat-JSON tokens.
            if b < 0x20 || b == b'\\' || b == 0x7f {
                return Err(DevQaError::InvalidControlChar);
            }
            self.pos += 1;
        }
        Err(DevQaError::MalformedJson)
    }

    fn parse_u64(&mut self) -> Result<u64, DevQaError> {
        self.skip_ws();
        let start = self.pos;
        let mut val = 0u64;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                // Disallow leading zeros like "01".
                if self.pos == start + 1 && self.bytes[start] == b'0' {
                    return Err(DevQaError::InvalidFieldValue);
                }
                val = val
                    .checked_mul(10)
                    .and_then(|v| v.checked_add((b - b'0') as u64))
                    .ok_or(DevQaError::IntegerOverflow)?;
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(DevQaError::InvalidFieldValue);
        }
        Ok(val)
    }

    fn parse_u32(&mut self) -> Result<u32, DevQaError> {
        let v = self.parse_u64()?;
        u32::try_from(v).map_err(|_| DevQaError::IntegerOverflow)
    }

    fn parse_bool(&mut self) -> Result<bool, DevQaError> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(DevQaError::InvalidFieldValue)
        }
    }

    fn ensure_eof(&mut self) -> Result<(), DevQaError> {
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(DevQaError::MalformedJson)
        }
    }
}

fn mark_seen(mask: &mut u32, bit: u32) -> Result<(), DevQaError> {
    let flag = 1u32 << bit;
    if (*mask & flag) != 0 {
        return Err(DevQaError::DuplicateKey);
    }
    *mask |= flag;
    Ok(())
}

/// Strictly parses a flat-JSON QA probe report payload.
///
/// Rejects trailing data, duplicate keys, unknown keys, missing required fields,
/// nested objects/arrays, control characters, leading zeros, and integer overflow.
pub fn parse_qa_report_json(input: &[u8]) -> Result<QaSample, DevQaError> {
    if input.len() > MAX_REPORT_JSON_BYTES {
        return Err(DevQaError::InputTooLarge);
    }
    let _ = core::str::from_utf8(input).map_err(|_| DevQaError::InvalidUtf8)?;

    let mut cur = Cursor::new(input);
    cur.expect(b'{')?;
    if cur.peek() == Some(b'}') {
        return Err(DevQaError::MissingField);
    }

    let mut seen = 0u32;
    let mut schema_version = 0u32;
    let mut suite = ProbeSuite::ShellUutilsUx;
    let mut target = ProbeTarget::L1;
    let mut passed_checks = 0u32;
    let mut failed_checks = 0u32;
    let mut p95_latency_us = 0u64;
    let mut idle_cpu_permille = 0u64;
    let mut idle_syscalls_per_sec = 0u64;
    let mut zombies = 0u32;
    let mut dropped_stdout = 0u32;
    let mut free_mib = 0u64;
    let mut reboot_durability_ok = false;

    const REQUIRED_MASK: u32 = (1u32 << 12) - 1;

    loop {
        let key = cur.parse_str()?;
        cur.expect(b':')?;
        match key {
            "schema_version" => {
                mark_seen(&mut seen, 0)?;
                schema_version = cur.parse_u32()?;
            }
            "suite" => {
                mark_seen(&mut seen, 1)?;
                suite = ProbeSuite::parse(cur.parse_str()?).ok_or(DevQaError::InvalidFieldValue)?;
            }
            "target" => {
                mark_seen(&mut seen, 2)?;
                target =
                    ProbeTarget::parse(cur.parse_str()?).ok_or(DevQaError::InvalidFieldValue)?;
            }
            "passed_checks" => {
                mark_seen(&mut seen, 3)?;
                passed_checks = cur.parse_u32()?;
            }
            "failed_checks" => {
                mark_seen(&mut seen, 4)?;
                failed_checks = cur.parse_u32()?;
            }
            "p95_latency_us" => {
                mark_seen(&mut seen, 5)?;
                p95_latency_us = cur.parse_u64()?;
            }
            "idle_cpu_permille" => {
                mark_seen(&mut seen, 6)?;
                idle_cpu_permille = cur.parse_u64()?;
            }
            "idle_syscalls_per_sec" => {
                mark_seen(&mut seen, 7)?;
                idle_syscalls_per_sec = cur.parse_u64()?;
            }
            "zombies" => {
                mark_seen(&mut seen, 8)?;
                zombies = cur.parse_u32()?;
            }
            "dropped_stdout" => {
                mark_seen(&mut seen, 9)?;
                dropped_stdout = cur.parse_u32()?;
            }
            "free_mib" => {
                mark_seen(&mut seen, 10)?;
                free_mib = cur.parse_u64()?;
            }
            "reboot_durability_ok" => {
                mark_seen(&mut seen, 11)?;
                reboot_durability_ok = cur.parse_bool()?;
            }
            _ => return Err(DevQaError::UnknownKey),
        }
        match cur.peek() {
            Some(b',') => {
                cur.pos += 1;
            }
            Some(b'}') => {
                cur.pos += 1;
                break;
            }
            _ => return Err(DevQaError::MalformedJson),
        }
    }
    cur.ensure_eof()?;

    if seen != REQUIRED_MASK {
        return Err(DevQaError::MissingField);
    }
    if schema_version != SCHEMA_VERSION {
        return Err(DevQaError::SchemaMismatch);
    }

    Ok(QaSample {
        schema_version,
        suite,
        target,
        passed_checks,
        failed_checks,
        p95_latency_us,
        idle_cpu_permille,
        idle_syscalls_per_sec,
        zombies,
        dropped_stdout,
        free_mib,
        reboot_durability_ok,
    })
}

fn parse_baseline_entry(cur: &mut Cursor<'_>) -> Result<QaBaselineEntry, DevQaError> {
    cur.expect(b'{')?;
    if cur.peek() == Some(b'}') {
        return Err(DevQaError::MissingField);
    }

    let mut seen = 0u32;
    let mut suite = ProbeSuite::ShellUutilsUx;
    let mut target = ProbeTarget::L1;
    let mut min_passed_checks = 0u32;
    let mut max_failed_checks = 0u32;
    let mut max_p95_latency_us = 0u64;
    let mut max_idle_cpu_permille = 0u64;
    let mut max_idle_syscalls_per_sec = 0u64;
    let mut max_zombies = 0u32;
    let mut max_dropped_stdout = 0u32;
    let mut min_free_mib = 0u64;
    let mut require_reboot_durability = false;

    const ENTRY_REQUIRED_MASK: u32 = (1u32 << 11) - 1;

    loop {
        let key = cur.parse_str()?;
        cur.expect(b':')?;
        match key {
            "suite" => {
                mark_seen(&mut seen, 0)?;
                suite = ProbeSuite::parse(cur.parse_str()?).ok_or(DevQaError::InvalidFieldValue)?;
            }
            "target" => {
                mark_seen(&mut seen, 1)?;
                target =
                    ProbeTarget::parse(cur.parse_str()?).ok_or(DevQaError::InvalidFieldValue)?;
            }
            "min_passed_checks" => {
                mark_seen(&mut seen, 2)?;
                min_passed_checks = cur.parse_u32()?;
            }
            "max_failed_checks" => {
                mark_seen(&mut seen, 3)?;
                max_failed_checks = cur.parse_u32()?;
            }
            "max_p95_latency_us" => {
                mark_seen(&mut seen, 4)?;
                max_p95_latency_us = cur.parse_u64()?;
            }
            "max_idle_cpu_permille" => {
                mark_seen(&mut seen, 5)?;
                max_idle_cpu_permille = cur.parse_u64()?;
            }
            "max_idle_syscalls_per_sec" => {
                mark_seen(&mut seen, 6)?;
                max_idle_syscalls_per_sec = cur.parse_u64()?;
            }
            "max_zombies" => {
                mark_seen(&mut seen, 7)?;
                max_zombies = cur.parse_u32()?;
            }
            "max_dropped_stdout" => {
                mark_seen(&mut seen, 8)?;
                max_dropped_stdout = cur.parse_u32()?;
            }
            "min_free_mib" => {
                mark_seen(&mut seen, 9)?;
                min_free_mib = cur.parse_u64()?;
            }
            "require_reboot_durability" => {
                mark_seen(&mut seen, 10)?;
                require_reboot_durability = cur.parse_bool()?;
            }
            _ => return Err(DevQaError::UnknownKey),
        }
        match cur.peek() {
            Some(b',') => {
                cur.pos += 1;
            }
            Some(b'}') => {
                cur.pos += 1;
                break;
            }
            _ => return Err(DevQaError::MalformedJson),
        }
    }

    if seen != ENTRY_REQUIRED_MASK {
        return Err(DevQaError::MissingField);
    }

    Ok(QaBaselineEntry {
        suite,
        target,
        min_passed_checks,
        max_failed_checks,
        max_p95_latency_us,
        max_idle_cpu_permille,
        max_idle_syscalls_per_sec,
        max_zombies,
        max_dropped_stdout,
        min_free_mib,
        require_reboot_durability,
    })
}

/// Strictly parses a baseline budget JSON file (`schema_version` + flat array of `entries`).
pub fn parse_baseline_json(input: &[u8]) -> Result<QaBaselineFile, DevQaError> {
    if input.len() > MAX_BASELINE_JSON_BYTES {
        return Err(DevQaError::InputTooLarge);
    }
    let _ = core::str::from_utf8(input).map_err(|_| DevQaError::InvalidUtf8)?;

    let mut cur = Cursor::new(input);
    cur.expect(b'{')?;

    let mut seen = 0u32;
    let mut schema_version = 0u32;
    let mut entries = [None; MAX_BASELINE_ENTRIES];
    let mut len = 0usize;
    let mut pair_mask = 0u32;

    loop {
        let key = cur.parse_str()?;
        cur.expect(b':')?;
        match key {
            "schema_version" => {
                mark_seen(&mut seen, 0)?;
                schema_version = cur.parse_u32()?;
            }
            "entries" => {
                mark_seen(&mut seen, 1)?;
                cur.expect(b'[')?;
                if cur.peek() == Some(b']') {
                    return Err(DevQaError::InvalidBaselineCount);
                }
                loop {
                    if len >= MAX_BASELINE_ENTRIES {
                        return Err(DevQaError::InvalidBaselineCount);
                    }
                    let entry = parse_baseline_entry(&mut cur)?;
                    let pair_bit = entry.target.bit_index() * 8 + entry.suite.bit_index();
                    if (pair_mask & (1u32 << pair_bit)) != 0 {
                        return Err(DevQaError::DuplicateBaselineEntry);
                    }
                    pair_mask |= 1u32 << pair_bit;
                    entries[len] = Some(entry);
                    len += 1;
                    match cur.peek() {
                        Some(b',') => {
                            cur.pos += 1;
                        }
                        Some(b']') => {
                            cur.pos += 1;
                            break;
                        }
                        _ => return Err(DevQaError::MalformedJson),
                    }
                }
            }
            _ => return Err(DevQaError::UnknownKey),
        }
        match cur.peek() {
            Some(b',') => {
                cur.pos += 1;
            }
            Some(b'}') => {
                cur.pos += 1;
                break;
            }
            _ => return Err(DevQaError::MalformedJson),
        }
    }
    cur.ensure_eof()?;

    if seen != 0b11 {
        return Err(DevQaError::MissingField);
    }
    if schema_version != SCHEMA_VERSION {
        return Err(DevQaError::SchemaMismatch);
    }
    if len == 0 {
        return Err(DevQaError::InvalidBaselineCount);
    }

    Ok(QaBaselineFile {
        schema_version,
        entries,
        len,
    })
}
