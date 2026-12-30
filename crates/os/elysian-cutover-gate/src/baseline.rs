//! Non-regressing pre-cutover readiness baseline parser and ratchet validator
//! (`DAB-1480`, `M28.6`).
//!
//! Strictly separates `passed_real_hw_passthrough`, `passed_emulated_stub`, and
//! `remaining_bare_metal_only` with zero external dependencies and rejects any
//! drive-serial or secret key tokens.

use alloc::string::String;

/// Required schema identifier for `tests/cutover-readiness-*.json`.
pub const BASELINE_SCHEMA: &str = "elysian-cutover-readiness/v1";

/// Forbidden key substrings (case-insensitive) to enforce zero drive serials or secrets.
const FORBIDDEN_TOKENS: [&str; 9] = [
    "drive_serial",
    "nvme_serial",
    "disk_serial",
    "\"serial\"",
    "\"wwn\"",
    "nvme-eui",
    "private_key",
    "password",
    "\"token\"",
];

/// Summary counts separating real hardware, stub/emulated, and remaining bare-metal items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaselineCounts {
    /// Checks verified on real physical hardware passthrough.
    pub passed_real_hw_passthrough: u32,
    /// Checks verified in emulated/stub simulation.
    pub passed_emulated_stub: u32,
    /// Checks that still require bare-metal execution.
    pub remaining_bare_metal_only: u32,
}

impl BaselineCounts {
    /// Checked sum of all three evidence buckets.
    #[inline]
    #[must_use]
    pub const fn checked_total(self) -> Option<u32> {
        match self
            .passed_real_hw_passthrough
            .checked_add(self.passed_emulated_stub)
        {
            Some(partial) => partial.checked_add(self.remaining_bare_metal_only),
            None => None,
        }
    }
}

/// Validated metadata and counts parsed from a readiness baseline JSON file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessBaseline {
    /// Baseline schema string.
    pub schema: String,
    /// Target device slug.
    pub device_id: String,
    /// Target CPU architecture slug.
    pub arch: String,
    /// Parsed bucket counts verified against array item lengths.
    pub counts: BaselineCounts,
}

/// Errors emitted while parsing or ratcheting a readiness baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaselineError {
    /// File contains a forbidden drive-serial or secret token.
    ForbiddenSerialOrSecret,
    /// Required schema field is missing or does not match [`BASELINE_SCHEMA`].
    InvalidSchema,
    /// Required string field (`device_id` or `arch`) is missing or empty.
    MissingRequiredField,
    /// Required summary count or bucket array is missing or malformed.
    MalformedJson,
    /// Declared summary count does not match its corresponding array length.
    CountArrayMismatch,
    /// Arithmetic overflow computing total baseline items.
    CountOverflow,
    /// `passed_real_hw_passthrough` regressed below baseline.
    RealHwRegressed,
    /// `passed_emulated_stub` regressed below baseline.
    EmulatedStubRegressed,
    /// `remaining_bare_metal_only` grew above baseline.
    BareMetalGrew,
    /// Total accounted items shrank below baseline.
    TotalItemsShrank,
}

/// Checks monotonic non-regression between `baseline` and `current` counts.
pub const fn check_baseline_non_regression(
    baseline: BaselineCounts,
    current: BaselineCounts,
) -> Result<(), BaselineError> {
    let base_total = match baseline.checked_total() {
        Some(t) => t,
        None => return Err(BaselineError::CountOverflow),
    };
    let cur_total = match current.checked_total() {
        Some(t) => t,
        None => return Err(BaselineError::CountOverflow),
    };
    if current.passed_real_hw_passthrough < baseline.passed_real_hw_passthrough {
        return Err(BaselineError::RealHwRegressed);
    }
    if current.passed_emulated_stub < baseline.passed_emulated_stub {
        return Err(BaselineError::EmulatedStubRegressed);
    }
    if current.remaining_bare_metal_only > baseline.remaining_bare_metal_only {
        return Err(BaselineError::BareMetalGrew);
    }
    if cur_total < base_total {
        return Err(BaselineError::TotalItemsShrank);
    }
    Ok(())
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    let mut i = 0;
    while i + nb.len() <= hb.len() {
        let mut matched = true;
        let mut j = 0;
        while j < nb.len() {
            if !hb[i + j].eq_ignore_ascii_case(&nb[j]) {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return true;
        }
        i += 1;
    }
    false
}

fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = alloc::format!("\"{key}\"");
    let start = json.find(&needle)?;
    let rest = &json[start + needle.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    let after_quote = after_colon.strip_prefix('"')?;
    let end = after_quote.find('"')?;
    Some(String::from(&after_quote[..end]))
}

fn extract_json_u32_field(json: &str, key: &str) -> Option<u32> {
    let needle = alloc::format!("\"{key}\"");
    let mut search_from = 0;
    while let Some(rel) = json[search_from..].find(&needle) {
        let abs = search_from + rel;
        let rest = &json[abs + needle.len()..];
        let colon = rest.find(':')?;
        let after_colon = rest[colon + 1..].trim_start();
        let bytes = after_colon.as_bytes();
        if let Some(&first) = bytes.first()
            && first.is_ascii_digit()
        {
            let mut end = 0;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            return after_colon[..end].parse::<u32>().ok();
        }
        search_from = abs + needle.len();
    }
    None
}

fn count_json_string_array_field(json: &str, key: &str) -> Option<u32> {
    let needle = alloc::format!("\"{key}\"");
    let mut search_from = 0;
    while let Some(rel) = json[search_from..].find(&needle) {
        let abs = search_from + rel;
        let rest = &json[abs + needle.len()..];
        let colon = rest.find(':')?;
        let after_colon = rest[colon + 1..].trim_start();
        if let Some(after_open) = after_colon.strip_prefix('[') {
            let mut count: u32 = 0;
            let mut in_str = false;
            let mut escaped = false;
            let mut saw_close = false;
            for b in after_open.bytes() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if in_str {
                    if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                    continue;
                }
                match b {
                    b'"' => {
                        in_str = true;
                        count = count.checked_add(1)?;
                    }
                    b']' => {
                        saw_close = true;
                        break;
                    }
                    _ => {}
                }
            }
            return if saw_close { Some(count) } else { None };
        }
        search_from = abs + needle.len();
    }
    None
}

/// Parses and validates a readiness baseline JSON document with strict
/// serial/secret rejection and summary-to-array count parity checks.
pub fn parse_readiness_baseline(json: &str) -> Result<ReadinessBaseline, BaselineError> {
    let mut t = 0;
    while t < FORBIDDEN_TOKENS.len() {
        if contains_ascii_case_insensitive(json, FORBIDDEN_TOKENS[t]) {
            return Err(BaselineError::ForbiddenSerialOrSecret);
        }
        t += 1;
    }

    let schema = extract_json_string_field(json, "schema").ok_or(BaselineError::InvalidSchema)?;
    if schema != BASELINE_SCHEMA {
        return Err(BaselineError::InvalidSchema);
    }

    let device_id =
        extract_json_string_field(json, "device_id").ok_or(BaselineError::MissingRequiredField)?;
    let arch =
        extract_json_string_field(json, "arch").ok_or(BaselineError::MissingRequiredField)?;
    if device_id.is_empty() || arch.is_empty() {
        return Err(BaselineError::MissingRequiredField);
    }

    let real_hw_sum = extract_json_u32_field(json, "passed_real_hw_passthrough_count")
        .ok_or(BaselineError::MalformedJson)?;
    let stub_sum = extract_json_u32_field(json, "passed_emulated_stub_count")
        .ok_or(BaselineError::MalformedJson)?;
    let bm_sum = extract_json_u32_field(json, "remaining_bare_metal_only_count")
        .ok_or(BaselineError::MalformedJson)?;

    let real_hw_len = count_json_string_array_field(json, "passed_real_hw_passthrough")
        .ok_or(BaselineError::MalformedJson)?;
    let stub_len = count_json_string_array_field(json, "passed_emulated_stub")
        .ok_or(BaselineError::MalformedJson)?;
    let bm_len = count_json_string_array_field(json, "remaining_bare_metal_only")
        .ok_or(BaselineError::MalformedJson)?;

    if real_hw_sum != real_hw_len || stub_sum != stub_len || bm_sum != bm_len {
        return Err(BaselineError::CountArrayMismatch);
    }

    let counts = BaselineCounts {
        passed_real_hw_passthrough: real_hw_sum,
        passed_emulated_stub: stub_sum,
        remaining_bare_metal_only: bm_sum,
    };
    let _ = counts.checked_total().ok_or(BaselineError::CountOverflow)?;

    Ok(ReadinessBaseline {
        schema,
        device_id,
        arch,
        counts,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::matrix::{
        CYRENE_X86_64_MATRIX, LAPTOP_X86_64_MATRIX, TABLET_AARCH64_MATRIX, run_device_stub_matrix,
    };

    const CYRENE_JSON: &str = include_str!("../../../../tests/cutover-readiness-cyrene.json");
    const LAPTOP_JSON: &str = include_str!("../../../../tests/cutover-readiness-laptop.json");
    const TABLET_JSON: &str = include_str!("../../../../tests/cutover-readiness-tablet.json");

    #[test]
    fn committed_baselines_parse_cleanly_and_match_stub_counts() {
        let cases = [
            (CYRENE_JSON, &CYRENE_X86_64_MATRIX, "x86_64"),
            (LAPTOP_JSON, &LAPTOP_X86_64_MATRIX, "x86_64"),
            (TABLET_JSON, &TABLET_AARCH64_MATRIX, "aarch64"),
        ];
        for (raw, profile, expected_arch) in cases {
            let parsed = parse_readiness_baseline(raw).expect("baseline parses cleanly");
            assert_eq!(parsed.device_id, profile.device_id);
            assert_eq!(parsed.arch, expected_arch);
            assert_eq!(parsed.counts.passed_real_hw_passthrough, 0);
            let report = run_device_stub_matrix(profile);
            assert_eq!(
                parsed.counts.passed_emulated_stub,
                report.passed_emulated_stub
            );
            assert!(parsed.counts.remaining_bare_metal_only > 0);
            assert_eq!(
                check_baseline_non_regression(parsed.counts, parsed.counts),
                Ok(())
            );
        }
    }

    #[test]
    fn baseline_rejects_serials_and_regressions() {
        let poisoned = r#"{"schema":"elysian-cutover-readiness/v1","device_id":"x","arch":"x86_64","drive_serial":"REDACTED"}"#;
        assert_eq!(
            parse_readiness_baseline(poisoned),
            Err(BaselineError::ForbiddenSerialOrSecret)
        );

        let base = BaselineCounts {
            passed_real_hw_passthrough: 1,
            passed_emulated_stub: 8,
            remaining_bare_metal_only: 5,
        };
        assert_eq!(
            check_baseline_non_regression(
                base,
                BaselineCounts {
                    passed_real_hw_passthrough: 0,
                    ..base
                }
            ),
            Err(BaselineError::RealHwRegressed)
        );
        assert_eq!(
            check_baseline_non_regression(
                base,
                BaselineCounts {
                    passed_emulated_stub: 7,
                    ..base
                }
            ),
            Err(BaselineError::EmulatedStubRegressed)
        );
        assert_eq!(
            check_baseline_non_regression(
                base,
                BaselineCounts {
                    remaining_bare_metal_only: 6,
                    ..base
                }
            ),
            Err(BaselineError::BareMetalGrew)
        );
        assert_eq!(
            check_baseline_non_regression(
                base,
                BaselineCounts {
                    passed_real_hw_passthrough: 2,
                    passed_emulated_stub: 8,
                    remaining_bare_metal_only: 4,
                }
            ),
            Ok(())
        );
    }
}
