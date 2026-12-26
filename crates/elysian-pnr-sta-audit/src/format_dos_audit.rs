//! Malformed `SDF`, `SDC`, `VCD`, and `FST` DoS and Tcl command-injection
//! auditor (`85A`, `85E`, `DAB-1439`, `DAB-1443`).

use crate::PnrAuditError;

/// Maximum input byte length permitted for parsed constraint/trace files (16 MiB).
pub const MAX_FORMAT_BYTES: usize = 16_777_216;
/// Maximum paren/brace/bracket nesting depth permitted in `SDC`/`SDF`.
pub const MAX_NESTING_DEPTH: usize = 64;
/// Maximum whitespace-separated tokens permitted per input.
pub const MAX_TOKENS: usize = 262_144;
/// Maximum finite delay value permitted in `SDF` timing annotations (1 ms in ps).
pub const MAX_SDF_DELAY_PS: u64 = 1_000_000_000;

fn contains_forbidden_tcl(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return false;
    }
    if trimmed.contains('`') || trimmed.contains("$(") {
        return true;
    }
    let first = trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        first.as_str(),
        "exec" | "source" | "eval" | "open" | "socket" | "puts"
    ) {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("[exec ")
        || lower.contains("[source ")
        || lower.contains("[eval ")
        || lower.contains("[open ")
        || lower.contains("file delete")
}

/// Validates an `SDF` delay value (must be finite, non-negative, and within [`MAX_SDF_DELAY_PS`]).
pub const fn validate_sdf_delay_ps(delay_ps: f64) -> Result<f64, PnrAuditError> {
    if delay_ps.is_finite() && delay_ps >= 0.0 && delay_ps <= (MAX_SDF_DELAY_PS as f64) {
        Ok(delay_ps)
    } else {
        Err(PnrAuditError::FormatDosRejected)
    }
}

/// Validates `SDC`/`XDC`/`SDF`/`VCD`/`FST` text input against size, control-byte,
/// nesting-depth, token-count, and Tcl command-injection attacks.
pub fn validate_constraint_or_trace(text: &str, check_tcl: bool) -> Result<(), PnrAuditError> {
    if text.len() > MAX_FORMAT_BYTES {
        return Err(PnrAuditError::FormatDosRejected);
    }
    let mut depth: usize = 0;
    for b in text.bytes() {
        if (b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t') || b == 0x7f {
            return Err(PnrAuditError::FormatDosRejected);
        }
        match b {
            b'(' | b'{' | b'[' => {
                depth = depth
                    .checked_add(1)
                    .ok_or(PnrAuditError::FormatDosRejected)?;
                if depth > MAX_NESTING_DEPTH {
                    return Err(PnrAuditError::FormatDosRejected);
                }
            }
            b')' | b'}' | b']' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or(PnrAuditError::FormatDosRejected)?;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(PnrAuditError::FormatDosRejected);
    }
    let mut token_count: usize = 0;
    for _ in text.split_whitespace() {
        token_count = token_count
            .checked_add(1)
            .ok_or(PnrAuditError::FormatDosRejected)?;
        if token_count > MAX_TOKENS {
            return Err(PnrAuditError::FormatDosRejected);
        }
    }
    if check_tcl {
        for line in text.lines() {
            if contains_forbidden_tcl(line) {
                return Err(PnrAuditError::ConstraintInjection);
            }
        }
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn allows_clean_sdc_and_rejects_dos_and_tcl_injection() {
        let ok_sdc = "create_clock -name sys_clk -period 10.0 [get_ports clk]\n";
        assert_eq!(validate_constraint_or_trace(ok_sdc, true), Ok(()));
        assert_eq!(validate_sdf_delay_ps(125.0), Ok(125.0));
        assert_eq!(
            validate_sdf_delay_ps(-1.0),
            Err(PnrAuditError::FormatDosRejected)
        );
        assert_eq!(
            validate_sdf_delay_ps(f64::NAN),
            Err(PnrAuditError::FormatDosRejected)
        );
        assert_eq!(
            validate_sdf_delay_ps(MAX_SDF_DELAY_PS as f64 + 1.0),
            Err(PnrAuditError::FormatDosRejected)
        );

        let deep = format!(
            "{}{}",
            "(".repeat(MAX_NESTING_DEPTH + 1),
            ")".repeat(MAX_NESTING_DEPTH + 1)
        );
        assert_eq!(
            validate_constraint_or_trace(&deep, false),
            Err(PnrAuditError::FormatDosRejected)
        );
        assert_eq!(
            validate_constraint_or_trace("create_clock [get_ports clk\n", true),
            Err(PnrAuditError::FormatDosRejected)
        );
        assert_eq!(
            validate_constraint_or_trace("a\x00b", false),
            Err(PnrAuditError::FormatDosRejected)
        );
        assert_eq!(
            validate_constraint_or_trace("exec /bin/sh -c id\n", true),
            Err(PnrAuditError::ConstraintInjection)
        );
        assert_eq!(
            validate_constraint_or_trace("set x [source /etc/passwd]\n", true),
            Err(PnrAuditError::ConstraintInjection)
        );
        assert_eq!(
            validate_constraint_or_trace("file delete -force /tmp/x\n", true),
            Err(PnrAuditError::ConstraintInjection)
        );
    }
}
