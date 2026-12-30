//! Byte-exact differential comparison for GNU vs Rust `uutils` coreutils
//! (`DAB-1431`, `M23.4`).

/// Maximum basis points (`100.00%`).
pub const MAX_PARITY_BPS: u32 = 10_000;

/// Raw process output captured for byte-exact comparison (preserving non-UTF-8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolOutput {
    /// Exit status code.
    pub exit_code: i32,
    /// Exact stdout bytes.
    pub stdout: Vec<u8>,
    /// Exact stderr bytes.
    pub stderr: Vec<u8>,
}

/// Differential parity classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffOutcome {
    /// Exact byte-for-byte match across exit code, stdout, and stderr.
    ExactMatch,
    /// Exit status differed.
    ExitMismatch,
    /// Stdout bytes differed.
    StdoutMismatch,
    /// Stderr bytes differed.
    StderrMismatch,
}

/// Compares authoritative GNU output against candidate `uutils` output.
#[must_use]
pub fn compare_outputs(gnu: &ToolOutput, uutils: &ToolOutput) -> DiffOutcome {
    if gnu.exit_code != uutils.exit_code {
        return DiffOutcome::ExitMismatch;
    }
    if gnu.stdout != uutils.stdout {
        return DiffOutcome::StdoutMismatch;
    }
    if gnu.stderr != uutils.stderr {
        return DiffOutcome::StderrMismatch;
    }
    DiffOutcome::ExactMatch
}

/// Computes basis-point parity (`0..=10_000`) using overflow-safe widening math.
///
/// Returns `0` when `total == 0` or `passed > total`.
#[must_use]
pub const fn parity_bps(passed: u64, total: u64) -> u32 {
    if total == 0 || passed > total {
        return 0;
    }
    if passed == total {
        return MAX_PARITY_BPS;
    }
    let scale = MAX_PARITY_BPS as u64;
    if passed <= u64::MAX / scale {
        ((passed * scale) / total) as u32
    } else {
        let scaled = (passed as u128) * (MAX_PARITY_BPS as u128);
        (scaled / (total as u128)) as u32
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn compares_non_utf8_bytes_and_computes_bps() {
        let a = ToolOutput {
            exit_code: 0,
            stdout: vec![0xff, 0xfe, b'\n'],
            stderr: Vec::new(),
        };
        let b = a.clone();
        assert_eq!(compare_outputs(&a, &b), DiffOutcome::ExactMatch);

        let c = ToolOutput {
            stdout: vec![0xff, 0xfd, b'\n'],
            ..a.clone()
        };
        assert_eq!(compare_outputs(&a, &c), DiffOutcome::StdoutMismatch);
        assert_eq!(
            compare_outputs(
                &a,
                &ToolOutput {
                    exit_code: 1,
                    ..a.clone()
                }
            ),
            DiffOutcome::ExitMismatch
        );
        assert_eq!(
            compare_outputs(
                &a,
                &ToolOutput {
                    stderr: b"err".to_vec(),
                    ..a.clone()
                }
            ),
            DiffOutcome::StderrMismatch
        );

        assert_eq!(parity_bps(0, 0), 0);
        assert_eq!(parity_bps(10, 5), 0);
        assert_eq!(parity_bps(3, 4), 7_500);
        assert_eq!(parity_bps(10, 10), MAX_PARITY_BPS);
    }
}
