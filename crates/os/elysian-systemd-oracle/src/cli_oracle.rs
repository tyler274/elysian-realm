//! Differential CLI behavior comparator for `systemctl`, `journalctl`,
//! `udevadm`, and `loginctl`.

/// Single CLI oracle test expectation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliOracleCase<'a> {
    /// Tool basename (`"systemctl"`, `"journalctl"`, `"udevadm"`, `"loginctl"`).
    pub tool: &'a str,
    /// Expected process exit code.
    pub expected_rc: i32,
    /// Required substring in stdout (empty to skip substring assertion).
    pub required_substring: &'a str,
}

/// Outcome of comparing one CLI invocation against its expectation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CliOracleResult {
    /// Whether the exit code matched verbatim.
    pub rc_match: bool,
    /// Whether the required stdout substring was present.
    pub stdout_match: bool,
    /// Overall pass (`rc_match && stdout_match`).
    pub passed: bool,
}

/// Compares actual CLI exit code and stdout against the oracle expectation.
#[must_use]
pub fn compare_cli_outputs(
    case: &CliOracleCase<'_>,
    actual_rc: i32,
    actual_stdout: &str,
) -> CliOracleResult {
    let rc_match = actual_rc == case.expected_rc;
    let stdout_match =
        case.required_substring.is_empty() || actual_stdout.contains(case.required_substring);
    CliOracleResult {
        rc_match,
        stdout_match,
        passed: rc_match && stdout_match,
    }
}
