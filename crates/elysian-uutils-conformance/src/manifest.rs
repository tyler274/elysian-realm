//! Raw-byte differential parity classification and baseline summary types.

use crate::policy::compute_parity_bps;

/// Operational domains tested by `scripts/run-uutils-compat-suite.py`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompatDomain {
    /// Systemd unit and launcher helper pipelines.
    Systemd,
    /// Storage provisioning, alignment, and filesystem metadata operations.
    Storage,
    /// Developer text/diff/patch and build helper pipelines.
    Dev,
    /// CI hashing, encoding, search, and batch execution pipelines.
    Ci,
    /// Cryptographic digest and binary encoding checks.
    Crypto,
    /// Version-control diff/link/tree manipulation pipelines.
    Vcs,
    /// ZFS snapshot/formatting/block-alignment helper pipelines.
    Zfs,
    /// `elygit` object-store hashing and filesystem staging pipelines.
    Elygit,
}

impl CompatDomain {
    /// Canonical lowercase domain identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Systemd => "systemd",
            Self::Storage => "storage",
            Self::Dev => "dev",
            Self::Ci => "ci",
            Self::Crypto => "crypto",
            Self::Vcs => "vcs",
            Self::Zfs => "zfs",
            Self::Elygit => "elygit",
        }
    }
}

/// Outcome of comparing GNU vs `uutils` stdout, stderr, and exit code bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaseParity {
    /// Exact stdout bytes, stderr bytes (or non-empty class), and exit code matched.
    ExactMatch,
    /// Exit code differed between GNU and `uutils`.
    ExitCodeMismatch {
        /// Exit code returned by GNU.
        gnu: i32,
        /// Exit code returned by `uutils`.
        uutils: i32,
    },
    /// Raw stdout bytes differed between GNU and `uutils`.
    StdoutMismatch,
    /// Raw stderr bytes differed between GNU and `uutils`.
    StderrMismatch,
}

/// Compares raw stdout/stderr bytes and exit codes without lossy UTF-8 decoding.
pub fn check_case_parity(
    gnu_stdout: &[u8],
    uu_stdout: &[u8],
    gnu_stderr: &[u8],
    uu_stderr: &[u8],
    gnu_rc: i32,
    uu_rc: i32,
) -> CaseParity {
    if gnu_rc != uu_rc {
        return CaseParity::ExitCodeMismatch {
            gnu: gnu_rc,
            uutils: uu_rc,
        };
    }
    if gnu_stdout != uu_stdout {
        return CaseParity::StdoutMismatch;
    }
    if gnu_stderr != uu_stderr {
        return CaseParity::StderrMismatch;
    }
    CaseParity::ExactMatch
}

/// Aggregate differential compatibility baseline metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaselineSummary {
    /// Total differential cases executed.
    pub total_cases: u32,
    /// Cases with exact parity match.
    pub passed_cases: u32,
    /// Cases that diverged or require fallback to GNU.
    pub failed_cases: u32,
    /// Missing binaries requiring explicit Nix-store GNU fallback.
    pub missing_binaries: u32,
}

impl BaselineSummary {
    /// Returns the integer parity score in basis points (`0..=10000`).
    pub const fn parity_bps(self) -> u32 {
        compute_parity_bps(self.passed_cases, self.total_cases)
    }

    /// Returns `true` iff counts are self-consistent (`passed + failed == total`).
    pub const fn is_consistent(self) -> bool {
        match self.passed_cases.checked_add(self.failed_cases) {
            Some(sum) => sum == self.total_cases,
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_non_utf8_bytes_losslessly() {
        let raw_a = b"\xff\xfe\x00\x80ok\n";
        let raw_b = b"\xff\xfe\x00\x81ok\n";
        assert_eq!(
            check_case_parity(raw_a, raw_a, b"", b"", 0, 0),
            CaseParity::ExactMatch
        );
        assert_eq!(
            check_case_parity(raw_a, raw_b, b"", b"", 0, 0),
            CaseParity::StdoutMismatch
        );
        assert_eq!(
            check_case_parity(b"", b"", b"err1", b"err2", 1, 1),
            CaseParity::StderrMismatch
        );
        assert_eq!(
            check_case_parity(b"", b"", b"", b"", 0, 2),
            CaseParity::ExitCodeMismatch { gnu: 0, uutils: 2 }
        );
    }

    #[test]
    fn summary_consistency_and_bps() {
        let ok = BaselineSummary {
            total_cases: 40,
            passed_cases: 38,
            failed_cases: 2,
            missing_binaries: 4,
        };
        assert!(ok.is_consistent());
        assert_eq!(ok.parity_bps(), 9500);
        let bad = BaselineSummary {
            total_cases: 40,
            passed_cases: 38,
            failed_cases: 1,
            missing_binaries: 0,
        };
        assert!(!bad.is_consistent());
    }
}
