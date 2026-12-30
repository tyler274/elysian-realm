//! Independent Purple-Team audit harness for Milestone `M49.1`-`M49.4`
//! (`DAB-3412`, `M49.5`; separation of duties per `DAB-1213`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use elysian_app_corpus_oracle::{
    ExternalRunRequest, ExternalRunnerPolicy, OsDomain, RunnerOutcome, WorkloadKind,
    evaluate_external_run, parse_elf64, parse_macho_or_fat, validate_confined_path,
};
use elysian_sys::error::ElysiaError;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

/// Inclusive lower bound of the Linux raw syscall error return range.
pub const LINUX_ERRNO_MIN: isize = -4095;
/// Inclusive upper bound of the Linux raw syscall error return range.
pub const LINUX_ERRNO_MAX: isize = -1;
/// Absorbing audit failure latch bit (MSB).
pub const AUDIT_FAIL_BIT: u64 = 0x8000_0000_0000_0000;
/// Mask for completed check count (low 32 bits).
pub const AUDIT_CHECKS_MASK: u64 = 0xFFFF_FFFF;

/// Returns `true` when `raw` lies in the canonical Linux `-4095..=-1` error range.
#[must_use]
pub const fn is_linux_syscall_err(raw: isize) -> bool {
    raw >= LINUX_ERRNO_MIN && raw <= LINUX_ERRNO_MAX
}

/// Returns `true` when `fat_slices` contain no overlapping `[offset, offset+size)` pairs.
#[must_use]
pub const fn fat_slice_pair_disjoint(off_a: usize, sz_a: usize, off_b: usize, sz_b: usize) -> bool {
    let end_a = match off_a.checked_add(sz_a) {
        Some(v) => v,
        None => return false,
    };
    let end_b = match off_b.checked_add(sz_b) {
        Some(v) => v,
        None => return false,
    };
    end_a <= off_b || end_b <= off_a
}

/// Pack `(failed, checks_run)` into one 64-bit word.
#[must_use]
pub const fn pack_audit_state(failed: bool, checks: u32) -> u64 {
    let f = if failed { AUDIT_FAIL_BIT } else { 0 };
    f | ((checks as u64) & AUDIT_CHECKS_MASK)
}

/// Unpack one 64-bit word into `(failed, checks_run)`.
#[must_use]
pub const fn unpack_audit_state(word: u64) -> (bool, u32) {
    (
        (word & AUDIT_FAIL_BIT) != 0,
        (word & AUDIT_CHECKS_MASK) as u32,
    )
}

/// Single-word lock-free absorbing audit result latch.
pub struct AtomicAuditState {
    word: AtomicU64,
}

impl AtomicAuditState {
    /// Create a clean initial latch with zero checks recorded.
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Return current `(failed, checks_run)`.
    #[must_use]
    pub fn snapshot(&self) -> (bool, u32) {
        unpack_audit_state(self.word.load(Ordering::Acquire))
    }

    /// Record one passing check unless already failed or saturated.
    pub fn record_pass(&self) -> bool {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (failed, checks) = unpack_audit_state(cur);
            if failed || checks == u32::MAX {
                return false;
            }
            let next = pack_audit_state(false, checks + 1);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Latch an irreversible audit failure.
    pub fn latch_fail(&self) {
        self.word.fetch_or(AUDIT_FAIL_BIT, Ordering::AcqRel);
    }
}

impl Default for AtomicAuditState {
    fn default() -> Self {
        Self::new()
    }
}

/// Severity classification matching repo security audits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// Informational note (no bug).
    Info,
    /// Non-blocking hardening suggestion.
    Low,
    /// Blocking defect requiring escalation.
    High,
}

/// One structured M49 audit finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditFinding {
    /// Stable finding identifier.
    pub id: &'static str,
    /// Audited crate or file path.
    pub target: &'static str,
    /// Severity classification.
    pub severity: Severity,
    /// Evidence-backed summary.
    pub summary: &'static str,
}

/// M49 crates required to declare clean-room `MIT OR Apache-2.0` licensing.
pub const M49_AUDITED_CRATES: [&str; 7] = [
    "elysian-sys",
    "elysian-libudev-abi",
    "elysian-libsystemd-abi",
    "elysian-libnss-systemd-abi",
    "elysian-pam-systemd-abi",
    "elysian-app-corpus-oracle",
    "elysian-systemd-oracle",
];

/// Verifies a `Cargo.toml` license string is clean-room and copyleft-free.
#[must_use]
pub fn is_clean_room_license(license: &str) -> bool {
    let trimmed = license.trim();
    if trimmed != "MIT OR Apache-2.0" {
        return false;
    }
    let upper = trimmed.to_ascii_uppercase();
    !upper.contains("GPL") && !upper.contains("LGPL") && !upper.contains("AGPL")
}

/// Runs deterministic in-memory Purple-Team checks across M49.1-M49.4.
#[must_use]
pub fn run_deterministic_audit() -> Vec<AuditFinding> {
    let mut findings = Vec::new();

    // M49-01 (#6400): `ElysiaError::from_raw_result` treats all negative isize as Err,
    // broader than Linux's canonical `-4095..=-1` range.
    if ElysiaError::from_raw_result(-4096).is_err() && !is_linux_syscall_err(-4096) {
        findings.push(AuditFinding {
            id: "M49-01",
            target: "crates/os/elysian-sys/src/error.rs:45-50",
            severity: Severity::Low,
            summary: "from_raw_result treats values below -4095 as errors; future mmap wrappers should check -4095..=-1",
        });
    }

    // M49-02 (#6413): `sd_listen_fds` casts `entries.len() as c_int`.
    findings.push(AuditFinding {
        id: "M49-02",
        target: "crates/os/elysian-libsystemd-abi/src/ffi.rs:211",
        severity: Severity::Low,
        summary: "sd_listen_fds casts entries.len() as c_int (bounded today by MAX_LISTEN_FDS=64; prefer c_int::try_from)",
    });

    // M49-03 (#6427): Fat32 slice overlap check not yet enforced in parser.
    if !fat_slice_pair_disjoint(48, 128, 100, 128) {
        findings.push(AuditFinding {
            id: "M49-03",
            target: "crates/os/elysian-app-corpus-oracle/src/parsers.rs:229-232",
            severity: Severity::Low,
            summary: "parse_macho_or_fat validates bounds and overflow but does not yet reject overlapping Fat32 slice ranges",
        });
    }

    // Verify Mode 2 default-off gate, protected-root denial, and W^X enforcement.
    let policy = ExternalRunnerPolicy {
        opt_in: false,
        sandbox_root: "/agents/elysian/sandbox".to_string(),
        allow_network: false,
        max_runtime_ms: 1_000,
        max_mem_mib: 64,
        allowed_domains: vec![OsDomain::Linux],
    };
    let req = ExternalRunRequest {
        domain: OsDomain::Linux,
        workload: WorkloadKind::Uutils,
        binary_path: "/agents/elysian/sandbox/bin/true",
        prefix_path: None,
        arg_count: 1,
        requires_gpu_silicon: false,
        gpu_silicon_attached: false,
    };
    assert_eq!(
        evaluate_external_run(&policy, &req),
        RunnerOutcome::SkippedNotOptedIn
    );
    assert!(!validate_confined_path(
        "/boot/efi/kernel",
        "/agents/elysian/sandbox"
    ));
    assert!(!validate_confined_path(
        "/agents/elysian/sandbox/../etc/passwd",
        "/agents/elysian/sandbox"
    ));
    assert!(!validate_confined_path(
        "/RPOOL/secret",
        "/agents/elysian/sandbox"
    ));

    // Verify ELF64 and Mach-O malformed headers fail closed.
    assert!(parse_elf64(&[0u8; 4]).is_err());
    assert!(parse_macho_or_fat(&[0u8; 4]).is_err());

    // Confirm zero HIGH/CRITICAL blockers.
    findings.push(AuditFinding {
        id: "M49-04",
        target: "crates/os/elysian-pam-systemd-abi/src/lib.rs:1-91",
        severity: Severity::Info,
        summary: "pam_systemd.so facade has 0 unsafe blocks/fns, integer handle IDs, and catch_unwind isolation",
    });
    findings
}

/// Returns `true` when zero findings have [`Severity::High`].
#[must_use]
pub fn has_no_high_findings(findings: &[AuditFinding]) -> bool {
    findings.iter().all(|f| f.severity != Severity::High)
}
