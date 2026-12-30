//! Integration tests running the full M47 Purple-Team audit against the repo.

#[cfg(not(miri))]
use std::path::PathBuf;

use elysian_systemd_audit::audit::AuditReport;
use elysian_systemd_audit::{
    AtomicAuditLatch, MAX_AUDIT_PROBES, MAX_M47_CRATES, audit_dbus_and_varlink,
    audit_ffi_contracts, audit_init_pid1, audit_journal_and_logind, audit_sysdaemons_tmpfiles,
    audit_udevd, audit_unit_and_specifier, pack_audit_latch, unpack_audit_latch,
    validate_audit_batch,
};
#[cfg(not(miri))]
use elysian_systemd_audit::{M47_CRATE_NAMES, Severity, run_full_audit};

#[cfg(not(miri))]
fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

#[test]
fn m47_adversarial_probes_pass_in_memory() {
    let mut report = AuditReport::default();
    audit_unit_and_specifier(&mut report);
    audit_init_pid1(&mut report);
    audit_journal_and_logind(&mut report);
    audit_sysdaemons_tmpfiles(&mut report);
    audit_udevd(&mut report);
    audit_dbus_and_varlink(&mut report);
    audit_ffi_contracts(&mut report);
    assert!(report.has_no_blockers());
    assert!(report.probes_run >= 15);
    assert_eq!(report.probes_run, report.probes_passed);
}

#[test]
#[cfg(not(miri))]
fn full_m47_purple_team_audit_passes_with_zero_blockers() {
    let report = run_full_audit(&repo_root());
    assert!(
        report.has_no_blockers(),
        "unexpected High/Critical findings: {:?}",
        report.findings
    );
    assert!(report.probes_run >= 25);
    assert_eq!(report.probes_run, report.probes_passed);
    assert_eq!(M47_CRATE_NAMES.len(), MAX_M47_CRATES);
    assert!(
        report
            .findings
            .iter()
            .all(|f| matches!(f.severity, Severity::Info | Severity::Low))
    );
    // M47-1, M47-2, M47-4, M47-5, M47-6, and M47-7 were remediated in DAB-3408 (M49.1).
    for closed in ["M47-1", "M47-2", "M47-4", "M47-5", "M47-6", "M47-7"] {
        assert!(
            !report.findings.iter().any(|f| f.id == closed),
            "expected finding {closed} to be closed"
        );
    }
}

#[test]
fn audit_latch_and_batch_validation() {
    assert!(validate_audit_batch(MAX_M47_CRATES, MAX_AUDIT_PROBES));
    assert!(!validate_audit_batch(0, 1));
    assert!(!validate_audit_batch(MAX_M47_CRATES + 1, 1));
    assert!(!validate_audit_batch(1, 0));
    assert!(!validate_audit_batch(1, MAX_AUDIT_PROBES + 1));

    let word = pack_audit_latch(true, 42, 7);
    assert_eq!(unpack_audit_latch(word), (true, 42, 7));

    let latch = AtomicAuditLatch::new();
    assert!(latch.record_probe_pass());
    assert_eq!(latch.snapshot(), (false, 1, 1));
    latch.trip_fault();
    assert!(!latch.record_probe_pass());
    assert_eq!(latch.snapshot(), (true, 1, 1));
}
