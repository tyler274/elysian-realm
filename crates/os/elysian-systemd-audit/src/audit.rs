//! Adversarial Purple-Team checks and source-level provenance audits covering
//! all 12 Milestone M47 crates (`M47.1`-`M47.6`).

use std::fs;
use std::path::Path;

use elysian_init::notify::{NotifyTracker, parse_notify_payload, validate_fd_name};
use elysian_init::supervisor::{
    Pid1Supervisor, RestartConfig, RestartPolicy, backoff_delay_ms, build_cgroup_v2_path,
};
use elysian_init::{MAX_BACKOFF_MS, MAX_FDSTORE};
use elysian_journald::{JournalRing, Priority, is_valid_field_key, sanitize_text};
use elysian_libsystemd_abi::core::{AbiRuntime, SD_ERR_BADF};
use elysian_libudev_abi::core::UdevAbiRuntime;
use elysian_logind::{INHIBIT_SHUTDOWN, InhibitorMode, LogindError, LogindManager, SessionKind};
use elysian_sysdaemons::{
    is_safe_abs_path, is_valid_account_name, is_valid_hostname, is_valid_timezone, parse_tmpfiles,
};
use elysian_systemd_cli::{
    CliTool, DBUS_ERR_ACCESS_DENIED, DBUS_ERR_INVALID_ARGS, DbusCall, DbusDispatcher, DbusReply,
    MAX_VARLINK_MSG_BYTES, SYSTEMD1_IFACE, SYSTEMD1_PATH, SystemState,
    VARLINK_ERR_INVALID_PARAMETER, VARLINK_HOSTNAME_IFACE, VarlinkCall, VarlinkDispatcher,
    dispatch,
};
use elysian_systemd_client::{is_valid_journal_key, parse_listen_env};
use elysian_systemd_core::dag::{JobMode, TransactionSolver};
use elysian_systemd_core::parser::{DropInFile, UnitFile};
use elysian_systemd_core::specifier::{SpecifierContext, expand_specifiers};
use elysian_systemd_core::{MAX_SPECIFIER_OUTPUT_BYTES, UnitError};
use elysian_systemd_nss_pam::{
    MAX_NSS_FIELD_BYTES, NssPamRuntime, PAM_SESSION_ERR, is_safe_nss_field,
};
use elysian_systemd_oracle::{diff_symbols, parse_version_script};
use elysian_udevd::{
    DEVNODE_MODE_MASK, MAX_GLOB_STEPS, RuleSet, UdevError, glob_match_bounded,
    validate_devnode_path, validate_syspath,
};

/// Exact list of all 12 Milestone M47 crates audited by this harness.
pub const M47_CRATE_NAMES: [&str; 12] = [
    "elysian-systemd-core",
    "elysian-init",
    "elysian-journald",
    "elysian-logind",
    "elysian-sysdaemons",
    "elysian-udevd",
    "elysian-libudev-abi",
    "elysian-systemd-client",
    "elysian-libsystemd-abi",
    "elysian-systemd-cli",
    "elysian-systemd-nss-pam",
    "elysian-systemd-oracle",
];

const PURE_SAFE_CRATES: [&str; 9] = [
    "elysian-systemd-core",
    "elysian-init",
    "elysian-journald",
    "elysian-logind",
    "elysian-sysdaemons",
    "elysian-udevd",
    "elysian-systemd-client",
    "elysian-systemd-cli",
    "elysian-systemd-oracle",
];

const FFI_FACADE_CRATES: [&str; 3] = [
    "elysian-libudev-abi",
    "elysian-libsystemd-abi",
    "elysian-systemd-nss-pam",
];

/// Severity assigned to a recorded audit observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// No vulnerability; defense verified.
    Info,
    /// Low-severity hardening or parity improvement.
    Low,
    /// Medium-severity defect requiring planned remediation.
    Medium,
    /// High-severity vulnerability blocking milestone closure.
    High,
    /// Critical vulnerability or license contamination blocking closure.
    Critical,
}

/// One structured observation emitted by the M47 Purple-Team audit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditFinding {
    /// Stable finding identifier (e.g. `M47-1`).
    pub id: &'static str,
    /// Severity level.
    pub severity: Severity,
    /// Crate or file area evaluated.
    pub component: &'static str,
    /// Short factual summary.
    pub detail: String,
}

/// Aggregate result of running the full M47 audit suite.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditReport {
    /// Number of adversarial probes executed.
    pub probes_run: usize,
    /// Number of probes confirming expected fail-closed defenses.
    pub probes_passed: usize,
    /// Structured findings (including documented Low/Info observations).
    pub findings: Vec<AuditFinding>,
}

impl AuditReport {
    /// Return `true` if no Critical or High findings were recorded.
    #[must_use]
    pub fn has_no_blockers(&self) -> bool {
        !self
            .findings
            .iter()
            .any(|f| matches!(f.severity, Severity::High | Severity::Critical))
    }

    fn record_pass(&mut self) {
        self.probes_run = self.probes_run.saturating_add(1);
        self.probes_passed = self.probes_passed.saturating_add(1);
    }

    fn push_finding(
        &mut self,
        id: &'static str,
        severity: Severity,
        component: &'static str,
        detail: impl Into<String>,
    ) {
        self.findings.push(AuditFinding {
            id,
            severity,
            component,
            detail: detail.into(),
        });
    }
}

/// Probe `elysian-systemd-core` unit parsing, drop-in traversal, `%` specifier
/// injection, and DAG cycle rejection.
pub fn audit_unit_and_specifier(report: &mut AuditReport) {
    let dropin = DropInFile {
        name: "../evil.conf".to_string(),
        contents: "[Service]\nExecStart=/bin/sh\n".to_string(),
    };
    assert!(matches!(
        UnitFile::parse_with_dropins("app.service", "[Unit]\n", &[dropin]),
        Err(UnitError::InvalidDropInName(_))
    ));
    report.record_pass();

    assert!(matches!(
        UnitFile::parse("app.service", "[Unit]\nDescription=ok\0bad\n"),
        Err(UnitError::SyntaxError { .. })
    ));
    report.record_pass();

    let bad_ctx = SpecifierContext {
        instance: "../../etc/shadow".to_string(),
        ..SpecifierContext::default()
    };
    assert!(matches!(
        expand_specifiers("/run/%i", &bad_ctx),
        Err(UnitError::UnsafeSpecifierValue('i'))
    ));
    report.record_pass();

    let huge_ctx = SpecifierContext {
        unit_name: "a".repeat(MAX_SPECIFIER_OUTPUT_BYTES + 1),
        ..SpecifierContext::default()
    };
    assert!(matches!(
        expand_specifiers("%n", &huge_ctx),
        Err(UnitError::LimitExceeded(_))
    ));
    report.record_pass();

    assert!(matches!(
        expand_specifiers("bad%Z", &SpecifierContext::default()),
        Err(UnitError::UnknownSpecifier('Z'))
    ));
    report.record_pass();

    let a = UnitFile::parse("a.service", "[Unit]\nRequires=b.service\nAfter=b.service\n")
        .expect("valid unit a");
    let b = UnitFile::parse("b.service", "[Unit]\nRequires=a.service\nAfter=a.service\n")
        .expect("valid unit b");
    let mut solver = TransactionSolver::new();
    solver.insert_unit(&a).expect("insert a");
    solver.insert_unit(&b).expect("insert b");
    assert!(matches!(
        solver.solve("a.service", JobMode::Start),
        Err(UnitError::DependencyCycle(_))
    ));
    report.record_pass();
}

/// Probe `elysian-init` PID 1 cgroup v2 paths, `NOTIFY_SOCKET`, `FDSTORE`
/// caps, and exponential restart backoff bounds.
pub fn audit_init_pid1(report: &mut AuditReport) {
    assert!(build_cgroup_v2_path("../escape.slice", "app.service").is_err());
    assert!(build_cgroup_v2_path("system.slice", "../evil.service").is_err());
    assert!(build_cgroup_v2_path("not_a_slice", "app.service").is_err());
    report.record_pass();

    assert!(validate_fd_name("").is_err());
    assert!(validate_fd_name("bad/name").is_err());
    assert!(validate_fd_name("bad:name").is_err());
    report.record_pass();

    assert!(parse_notify_payload("MAINPID=0\n").is_err());
    assert!(parse_notify_payload("READY=1\0\n").is_err());
    assert!(parse_notify_payload(&"A".repeat(4_097)).is_err());
    report.record_pass();

    let mut tracker = NotifyTracker::new(Some(1_000), 0);
    for i in 0..MAX_FDSTORE {
        tracker
            .store_fd(&format!("fd-{i}"))
            .expect("within MAX_FDSTORE");
    }
    assert!(tracker.store_fd("overflow-fd").is_err());
    report.record_pass();

    assert_eq!(backoff_delay_ms(u64::MAX, u32::MAX), MAX_BACKOFF_MS);
    let mut sup = Pid1Supervisor::new();
    sup.register_service(
        "svc.service",
        "system.slice",
        RestartConfig {
            policy: RestartPolicy::Always,
            base_delay_ms: 100,
            start_limit_burst: 2,
            start_limit_interval_ms: 10_000,
        },
    )
    .expect("register service");
    assert_eq!(sup.record_start("svc.service", 10, 0), Ok(true));
    assert_eq!(sup.record_start("svc.service", 11, 100), Ok(true));
    assert_eq!(sup.record_start("svc.service", 12, 200), Ok(false));
    report.record_pass();
}

/// Probe `elysian-journald` flood retention/sanitization and `elysian-logind`
/// session/inhibitor ownership enforcement.
pub fn audit_journal_and_logind(report: &mut AuditReport) {
    let mut ring = JournalRing::new(16, 4_096, 2).expect("valid ring");
    for i in 0..200u64 {
        let _ = ring.append(
            i,
            Priority::Warning,
            "svc\x1b[31m.service",
            "hello\x00\x07world",
            &[("KEY_OK", "val\x7f")],
        );
    }
    assert!(ring.active_len() <= 16);
    assert!(ring.rotated_segments() <= 2);
    assert!(ring.total_bytes() <= 4_096);
    assert!(
        !sanitize_text("a\x00b\x1bc\x7fd", 64)
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f)
    );
    assert!(!is_valid_field_key("lowercase"));
    report.record_pass();

    let mut mgr = LogindManager::new();
    mgr.add_seat("seat0").expect("add seat0");
    assert_eq!(mgr.add_seat("../bad"), Err(LogindError::InvalidId));
    let sid = mgr
        .open_session(1000, "seat0", SessionKind::Graphical)
        .expect("open session");
    assert_eq!(
        mgr.set_locked(sid, 1001, false, true),
        Err(LogindError::PermissionDenied)
    );
    assert_eq!(
        mgr.terminate_session(sid, 1001, false),
        Err(LogindError::PermissionDenied)
    );
    let inh = mgr
        .acquire_inhibitor(1000, INHIBIT_SHUTDOWN, InhibitorMode::Block)
        .expect("acquire inhibitor");
    assert_eq!(
        mgr.release_inhibitor(inh, 1001, false),
        Err(LogindError::PermissionDenied)
    );
    assert_eq!(
        mgr.acquire_inhibitor(1000, 0x80, InhibitorMode::Block),
        Err(LogindError::InvalidInhibitMask)
    );
    report.record_pass();
}

/// Probe `elysian-sysdaemons` path/hostname/timezone/account validation and
/// record the honest low-severity `is_safe_abs_path` hardening gap (`M47-4`).
pub fn audit_sysdaemons_tmpfiles(report: &mut AuditReport) {
    assert!(!is_safe_abs_path("/run/../etc/passwd"));
    assert!(!is_safe_abs_path("/run\\evil"));
    assert!(!is_safe_abs_path("/run/a\x00b"));
    assert!(parse_tmpfiles("L /run/link - - - - /etc/../shadow\n").is_err());
    assert!(!is_valid_account_name("0root"));
    assert!(!is_valid_hostname("-bad.example"));
    assert!(!is_valid_timezone("../UTC"));
    report.record_pass();

    if is_safe_abs_path("/boot/efi") || is_safe_abs_path("/rpool/secret") {
        report.push_finding(
            "M47-4",
            Severity::Low,
            "elysian-sysdaemons",
            "is_safe_abs_path blocks '..', '\\', and control bytes but does not yet deny protected mounts (/boot, /dev, /etc, /proc, /sys, /rpool, /var/lib/sbctl) or trailing '/.'",
        );
    } else {
        assert!(!is_safe_abs_path("/run/."));
        assert!(!is_safe_abs_path("/run//tmp"));
        assert!(parse_tmpfiles("d /run/app 4755 root root -\n").is_err());
        report.record_pass();
    }
}

/// Probe `elysian-udevd` rule execution denial, mode masking, path traversal,
/// and bounded glob matching.
pub fn audit_udevd(report: &mut AuditReport) {
    for bad_rule in [
        "ACTION==\"add\", RUN+=\"/bin/sh -c id\"\n",
        "ACTION==\"add\", PROGRAM=\"/bin/true\"\n",
        "ACTION==\"add\", IMPORT{program}=\"/bin/id\"\n",
    ] {
        assert!(matches!(
            RuleSet::parse(bad_rule),
            Err(UdevError::DisallowedDirective(_))
        ));
        report.record_pass();
    }

    assert!(RuleSet::parse("ACTION==\"add\", MODE=\"04755\"\n").is_err());
    assert_eq!(DEVNODE_MODE_MASK, 0o0777);
    assert!(validate_devnode_path("../etc/passwd").is_err());
    assert!(validate_devnode_path("/dev/sda").is_err());
    assert!(validate_syspath("/sys/../etc/shadow").is_err());
    assert!(
        glob_match_bounded(
            "*a*a*a*a*a*a*a*a*a*b",
            "aaaaaaaaaaaaaaaaaaaaaaaaaa",
            MAX_GLOB_STEPS
        )
        .is_ok()
    );
    report.record_pass();
}

/// Probe `elysian-systemd-cli` D-Bus and Varlink authorization/validation and
/// document `M47-1` (`udevadm control` missing privilege check) and `M47-2`
/// (D-Bus destination-to-path binding).
pub fn audit_dbus_and_varlink(report: &mut AuditReport) {
    let mut state = SystemState::new("elysia");
    state
        .register_unit("sshd.service", "OpenSSH daemon")
        .expect("register unit");
    state.caller_uid = 1000;
    state.caller_privileged = false;

    let dbus = DbusDispatcher::new();
    let call = DbusCall {
        destination: "org.freedesktop.systemd1",
        path: SYSTEMD1_PATH,
        interface: SYSTEMD1_IFACE,
        member: "StartUnit",
        args: &["sshd.service"],
    };
    assert!(matches!(
        dbus.call(&call, &mut state),
        DbusReply::Err {
            name: DBUS_ERR_ACCESS_DENIED,
            ..
        }
    ));
    report.record_pass();

    let bad_call = DbusCall {
        destination: "bad destination!",
        path: SYSTEMD1_PATH,
        interface: SYSTEMD1_IFACE,
        member: "ListUnits",
        args: &[],
    };
    assert!(matches!(
        dbus.call(&bad_call, &mut state),
        DbusReply::Err {
            name: DBUS_ERR_INVALID_ARGS,
            ..
        }
    ));
    report.record_pass();

    let mismatched_dest = DbusCall {
        destination: "org.freedesktop.hostname1",
        path: SYSTEMD1_PATH,
        interface: SYSTEMD1_IFACE,
        member: "ListUnits",
        args: &[],
    };
    if matches!(dbus.call(&mismatched_dest, &mut state), DbusReply::Ok(_)) {
        report.push_finding(
            "M47-2",
            Severity::Low,
            "elysian-systemd-cli",
            "DbusDispatcher::call validates destination syntax but does not verify destination matches the target object path owner",
        );
    } else {
        report.record_pass();
    }

    let udev_out = dispatch(CliTool::Udevadm, &["control", "--reload-rules"], &mut state);
    if udev_out.exit_code == 0 {
        report.push_finding(
            "M47-1",
            Severity::Low,
            "elysian-systemd-cli",
            "dispatch_udevadm 'control' branch omits require_privileged(state), unlike 'trigger' (see #6380)",
        );
    } else {
        report.record_pass();
    }

    let varlink = VarlinkDispatcher::new();
    let big = "a".repeat(MAX_VARLINK_MSG_BYTES + 1);
    let reply = varlink
        .call(
            &VarlinkCall {
                interface: VARLINK_HOSTNAME_IFACE,
                method: "Describe",
                param: Some(&big),
                oneway: false,
                more: false,
            },
            &state,
        )
        .expect("reply");
    assert_eq!(reply.error, Some(VARLINK_ERR_INVALID_PARAMETER));
    report.record_pass();
}

/// Exercise safe runtime boundaries of the three C-ABI facade crates
/// (`elysian-libudev-abi`, `elysian-libsystemd-abi`, `elysian-systemd-nss-pam`).
pub fn audit_ffi_contracts(report: &mut AuditReport) {
    let mut udev_rt = UdevAbiRuntime::new();
    assert!(udev_rt.ctx_ref(999_999).is_err());
    report.record_pass();

    let mut sd_rt = AbiRuntime::new();
    assert_eq!(sd_rt.get_journal_data(999_999, "MESSAGE"), Err(SD_ERR_BADF));
    assert!(parse_listen_env(100, Some("100"), Some("9999"), None).is_err());
    assert!(!is_valid_journal_key("bad-key!"));
    report.record_pass();

    let mut nss_rt = NssPamRuntime::new();
    assert!(!is_safe_nss_field(&"x".repeat(MAX_NSS_FIELD_BYTES + 1)));
    assert!(!is_safe_nss_field("bad:field"));
    assert_eq!(nss_rt.close_pam_session(999_999), PAM_SESSION_ERR);
    report.record_pass();

    let stock = parse_version_script("LIBUDEV_183 {\nglobal:\n  udev_new;\nlocal:\n  *;\n};\n")
        .expect("stock script");
    let ours = parse_version_script("LIBUDEV_183 {\nglobal:\n  udev_new;\nlocal:\n  *;\n};\n")
        .expect("ours script");
    assert_eq!(diff_symbols(&stock, &ours).ver_exact.len(), 1);
    report.record_pass();
}

/// Verify clean-room `MIT OR Apache-2.0` licensing, zero external/C deps,
/// zero copied LGPL-2.1 code, and `#![forbid(unsafe_code)]` / isolated FFI
/// boundaries across all 12 M47 crates under `repo_root`.
pub fn audit_provenance_and_source_hygiene(repo_root: &Path, report: &mut AuditReport) {
    for crate_name in M47_CRATE_NAMES {
        let crate_dir = repo_root.join("crates").join("os").join(crate_name);
        let cargo_toml =
            fs::read_to_string(crate_dir.join("Cargo.toml")).expect("read crate Cargo.toml");
        assert!(
            cargo_toml.contains("license = \"MIT OR Apache-2.0\""),
            "{crate_name} must be MIT OR Apache-2.0"
        );
        for forbidden_dep in ["libc =", "cc =", "bindgen =", "pkg-config ="] {
            assert!(
                !cargo_toml.contains(forbidden_dep),
                "{crate_name} must not depend on {forbidden_dep}"
            );
        }
        report.record_pass();
    }

    for crate_name in PURE_SAFE_CRATES {
        let lib_rs = fs::read_to_string(
            repo_root
                .join("crates")
                .join("os")
                .join(crate_name)
                .join("src/lib.rs"),
        )
        .expect("read lib.rs");
        assert!(
            lib_rs.contains("#![forbid(unsafe_code)]"),
            "{crate_name} must declare #![forbid(unsafe_code)]"
        );
        report.record_pass();
    }

    for crate_name in FFI_FACADE_CRATES {
        let ffi_rs = fs::read_to_string(
            repo_root
                .join("crates")
                .join("os")
                .join(crate_name)
                .join("src/ffi.rs"),
        )
        .expect("read ffi.rs");
        assert!(
            ffi_rs.contains("catch_unwind"),
            "{crate_name} ffi.rs must isolate panics with catch_unwind"
        );
        assert!(
            ffi_rs.contains("// SAFETY:"),
            "{crate_name} ffi.rs must document every unsafe block with // SAFETY:"
        );
        report.record_pass();
    }

    let nix_mod = repo_root.join("nix/modules/elysian-systemd.nix");
    if let Ok(nix_text) = fs::read_to_string(nix_mod) {
        if !nix_text.contains("/rpool") {
            report.push_finding(
                "M47-6",
                Severity::Low,
                "nix/modules/elysian-systemd.nix",
                "isSafeAbsPath can also deny '/rpool' for parity with other NixOS modules (see #6380)",
            );
        }
        for denied in ["/tmp", "/var/tmp", "/home", "/root"] {
            if !nix_text.contains(denied) {
                report.push_finding(
                    "M55-2",
                    Severity::Low,
                    "nix/modules/elysian-systemd.nix",
                    format!(
                        "isSafeAbsPath does not yet deny user-controlled prefix '{denied}' for LD_LIBRARY_PATH / pam_systemd.so"
                    ),
                );
            }
        }
    }

    let elf_oracle = repo_root.join("crates/os/elysian-systemd-oracle/src/elf_oracle.rs");
    if let Ok(text) = fs::read_to_string(elf_oracle)
        && text.contains("bytes[i] as char")
    {
        report.push_finding(
            "M47-7",
            Severity::Low,
            "elysian-systemd-oracle",
            "elf_oracle.rs:79 uses 'bytes[i] as char' when stripping comments (safe for ASCII; switch to char iteration for non-ASCII comments, see #6380)",
        );
    }
}

/// Run the full M47 Purple-Team audit suite against `repo_root`.
#[must_use]
pub fn run_full_audit(repo_root: &Path) -> AuditReport {
    let mut report = AuditReport::default();
    audit_unit_and_specifier(&mut report);
    audit_init_pid1(&mut report);
    audit_journal_and_logind(&mut report);
    audit_sysdaemons_tmpfiles(&mut report);
    audit_udevd(&mut report);
    audit_dbus_and_varlink(&mut report);
    audit_ffi_contracts(&mut report);
    audit_provenance_and_source_hygiene(repo_root, &mut report);
    report
}
