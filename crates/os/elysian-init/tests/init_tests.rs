//! Integration tests for `elysian-init`.

use elysian_init::activation::SocketActivationPlan;
use elysian_init::early_mount::{default_early_boot_mounts, validate_early_mount};
use elysian_init::notify::{NotifyTracker, parse_notify_payload};
use elysian_init::supervisor::{
    ConditionCheck, ConditionKind, ConditionOutcome, HostFacts, Pid1Supervisor, ReapOutcome,
    RestartConfig, RestartPolicy, backoff_delay_ms, build_cgroup_v2_path, evaluate_conditions,
};
use elysian_init::{InitError, MAX_BACKOFF_MS, MAX_FDSTORE, MAX_LISTEN_FDS};

struct StubFacts;
impl HostFacts for StubFacts {
    fn path_exists(&self, path: &str) -> bool {
        path == "/etc/elyos-release"
    }
    fn path_is_dir(&self, path: &str) -> bool {
        path == "/run"
    }
    fn virtualization(&self) -> &str {
        "kvm"
    }
    fn has_cmdline_token(&self, token: &str) -> bool {
        token == "elysia.uefi=philia093-l1"
    }
    fn has_env(&self, entry: &str) -> bool {
        entry == "MODE=dev"
    }
}

#[test]
fn supervisor_reaps_orphans_enforces_backoff_and_burst_limit() {
    let mut sup = Pid1Supervisor::new();
    let cfg = RestartConfig {
        policy: RestartPolicy::OnFailure,
        base_delay_ms: 100,
        start_limit_burst: 2,
        start_limit_interval_ms: 10_000,
    };
    sup.register_service("demo.service", "system.slice", cfg)
        .unwrap();
    assert_eq!(
        sup.unit("demo.service").unwrap().cgroup_path,
        "/sys/fs/cgroup/system.slice/demo.service"
    );

    assert_eq!(
        sup.reap_zombie(999, 1, 100),
        ReapOutcome::OrphanReaped {
            pid: 999,
            exit_code: 1
        }
    );

    assert_eq!(sup.record_start("demo.service", 10, 1_000), Ok(true));
    assert_eq!(
        sup.reap_zombie(10, 1, 1_100),
        ReapOutcome::RestartScheduled {
            unit: "demo.service".to_string(),
            delay_ms: 100,
            attempt: 0
        }
    );
    assert_eq!(sup.record_start("demo.service", 11, 1_200), Ok(true));
    assert_eq!(
        sup.reap_zombie(11, 1, 1_300),
        ReapOutcome::MarkedFailed {
            unit: "demo.service".to_string(),
            rate_limited: true
        }
    );
    assert_eq!(backoff_delay_ms(u64::MAX, 50), MAX_BACKOFF_MS);
}

#[test]
fn cgroup_path_rejects_traversal_and_bad_slice() {
    assert!(build_cgroup_v2_path("../bad.slice", "a.service").is_err());
    assert!(build_cgroup_v2_path("not-a-slice", "a.service").is_err());
    assert!(build_cgroup_v2_path("system.slice", "a/b.service").is_err());
}

#[test]
fn notify_parser_watchdog_and_fdstore_cap() {
    let msg = parse_notify_payload(
        "READY=1\nSTATUS=serving\x07ok\nMAINPID=42\nWATCHDOG=1\nWATCHDOG_USEC=500000\nFDSTORE=1\nFDNAME=sock0\n",
    )
    .unwrap();
    assert!(msg.ready);
    assert_eq!(msg.status.as_deref(), Some("servingok"));
    assert_eq!(msg.main_pid, Some(42));
    assert_eq!(msg.watchdog_usec, Some(500_000));

    let mut tracker = NotifyTracker::new(None, 100);
    tracker.apply(&msg, 1_000).unwrap();
    assert!(tracker.ready);
    assert!(!tracker.is_watchdog_expired(1_400));
    assert!(tracker.is_watchdog_expired(1_600));
    assert_eq!(tracker.fdstore_len(), 1);

    for i in 1..MAX_FDSTORE {
        tracker.store_fd(&format!("fd{i}")).unwrap();
    }
    assert_eq!(
        tracker.store_fd("overflow"),
        Err(InitError::CapacityExceeded("FDSTORE"))
    );
}

#[test]
fn socket_activation_and_early_mounts_validated() {
    let plan = SocketActivationPlan::build(42, &["http", "grpc"]).unwrap();
    assert_eq!(
        plan.env_pairs(),
        [
            ("LISTEN_PID", "42".to_string()),
            ("LISTEN_FDS", "2".to_string()),
            ("LISTEN_FDNAMES", "http:grpc".to_string()),
        ]
    );
    assert!(SocketActivationPlan::build(0, &["http"]).is_err());
    assert!(SocketActivationPlan::build(42, &["bad:name"]).is_err());
    let too_many: Vec<&str> = vec!["s"; MAX_LISTEN_FDS + 1];
    assert_eq!(
        SocketActivationPlan::build(42, &too_many),
        Err(InitError::CapacityExceeded("LISTEN_FDS"))
    );

    let mounts = default_early_boot_mounts();
    assert_eq!(mounts.len(), 8);
    for m in &mounts {
        validate_early_mount(m).unwrap();
    }
}

#[test]
fn condition_and_assert_evaluation() {
    let facts = StubFacts;
    let ok_checks = [
        ConditionCheck {
            is_assert: false,
            negated: false,
            kind: ConditionKind::PathExists("/etc/elyos-release".to_string()),
        },
        ConditionCheck {
            is_assert: true,
            negated: false,
            kind: ConditionKind::Virtualization("kvm".to_string()),
        },
    ];
    assert_eq!(
        evaluate_conditions(&ok_checks, &facts),
        ConditionOutcome::Passed
    );

    let skip = [ConditionCheck {
        is_assert: false,
        negated: true,
        kind: ConditionKind::PathIsDirectory("/run".to_string()),
    }];
    assert_eq!(
        evaluate_conditions(&skip, &facts),
        ConditionOutcome::Skipped
    );

    let fail = [ConditionCheck {
        is_assert: true,
        negated: false,
        kind: ConditionKind::Environment("MODE=prod".to_string()),
    }];
    assert_eq!(
        evaluate_conditions(&fail, &facts),
        ConditionOutcome::AssertFailed
    );
}

#[test]
fn init_hardening_watchdog_rounding_and_pid_guards() {
    let sub_ms = parse_notify_payload("WATCHDOG_USEC=500\n").unwrap();
    let mut tracker = NotifyTracker::new(None, 0);
    tracker.apply(&sub_ms, 0).unwrap();
    assert_eq!(tracker.watchdog_interval_ms, Some(1));
    assert!(tracker.is_watchdog_expired(2));

    let disable = parse_notify_payload("WATCHDOG_USEC=0\n").unwrap();
    tracker.apply(&disable, 0).unwrap();
    assert_eq!(tracker.watchdog_interval_ms, None);

    let mut sup = Pid1Supervisor::new();
    sup.register_service("a.service", "system.slice", RestartConfig::default())
        .unwrap();
    sup.register_service("b.service", "system.slice", RestartConfig::default())
        .unwrap();
    assert!(sup.record_start("a.service", 0, 100).is_err());
    assert_eq!(sup.record_start("a.service", 77, 100), Ok(true));
    assert!(sup.record_start("b.service", 77, 100).is_err());
}
