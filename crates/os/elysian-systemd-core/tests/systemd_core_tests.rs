//! Integration tests for `elysian-systemd-core`.

use elysian_systemd_core::dag::{JobMode, TransactionSolver};
use elysian_systemd_core::parser::{
    DropInFile, UnitFile, validate_dropin_name, validate_unit_name,
};
use elysian_systemd_core::specifier::{SpecifierContext, expand_specifiers};
use elysian_systemd_core::state::{
    ActiveState, JobEvent, JobState, UnitEvent, transition_active_state, transition_job_state,
};
use elysian_systemd_core::{MAX_DROPIN_FILES, UnitError, UnitKind};

#[test]
fn all_nine_unit_kinds_validated() {
    let samples = [
        ("a.service", UnitKind::Service),
        ("a.socket", UnitKind::Socket),
        ("a.target", UnitKind::Target),
        ("a.mount", UnitKind::Mount),
        ("a.swap", UnitKind::Swap),
        ("a.timer", UnitKind::Timer),
        ("a.path", UnitKind::Path),
        ("a.slice", UnitKind::Slice),
        ("a.scope", UnitKind::Scope),
    ];
    for (name, expected) in samples {
        assert_eq!(validate_unit_name(name), Ok(expected));
    }
    for bad in [
        "",
        ".service",
        "a/../b.service",
        "a/b.service",
        "a.unknown",
        "a\0.service",
    ] {
        assert!(
            validate_unit_name(bad).is_err(),
            "expected error for {bad:?}"
        );
    }
}

#[test]
fn parser_supports_continuations_comments_and_dropin_reset() {
    let base = "\
# comment
[Unit]
Description=Example \\\n  service
Wants=net.target

[Service]
ExecStart=/bin/old
ExecStart=/bin/second
";
    let dropins = [
        DropInFile {
            name: "20-new.conf".to_string(),
            contents: "[Service]\nExecStart=/bin/new\n".to_string(),
        },
        DropInFile {
            name: "10-reset.conf".to_string(),
            contents: "[Service]\nExecStart=\n".to_string(),
        },
    ];
    let unit = UnitFile::parse_with_dropins("demo.service", base, &dropins).expect("parse");
    assert_eq!(
        unit.get_last("Unit", "Description"),
        Some("Example service")
    );
    assert_eq!(unit.get_all("Service", "ExecStart"), &["/bin/new"]);
}

#[test]
fn dropin_rejects_traversal_and_count_cap() {
    assert!(validate_dropin_name("../evil.conf").is_err());
    assert!(validate_dropin_name("bad.txt").is_err());
    assert!(validate_dropin_name(".conf").is_err());
    assert!(validate_dropin_name("10-ok.conf").is_ok());

    let too_many: Vec<DropInFile> = (0..=MAX_DROPIN_FILES)
        .map(|i| DropInFile {
            name: format!("{i:03}-x.conf"),
            contents: String::new(),
        })
        .collect();
    assert_eq!(
        UnitFile::parse_with_dropins("demo.service", "", &too_many),
        Err(UnitError::LimitExceeded("drop-in file count"))
    );
}

#[test]
fn specifier_expansion_blocks_traversal_and_control_bytes() {
    let mut ctx = SpecifierContext {
        unit_name: "svc@alpha.service".to_string(),
        unit_stem: "svc@alpha".to_string(),
        prefix: "svc".to_string(),
        instance: "alpha".to_string(),
        unescaped_instance: "alpha".to_string(),
        user: "elysian".to_string(),
        home: "/home/elysian".to_string(),
        runtime_dir: "/run/svc".to_string(),
        config_dir: "/etc/svc".to_string(),
        state_dir: "/var/lib/svc".to_string(),
        cache_dir: "/var/cache/svc".to_string(),
        log_dir: "/var/log/svc".to_string(),
    };
    assert_eq!(
        expand_specifiers("%t/%p-%i %%", &ctx).expect("expand"),
        "/run/svc/svc-alpha %"
    );
    assert_eq!(
        expand_specifiers("%z", &ctx),
        Err(UnitError::UnknownSpecifier('z'))
    );
    assert_eq!(
        expand_specifiers("bad%", &ctx),
        Err(UnitError::TruncatedSpecifier)
    );
    ctx.instance = "../escape".to_string();
    assert_eq!(
        expand_specifiers("%t/%i", &ctx),
        Err(UnitError::UnsafeSpecifierValue('i'))
    );
    ctx.instance = "bad\nline".to_string();
    assert_eq!(
        expand_specifiers("%i", &ctx),
        Err(UnitError::UnsafeSpecifierValue('i'))
    );
    ctx.instance = "alpha".to_string();
    assert_eq!(
        expand_specifiers("bad\x1binput", &ctx),
        Err(UnitError::UnsafeSpecifierValue('\x1b'))
    );
    assert_eq!(
        expand_specifiers("bad\x7finput", &ctx),
        Err(UnitError::UnsafeSpecifierValue('\x7f'))
    );
}

#[test]
fn dag_solver_orders_detects_cycles_and_conflicts() {
    let mut solver = TransactionSolver::new();
    solver
        .insert_unit(
            &UnitFile::parse(
                "app.target",
                "[Unit]\nRequires=net.service db.service\nAfter=net.service db.service\n",
            )
            .unwrap(),
        )
        .unwrap();
    solver
        .insert_unit(&UnitFile::parse("db.service", "[Unit]\nAfter=net.service\n").unwrap())
        .unwrap();
    solver
        .insert_unit(&UnitFile::parse("net.service", "[Unit]\n").unwrap())
        .unwrap();

    let start = solver.solve("app.target", JobMode::Start).unwrap();
    assert_eq!(start.order, vec!["net.service", "db.service", "app.target"]);
    let stop = solver.solve("app.target", JobMode::Stop).unwrap();
    assert_eq!(stop.order, vec!["app.target"]);

    // Cycle check.
    let mut cyc = TransactionSolver::new();
    cyc.insert_unit(
        &UnitFile::parse("a.service", "[Unit]\nRequires=b.service\nAfter=b.service\n").unwrap(),
    )
    .unwrap();
    cyc.insert_unit(
        &UnitFile::parse("b.service", "[Unit]\nRequires=a.service\nAfter=a.service\n").unwrap(),
    )
    .unwrap();
    assert!(matches!(
        cyc.solve("a.service", JobMode::Start),
        Err(UnitError::DependencyCycle(_))
    ));

    // Conflict check.
    let mut conf = TransactionSolver::new();
    conf.insert_unit(
        &UnitFile::parse(
            "a.service",
            "[Unit]\nRequires=b.service\nConflicts=b.service\n",
        )
        .unwrap(),
    )
    .unwrap();
    conf.insert_unit(&UnitFile::parse("b.service", "[Unit]\n").unwrap())
        .unwrap();
    assert!(matches!(
        conf.solve("a.service", JobMode::Start),
        Err(UnitError::Conflict { .. })
    ));
}

#[test]
fn state_machines_enforce_legal_transitions() {
    assert_eq!(
        transition_active_state(ActiveState::Inactive, UnitEvent::Start),
        Ok(ActiveState::Activating)
    );
    assert_eq!(
        transition_active_state(ActiveState::Activating, UnitEvent::Ready),
        Ok(ActiveState::Active)
    );
    assert!(transition_active_state(ActiveState::Failed, UnitEvent::Ready).is_err());
    assert_eq!(
        transition_active_state(ActiveState::Failed, UnitEvent::ResetFailed),
        Ok(ActiveState::Inactive)
    );

    assert_eq!(
        transition_job_state(JobState::Waiting, JobEvent::Dispatch),
        Ok(JobState::Running)
    );
    assert_eq!(
        transition_job_state(JobState::Running, JobEvent::Complete),
        Ok(JobState::Done)
    );
    assert!(transition_job_state(JobState::Done, JobEvent::Fail).is_err());
    assert!(transition_job_state(JobState::Canceled, JobEvent::Dispatch).is_err());
}
