//! Integration tests for `elysian-release-guard`.

use elysian_release_guard::{
    AtomicReleaseGateLatch, BumpKind, CrateNode, GateError, GatePhase, SemVer, TopoError,
    apply_min_bump, check_monotonic, check_no_em_dash, check_workspace_report,
    min_bump_from_commits, parse_commit, parse_crate_meta, topo_publish_order,
};

#[test]
fn semver_section_11_precedence_and_strict_grammar() {
    // Official SemVer 2.0.0 section 11 ordering chain.
    let chain = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.1.0",
        "2.0.0",
    ];
    for pair in chain.windows(2) {
        let a = SemVer::parse(pair[0]).unwrap();
        let b = SemVer::parse(pair[1]).unwrap();
        assert!(a < b, "expected {} < {}", pair[0], pair[1]);
        assert!(check_monotonic(&a, &b, false).is_ok());
        assert!(check_monotonic(&b, &a, false).is_err());
    }

    // Build metadata ignored for precedence.
    let m1 = SemVer::parse("1.2.3+build.1").unwrap();
    let m2 = SemVer::parse("1.2.3+build.2").unwrap();
    assert_eq!(m1, m2);
    assert!(check_monotonic(&m1, &m2, true).is_ok());
    assert!(check_monotonic(&m1, &m2, false).is_err());

    // Invalid inputs rejected.
    for bad in [
        "",
        "01.0.0",
        "1.02.0",
        "1.0.03",
        "1.0",
        "1.0.0-",
        "1.0.0+",
        "1.0.0-01",
        "1.0.0-a..b",
        "v1.0.0",
    ] {
        assert!(SemVer::parse(bad).is_err(), "should reject {bad:?}");
    }
    assert!(SemVer::parse_tag("v3.8.3").unwrap().is_stable());
    assert!(SemVer::parse_tag("3.8.3").is_err());
}

#[test]
fn conventional_commits_and_min_bump() {
    let c = parse_commit("[DAB-1405] feat(release): add guard").unwrap();
    assert_eq!(c.kind, "feat");
    assert_eq!(c.scope.as_deref(), Some("release"));
    assert!(!c.breaking);

    assert_eq!(
        min_bump_from_commits(&["docs: refresh readme", "chore: tidy"]),
        BumpKind::None
    );
    assert_eq!(
        min_bump_from_commits(&["docs: note", "fix(zfs): bound loop"]),
        BumpKind::Patch
    );
    assert_eq!(
        min_bump_from_commits(&["fix: a", "feat(abi): new call"]),
        BumpKind::Minor
    );
    assert_eq!(
        min_bump_from_commits(&["feat!: drop legacy api"]),
        BumpKind::Major
    );
    assert_eq!(
        min_bump_from_commits(&["fix: x\n\nBREAKING CHANGE: layout changed"]),
        BumpKind::Major
    );

    let v0 = SemVer::parse("0.2.3").unwrap();
    assert_eq!(
        apply_min_bump(&v0, BumpKind::Patch).unwrap(),
        SemVer::parse("0.2.4").unwrap()
    );
    assert_eq!(
        apply_min_bump(&v0, BumpKind::Minor).unwrap(),
        SemVer::parse("0.3.0").unwrap()
    );
    assert_eq!(
        apply_min_bump(&v0, BumpKind::Major).unwrap(),
        SemVer::parse("0.3.0").unwrap()
    );

    let v1 = SemVer::parse("1.2.3").unwrap();
    assert_eq!(
        apply_min_bump(&v1, BumpKind::Major).unwrap(),
        SemVer::parse("2.0.0").unwrap()
    );
}

#[test]
fn manifest_checks_and_em_dash_rejection() {
    let toml = r#"
[package]
name = "philia093-boot"
version.workspace = true
description = "Bootloader"
license.workspace = true
repository.workspace = true
readme = "README.md"

[dependencies]
elysia-zfs = { git = "https://github.com/tyler274/Elysia.git" }
"#;
    let meta = parse_crate_meta(toml, Some("0.1.0"));
    assert_eq!(meta.version, "0.1.0");
    assert_eq!(meta.git_deps, vec!["elysia-zfs"]);
    let bad = check_workspace_report("0.1.0", std::slice::from_ref(&meta), &[]);
    assert_eq!(bad.errors.len(), 1);
    let ok = check_workspace_report("0.1.0", &[meta], &["elysia-zfs"]);
    assert!(ok.errors.is_empty());

    assert!(check_no_em_dash("README.md", "clean text").is_ok());
    assert!(check_no_em_dash("README.md", "bad \u{2014} dash").is_err());
}

#[test]
fn topo_order_and_cycle_detection() {
    let nodes = vec![
        CrateNode {
            name: "app".into(),
            deps: vec!["mid".into(), "base".into()],
        },
        CrateNode {
            name: "mid".into(),
            deps: vec!["base".into()],
        },
        CrateNode {
            name: "base".into(),
            deps: vec![],
        },
    ];
    assert_eq!(
        topo_publish_order(&nodes).unwrap(),
        vec!["base", "mid", "app"]
    );

    let cyclic = vec![
        CrateNode {
            name: "a".into(),
            deps: vec!["b".into()],
        },
        CrateNode {
            name: "b".into(),
            deps: vec!["a".into()],
        },
    ];
    assert!(matches!(
        topo_publish_order(&cyclic),
        Err(TopoError::CycleDetected(_))
    ));
}

#[test]
fn latch_monotonic_and_absorbing_fail() {
    let latch = AtomicReleaseGateLatch::new();
    assert_eq!(
        latch.advance(GatePhase::Init, GatePhase::Passed),
        Err(GateError::InvalidTransition)
    );
    assert_eq!(latch.advance(GatePhase::Init, GatePhase::Checking), Ok(1));
    assert_eq!(latch.latch_fail(), Ok(2));
    assert_eq!(
        latch.advance(GatePhase::Checking, GatePhase::Passed),
        Err(GateError::FailedLatched)
    );
    assert!(latch.snapshot().failed);
}
