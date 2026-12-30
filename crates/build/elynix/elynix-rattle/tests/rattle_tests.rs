//! Integration tests for `elynix-rattle`.

use elynix_rattle::{
    AtomicRattleLatch, RattleError, build_antt_lsp_diagnostics, check_module, hit_normalize_inputs,
    lower_rt_to_typed_module, lower_rt_verified, mounts_overlap, parse_antt_lsp_frame,
    parse_rt_module, validate_zfs_dataset, verify_rattle_with_antt, zfs_datasets_overlap,
};
use elynix_typed_ir::InputRef;
use elysian_antt_bridge::{AnttModule, AnttProject, AtomicAnttLatch, AxiomPolicy, CacheConfig};

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn sample_rt() -> String {
    format!(
        r#"
// Sample ElyNix .rt refinement config
#[total]
#[never_panics]
config /nix/store/0001-svc.drv {{
    target = x86_64-elysia
    license = MIT OR Apache-2.0
    builder = /nix/store/0000-builder
    arg --strict
    output out = /nix/store/0001-svc-out
    input_store /nix/store/0002-src {SHA_B}
    input_store /nix/store/0001-dep {SHA_A}
    input_store /nix/store/0002-src {SHA_B}
    env SERVICE_MODE = hardened
    caps = 0x05
    field listen_port: u16 = 8080
    ghost proof_epoch: Ghost = 1
    requires listen_port > 0
    ensures out_aligned == true
    linear cap net_bind
    linear secret tls_key
    consume net_bind
    consume tls_key
    port tcp 8080
    mount /run/svc
    zfs tank/elysia/svc
}}

#[total]
config /nix/store/0002-db.drv {{
    target = aarch64-elysia
    license = MIT
    builder = /nix/store/0000-builder
    output out = /nix/store/0002-db-out
    input_drv /nix/store/0001-svc.drv out
    port tcp 5432
    mount /run/svc-db
    zfs tank/elysia/db
}}
"#
    )
}

#[test]
fn parse_check_and_lower_verified_erases_ghost_and_normalizes_inputs() {
    let module = parse_rt_module("elysia-services", &sample_rt()).expect("parse");
    let typed = lower_rt_verified(&module).expect("verified lowering");
    assert_eq!(typed.derivations.len(), 2);

    let svc = &typed.derivations[0];
    // Ghost field must never appear in runtime env.
    assert!(!svc.env.contains_key("proof_epoch"));
    assert_eq!(svc.env.get("listen_port").map(String::as_str), Some("8080"));
    assert_eq!(
        svc.env.get("SERVICE_MODE").map(String::as_str),
        Some("hardened")
    );

    // HIT-normalized inputs are deduplicated and canonically sorted regardless of source order.
    let expected = vec![
        InputRef::PureStorePath {
            path: "/nix/store/0001-dep".to_string(),
            sha256_hex: SHA_A.to_string(),
        },
        InputRef::PureStorePath {
            path: "/nix/store/0002-src".to_string(),
            sha256_hex: SHA_B.to_string(),
        },
    ];
    assert_eq!(svc.inputs, expected);
}

#[test]
fn hit_input_normalization_is_permutation_and_duplicate_invariant() {
    let a = InputRef::PureStorePath {
        path: "/nix/store/a".to_string(),
        sha256_hex: SHA_A.to_string(),
    };
    let b = InputRef::PureStorePath {
        path: "/nix/store/b".to_string(),
        sha256_hex: SHA_B.to_string(),
    };
    let c = InputRef::PureDrvOutput {
        drv_path: "/nix/store/c.drv".to_string(),
        output: "out".to_string(),
    };
    let norm1 = hit_normalize_inputs(&[b.clone(), a.clone(), c.clone(), a.clone()]);
    let norm2 = hit_normalize_inputs(&[c, b, a]);
    assert_eq!(norm1, norm2);
    assert_eq!(norm1.len(), 3);
}

#[test]
fn linear_token_rejects_leak_double_consume_and_undeclared() {
    let leaked = r#"
config /nix/store/leak.drv {
    builder = /nix/store/b
    output out = /nix/store/o
    linear secret k
}
"#;
    assert!(matches!(
        check_module(&parse_rt_module("m", leaked).unwrap()),
        Err(RattleError::LinearTokenViolation { .. })
    ));

    let dbl = r#"
config /nix/store/dbl.drv {
    builder = /nix/store/b
    output out = /nix/store/o
    linear cap c
    consume c
    consume c
}
"#;
    assert!(matches!(
        check_module(&parse_rt_module("m", dbl).unwrap()),
        Err(RattleError::LinearTokenViolation { .. })
    ));

    let undeclared = r#"
config /nix/store/und.drv {
    builder = /nix/store/b
    output out = /nix/store/o
    consume missing
}
"#;
    assert!(matches!(
        check_module(&parse_rt_module("m", undeclared).unwrap()),
        Err(RattleError::LinearTokenViolation { .. })
    ));
}

#[test]
fn totality_ghost_leak_and_ifd_are_rejected() {
    let panic_clause = r#"
#[total]
#[never_panics]
config /nix/store/tot.drv {
    builder = /nix/store/b
    output out = /nix/store/o
    requires val.unwrap() > 0
}
"#;
    assert!(matches!(
        check_module(&parse_rt_module("m", panic_clause).unwrap()),
        Err(RattleError::TotalityViolation(_))
    ));

    let ghost_leak = r#"
config /nix/store/ghost.drv {
    builder = /nix/store/b
    output out = /nix/store/o
    ghost secret_proof: Ghost = 42
    env secret_proof = leaked
}
"#;
    assert!(matches!(
        check_module(&parse_rt_module("m", ghost_leak).unwrap()),
        Err(RattleError::GhostLeak(_))
    ));

    let ifd = r#"
config /nix/store/ifd.drv {
    builder = /nix/store/b
    output out = /nix/store/o
    input_ifd builtins.readFile
}
"#;
    assert!(matches!(
        lower_rt_verified(&parse_rt_module("m", ifd).unwrap()),
        Err(RattleError::Lowering(_))
    ));
}

#[test]
fn disjoint_ports_mounts_and_zfs_datasets_enforced() {
    assert!(mounts_overlap("/run/svc", "/run/svc/sub"));
    assert!(!mounts_overlap("/run/svc", "/run/svc-db"));
    assert!(zfs_datasets_overlap("tank/svc", "tank/svc/db"));
    assert!(!zfs_datasets_overlap("tank/svc", "tank/svc2"));
    assert!(validate_zfs_dataset("tank/elysia/db"));
    assert!(!validate_zfs_dataset("/tank/elysia/db"));
    assert!(!validate_zfs_dataset("tank/../etc"));

    let port_conflict = r#"
config /nix/store/a.drv {
    builder = /nix/store/b
    output out = /nix/store/ao
    port tcp 443
}
config /nix/store/b.drv {
    builder = /nix/store/b
    output out = /nix/store/bo
    port tcp 443
}
"#;
    assert!(matches!(
        lower_rt_to_typed_module(&parse_rt_module("m", port_conflict).unwrap()),
        Err(RattleError::PortConflict(_, 443))
    ));

    let mount_conflict = r#"
config /nix/store/a.drv {
    builder = /nix/store/b
    output out = /nix/store/ao
    mount /run/app
}
config /nix/store/b.drv {
    builder = /nix/store/b
    output out = /nix/store/bo
    mount /run/app/cache
}
"#;
    assert!(matches!(
        lower_rt_to_typed_module(&parse_rt_module("m", mount_conflict).unwrap()),
        Err(RattleError::MountConflict(_))
    ));

    let zfs_conflict = r#"
config /nix/store/a.drv {
    builder = /nix/store/b
    output out = /nix/store/ao
    zfs tank/app
}
config /nix/store/b.drv {
    builder = /nix/store/b
    output out = /nix/store/bo
    zfs tank/app/data
}
"#;
    assert!(matches!(
        lower_rt_to_typed_module(&parse_rt_module("m", zfs_conflict).unwrap()),
        Err(RattleError::ZfsConflict(_))
    ));
}

#[test]
fn antt_bridge_clean_cache_gate_and_lsp_diagnostics() {
    let cache = CacheConfig {
        cache_dir: "/agents/elysian/host/cache/antt-rattle-test".to_string(),
        max_cache_bytes: 1024 * 1024 * 1024,
        max_jobs: 4,
        offline_only: true,
    };
    let project = AnttProject {
        name: "elynix-rattle-proj".to_string(),
        schema_version: 1,
        modules: vec![AnttModule {
            name: "core".to_string(),
            source_path: "src/core.antt".to_string(),
            deps: Vec::new(),
        }],
        allowed_axioms: vec!["propext".to_string()],
        allowed_extensions: Vec::new(),
    };
    let show_ok = "module: core\naxiom: propext\nverified: 12\nerrors: 0\n";
    let antt_latch = AtomicAnttLatch::new();
    let report = verify_rattle_with_antt(
        &cache,
        &project,
        show_ok,
        &AxiomPolicy::core_only(),
        &antt_latch,
    )
    .expect("clean-cache antt verification");
    assert_eq!(report.verified_decls, 12);
    assert!(!antt_latch.is_faulted());

    // Disallowed sorry axiom trips the absorbing latch permanently.
    let show_bad = "module: core\naxiom: sorry\nverified: 1\nerrors: 0\n";
    assert!(matches!(
        verify_rattle_with_antt(
            &cache,
            &project,
            show_bad,
            &AxiomPolicy::core_only(),
            &antt_latch,
        ),
        Err(RattleError::Antt(_))
    ));
    assert!(antt_latch.is_faulted());
    assert!(matches!(
        verify_rattle_with_antt(
            &cache,
            &project,
            show_ok,
            &AxiomPolicy::core_only(),
            &antt_latch,
        ),
        Err(RattleError::Faulted)
    ));

    // Bounded LSP diagnostic framing round-trips through antt-bridge decoder.
    let frame = build_antt_lsp_diagnostics(
        "7",
        "file:///svc.rt",
        &RattleError::GhostLeak("proof_epoch".to_string()),
    )
    .expect("encode lsp");
    let decoded = parse_antt_lsp_frame(&frame).expect("decode lsp");
    assert!(decoded.contains("\"id\":7"));
    assert!(decoded.contains("proof_epoch"));

    let rl = AtomicRattleLatch::new();
    assert_eq!(rl.advance_epoch().unwrap(), 1);
    rl.trip_fault();
    assert!(rl.is_faulted());
    assert_eq!(rl.advance_epoch(), Err(RattleError::Faulted));
}
