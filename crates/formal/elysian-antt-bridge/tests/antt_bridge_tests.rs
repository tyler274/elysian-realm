//! Integration tests for `elysian-antt-bridge`.

use elysian_antt_bridge::{
    AnttError, AnttModule, AnttProject, AtomicAnttLatch, AxiomPolicy, CacheConfig,
    MAX_LSP_BODY_BYTES, decode_lsp_frame, default_antt_swap_blueprint, encode_lsp_frame,
    is_valid_json_rpc_id, json_escape, parse_show_output, validate_cache_config,
    validate_isolated_cache_dir, validate_project, validate_swap_blueprint, verify_show_policy,
};

#[test]
fn cache_dir_isolation_rejects_shared_and_protected_roots() {
    assert!(validate_isolated_cache_dir("/agents/elysian/host/cache/antt-clean").is_ok());
    for bad in [
        "",
        "/",
        "relative/cache",
        "/tmp/antt",
        "/TMP/antt",
        "/var/tmp/antt",
        "/boot/efi/antt",
        "/dev/shm/antt",
        "/etc/antt",
        "/proc/self/antt",
        "/sys/fs/antt",
        "/rpool/antt",
        "/var/lib/sbctl/keys",
        "/home/user/.cache/antt",
        "/agents/elysian/../etc",
        "/agents/elysian//cache",
        "/agents/elysian/cache/",
        "/agents/elysian/cache/.",
        "/agents/elysian\\cache",
        "/agents/elysian/cache\0x",
    ] {
        assert!(
            validate_isolated_cache_dir(bad).is_err(),
            "expected unsafe cache dir to fail: {bad:?}"
        );
    }

    let ok_cfg = CacheConfig {
        cache_dir: "/agents/elysian/host/cache/antt".to_string(),
        max_cache_bytes: 1024 * 1024 * 1024,
        max_jobs: 8,
        offline_only: true,
    };
    assert!(validate_cache_config(&ok_cfg).is_ok());

    let mut online = ok_cfg.clone();
    online.offline_only = false;
    assert!(validate_cache_config(&online).is_err());

    let mut bad_jobs = ok_cfg;
    bad_jobs.max_jobs = 0;
    assert!(matches!(
        validate_cache_config(&bad_jobs),
        Err(AnttError::LimitExceeded(_))
    ));
}

#[test]
fn project_validation_and_cycle_detection() {
    let ok = AnttProject {
        name: "elysia-core-proofs".to_string(),
        schema_version: 1,
        modules: vec![
            AnttModule {
                name: "base".to_string(),
                source_path: "src/base.antt".to_string(),
                deps: vec![],
            },
            AnttModule {
                name: "kernel".to_string(),
                source_path: "src/kernel.antt".to_string(),
                deps: vec!["base".to_string()],
            },
        ],
        allowed_axioms: vec!["propext".to_string()],
        allowed_extensions: vec![],
    };
    assert!(validate_project(&ok).is_ok());

    let mut cyclic = ok.clone();
    cyclic.modules[0].deps.push("kernel".to_string());
    assert!(matches!(
        validate_project(&cyclic),
        Err(AnttError::InvalidProject(_))
    ));

    let mut traversal = ok;
    traversal.modules[0].source_path = "../escape.antt".to_string();
    assert!(matches!(
        validate_project(&traversal),
        Err(AnttError::UnsafePath(_))
    ));
}

#[test]
fn show_report_axiom_and_extension_allowlist() {
    let policy = AxiomPolicy::core_only();
    let clean = "\
module: Elysia.Core
axiom: propext
axiom: Quot.sound
verified: 42
errors: 0
";
    let rep = parse_show_output(clean).unwrap();
    assert_eq!(rep.verified_decls, 42);
    assert!(verify_show_policy(&rep, &policy).is_ok());

    let bad_ax = parse_show_output("module: Bad\naxiom: sorry\nverified: 1\nerrors: 0\n").unwrap();
    assert!(matches!(
        verify_show_policy(&bad_ax, &policy),
        Err(AnttError::DisallowedAxiom(_))
    ));

    let bad_ext =
        parse_show_output("module: Bad\nextension: UnsoundFFI\nverified: 1\nerrors: 0\n").unwrap();
    assert!(matches!(
        verify_show_policy(&bad_ext, &policy),
        Err(AnttError::DisallowedExtension(_))
    ));

    let err_rep = parse_show_output("module: Err\nverified: 1\nerrors: 2\n").unwrap();
    assert!(matches!(
        verify_show_policy(&err_rep, &policy),
        Err(AnttError::MalformedShow(_))
    ));
}

#[test]
fn lsp_framing_blueprint_and_latch() {
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"{}"}}"#,
        json_escape("textDocument/hover\n\"x\"")
    );
    let frame = encode_lsp_frame(&body).unwrap();
    let (decoded, consumed) = decode_lsp_frame(&frame).unwrap();
    assert_eq!(decoded, body);
    assert_eq!(consumed, frame.len());

    assert!(!is_valid_json_rpc_id(""));
    assert!(!is_valid_json_rpc_id("--1"));
    assert!(is_valid_json_rpc_id("-7"));
    assert!(
        decode_lsp_frame(b"Content-Length: 10\r\nContent-Length: 10\r\n\r\n0123456789").is_err()
    );
    let too_big = format!("Content-Length: {}\r\n\r\n", MAX_LSP_BODY_BYTES + 1);
    assert!(matches!(
        decode_lsp_frame(too_big.as_bytes()),
        Err(AnttError::LimitExceeded(_))
    ));

    let bp = default_antt_swap_blueprint();
    assert!(validate_swap_blueprint(&bp).is_ok());

    let latch = AtomicAnttLatch::new();
    assert!(latch.try_enter());
    latch.leave();
    assert_eq!(latch.snapshot(), (false, 1, 0));
    latch.trip_fault();
    assert!(!latch.try_enter());
}
