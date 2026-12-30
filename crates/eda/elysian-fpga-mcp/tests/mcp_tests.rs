//! Host and Miri integration tests for `elysian-fpga-mcp`.

use elysian_fpga_mcp::closure::{
    ClosureBudgets, ClosureMetrics, ClosureOutcome, ClosureSession, ClosureStage,
};
use elysian_fpga_mcp::policy::{
    AtomicRevocationLatch, CONSENT_COMPUTE, CONSENT_HW_MUTATE, CONSENT_READ_ONLY,
    CONSENT_SILICON_FLASH, McpError, ToolConsent, ToolRiskClass, authorize_tool,
    is_safe_identifier, is_safe_project_path,
};
use elysian_fpga_mcp::rpc::{
    DispatchOutcome, MAX_JSON_DEPTH, MAX_RPC_FRAME_BYTES, dispatch_rpc, parse_rpc_request,
};

#[test]
fn rpc_initialize_list_and_call_consent_gates() {
    let latch = AtomicRevocationLatch::new();
    let ro = ToolConsent::read_only(0, 10_000);

    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    assert!(matches!(
        dispatch_rpc(init, ro, 100, false, &latch),
        Ok(DispatchOutcome::Ok { .. })
    ));

    let list = r#"{"jsonrpc":"2.0","id":"req-2","method":"tools/list"}"#;
    let out = dispatch_rpc(list, ro, 100, false, &latch).expect("list");
    match out {
        DispatchOutcome::Ok { response_json } => {
            assert!(response_json.contains("fpga.query_device"));
            assert!(response_json.contains("fpga.flash_nvm"));
        }
        DispatchOutcome::HardwareBlocked { .. } => panic!("unexpected hw block"),
    }

    let synth_call = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fpga.run_synth","arguments":{"project_path":"designs/top.sv","part":"xczu3eg"}}}"#;
    assert_eq!(
        dispatch_rpc(synth_call, ro, 100, false, &latch),
        Err(McpError::ConsentDenied)
    );

    let compute = ToolConsent {
        allowed_mask: CONSENT_READ_ONLY | CONSENT_COMPUTE,
        epoch: 0,
        expires_at_ms: 10_000,
    };
    assert!(matches!(
        dispatch_rpc(synth_call, compute, 100, false, &latch),
        Ok(DispatchOutcome::Ok { .. })
    ));

    // HIL requires explicit CONSENT_HW_MUTATE and honestly reports HardwareBlocked.
    let hil_call = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fpga.program_hil","arguments":{"part":"xczu3eg"}}}"#;
    assert_eq!(
        dispatch_rpc(hil_call, compute, 100, false, &latch),
        Err(McpError::ConsentDenied)
    );
    let hw_consent = ToolConsent {
        allowed_mask: CONSENT_READ_ONLY | CONSENT_COMPUTE | CONSENT_HW_MUTATE,
        epoch: 0,
        expires_at_ms: 10_000,
    };
    assert!(matches!(
        dispatch_rpc(hil_call, hw_consent, 100, false, &latch),
        Ok(DispatchOutcome::HardwareBlocked { .. })
    ));

    // Silicon flash requires explicit CONSENT_SILICON_FLASH.
    let flash_call =
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"fpga.flash_nvm"}}"#;
    assert_eq!(
        dispatch_rpc(flash_call, hw_consent, 100, false, &latch),
        Err(McpError::ConsentDenied)
    );
    let flash_consent = ToolConsent {
        allowed_mask: CONSENT_SILICON_FLASH,
        epoch: 0,
        expires_at_ms: 10_000,
    };
    assert!(matches!(
        dispatch_rpc(flash_call, flash_consent, 100, false, &latch),
        Ok(DispatchOutcome::HardwareBlocked { .. })
    ));
}

#[test]
fn rpc_rejects_duplicate_keys_spoofed_nesting_oversize_and_traversal() {
    let latch = AtomicRevocationLatch::new();
    let full = ToolConsent {
        allowed_mask: 0x0F,
        epoch: 0,
        expires_at_ms: 10_000,
    };

    // Duplicate top-level key rejected.
    let dup = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","method":"tools/list"}"#;
    assert_eq!(parse_rpc_request(dup), Err(McpError::DuplicateKey));

    // Key-like text inside a string literal must NOT confuse the scanner.
    let spoof = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fpga.query_device","arguments":{"note":"\"method\":\"fpga.flash_nvm\""}}}"#;
    assert!(matches!(
        dispatch_rpc(spoof, full, 100, false, &latch),
        Ok(DispatchOutcome::Ok { .. })
    ));

    // Excessive nesting rejected.
    let mut deep = String::new();
    for _ in 0..=MAX_JSON_DEPTH {
        deep.push('{');
    }
    for _ in 0..=MAX_JSON_DEPTH {
        deep.push('}');
    }
    assert_eq!(parse_rpc_request(&deep), Err(McpError::NestingTooDeep));

    // Oversized frame rejected.
    let big = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"pad\":\"{}\"}}",
        "a".repeat(MAX_RPC_FRAME_BYTES)
    );
    assert_eq!(parse_rpc_request(&big), Err(McpError::FrameTooLarge));

    // Control byte rejected.
    let ctrl = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"init\x00\"}";
    assert_eq!(parse_rpc_request(ctrl), Err(McpError::InvalidJson));

    // Path traversal and shell metacharacters rejected.
    assert!(!is_safe_project_path("../secret"));
    assert!(!is_safe_project_path("/etc/passwd"));
    assert!(!is_safe_project_path("designs/top.sv;rm"));
    assert!(is_safe_project_path("designs/sub/top_v1.sv"));
    assert!(!is_safe_identifier("xc7a..35t"));
    assert!(is_safe_identifier("xczu3eg"));
    let bad_path = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fpga.run_synth","arguments":{"project_path":"../escape.sv"}}}"#;
    assert_eq!(
        dispatch_rpc(bad_path, full, 100, false, &latch),
        Err(McpError::InvalidPath)
    );
}

#[test]
fn absorbing_revocation_and_expiry_block_all_calls() {
    let latch = AtomicRevocationLatch::new();
    let grant = ToolConsent {
        allowed_mask: 0x0F,
        epoch: 0,
        expires_at_ms: 500,
    };
    assert_eq!(
        authorize_tool(ToolRiskClass::ReadOnly, grant, 501, &latch),
        Err(McpError::ConsentExpired)
    );

    let ep1 = latch.bump_epoch();
    assert_eq!(ep1, 1);
    assert_eq!(
        authorize_tool(ToolRiskClass::ReadOnly, grant, 100, &latch),
        Err(McpError::StaleEpoch)
    );

    latch.revoke();
    let ep2 = latch.bump_epoch();
    let post_revoke = ToolConsent {
        allowed_mask: 0x0F,
        epoch: ep2,
        expires_at_ms: u64::MAX,
    };
    assert_eq!(
        authorize_tool(ToolRiskClass::ReadOnly, post_revoke, 0, &latch),
        Err(McpError::Revoked)
    );
    assert!(latch.snapshot().0);
}

#[test]
fn closed_loop_convergence_budget_hil_block_and_revocation() {
    let latch = AtomicRevocationLatch::new();
    let consent = ToolConsent {
        allowed_mask: CONSENT_READ_ONLY | CONSENT_COMPUTE | CONSENT_HW_MUTATE,
        epoch: 0,
        expires_at_ms: 50_000,
    };
    let ok_metrics = ClosureMetrics {
        target_slack_ps: 100,
        measured_slack_ps: 250,
        cells_used: 12_000,
        elapsed_ms: 1_500,
        sim_passed: true,
        hil_available: true,
    };

    // Full convergence path when HIL is available.
    let mut sess = ClosureSession::new(ClosureBudgets::default());
    assert_eq!(
        sess.advance(ok_metrics, consent, 100, &latch),
        Ok(ClosureOutcome::InProgress(ClosureStage::PlaceAndRoute))
    );
    assert_eq!(
        sess.advance(ok_metrics, consent, 200, &latch),
        Ok(ClosureOutcome::InProgress(ClosureStage::StaticTiming))
    );
    assert_eq!(
        sess.advance(ok_metrics, consent, 300, &latch),
        Ok(ClosureOutcome::InProgress(ClosureStage::Simulate))
    );
    assert_eq!(
        sess.advance(ok_metrics, consent, 400, &latch),
        Ok(ClosureOutcome::InProgress(ClosureStage::HilVerify))
    );
    assert_eq!(
        sess.advance(ok_metrics, consent, 500, &latch),
        Ok(ClosureOutcome::Converged)
    );
    assert_eq!(
        sess.advance(ok_metrics, consent, 600, &latch),
        Err(McpError::InvalidTransition)
    );

    // Absent HIL terminates honestly as HardwareBlocked.
    let mut no_hil = ClosureSession::new(ClosureBudgets::default());
    let mut m_no_hil = ok_metrics;
    m_no_hil.hil_available = false;
    for _ in 0..4 {
        assert!(matches!(
            no_hil.advance(m_no_hil, consent, 100, &latch),
            Ok(ClosureOutcome::InProgress(_))
        ));
    }
    assert_eq!(
        no_hil.advance(m_no_hil, consent, 200, &latch),
        Ok(ClosureOutcome::HardwareBlocked)
    );

    // Failing timing slack exhausts iteration budget cleanly.
    let mut tiny = ClosureSession::new(ClosureBudgets {
        max_iters: 2,
        max_runtime_ms: 50_000,
        max_cells: 100_000,
    });
    let bad_slack = ClosureMetrics {
        measured_slack_ps: -50,
        ..ok_metrics
    };
    assert!(tiny.advance(bad_slack, consent, 100, &latch).is_ok());
    assert!(tiny.advance(bad_slack, consent, 100, &latch).is_ok());
    assert!(tiny.advance(bad_slack, consent, 100, &latch).is_ok());
    assert!(tiny.advance(bad_slack, consent, 100, &latch).is_ok());
    assert!(tiny.advance(bad_slack, consent, 100, &latch).is_ok());
    assert_eq!(
        tiny.advance(bad_slack, consent, 100, &latch),
        Err(McpError::BudgetExhausted)
    );

    // Mid-loop revocation aborts immediately.
    let mut rev_sess = ClosureSession::new(ClosureBudgets::default());
    latch.revoke();
    assert_eq!(
        rev_sess.advance(ok_metrics, consent, 100, &latch),
        Err(McpError::Revoked)
    );
    assert_eq!(rev_sess.stage, ClosureStage::Aborted);
}
