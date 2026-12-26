//! Bounded Kani model-checking harnesses (zero `kani::assume`).

use crate::auth::{AuthSession, ct_eq_bytes};
use crate::capability::{
    ALLOWED_CAP_MASK, BridgePrincipal, CAP_HOST_STORAGE_MUTATE, authorize_tool_call,
};
use crate::protocol::McpTool;
use crate::transport::{
    MAX_FRAME_BYTES, TransportKind, VSOCK_CID_ANY, VSOCK_MIN_GUEST_CID, VSOCK_PORT_MAX,
    VSOCK_PORT_MIN, decode_frame, validate_transport,
};

fn any_principal(tag: u8) -> BridgePrincipal {
    match tag & 3 {
        0 => BridgePrincipal::HostAntigravity,
        1 => BridgePrincipal::CyreneCiRunner,
        2 => BridgePrincipal::LocalSubhostAgent,
        _ => BridgePrincipal::Anonymous,
    }
}

fn any_tool(tag: u8) -> McpTool {
    match tag % 11 {
        0 => McpTool::SubhostStatus,
        1 => McpTool::ConsoleTail,
        2 => McpTool::QmpQuery,
        3 => McpTool::NestedCapsQuery,
        4 => McpTool::SnapshotCreate,
        5 => McpTool::SnapshotRollback,
        6 => McpTool::WorkspaceRead,
        7 => McpTool::WorkspaceWrite,
        8 => McpTool::RunCargoCheck,
        9 => McpTool::SubhostLifecycle,
        _ => McpTool::FaultInject,
    }
}

#[kani::proof]
fn kani_authorize_forbids_host_storage_and_anon() {
    let p_tag: u8 = kani::any();
    let t_tag: u8 = kani::any();
    let granted: u64 = kani::any();
    let is_auth: bool = kani::any();
    let principal = any_principal(p_tag);
    let tool = any_tool(t_tag);

    if authorize_tool_call(principal, granted, tool, is_auth).is_ok() {
        assert!(is_auth);
        assert!(principal != BridgePrincipal::Anonymous);
        assert_eq!(granted & CAP_HOST_STORAGE_MUTATE, 0);
        assert_eq!(granted & !ALLOWED_CAP_MASK, 0);
        assert_eq!(granted & !principal.max_caps(), 0);
        assert_ne!(granted & tool.required_cap(), 0);
    }
}

#[kani::proof]
fn kani_vsock_transport_bounds_sound() {
    let cid: u32 = kani::any();
    let port: u32 = kani::any();
    if validate_transport(&TransportKind::Vsock { cid, port }, None).is_ok() {
        assert!(cid >= VSOCK_MIN_GUEST_CID && cid != VSOCK_CID_ANY);
        assert!(port >= VSOCK_PORT_MIN && port <= VSOCK_PORT_MAX);
    }
}

#[kani::proof]
fn kani_decode_frame_never_exceeds_bounds() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let b2: u8 = kani::any();
    let b3: u8 = kani::any();
    let buf = [b0, b1, b2, b3, 0xAA, 0xBB, 0xCC, 0xDD];
    if let Ok((payload, consumed)) = decode_frame(&buf) {
        assert!(!payload.is_empty());
        assert!(payload.len() <= MAX_FRAME_BYTES);
        assert_eq!(consumed, 4 + payload.len());
        assert!(consumed <= buf.len());
    }
}

#[kani::proof]
fn kani_ct_eq_bytes_reflexive_and_symmetric() {
    let a: [u8; 4] = kani::any();
    let b: [u8; 4] = kani::any();
    assert!(ct_eq_bytes(&a, &a));
    assert_eq!(ct_eq_bytes(&a, &b), ct_eq_bytes(&b, &a));
    assert_eq!(ct_eq_bytes(&a, &b), a == b);
}

#[kani::proof]
fn kani_nonce_strictly_monotonic_and_rejects_extremes() {
    let token = [0x3Cu8; 32];
    let mut session = AuthSession::new(&token).unwrap();
    let n1: u64 = kani::any();
    let n2: u64 = kani::any();
    if session.verify_and_advance(&token, n1).is_ok() {
        assert!(n1 != 0 && n1 != u64::MAX);
        assert_eq!(session.last_nonce(), n1);
        if session.verify_and_advance(&token, n2).is_ok() {
            assert!(n2 > n1 && n2 != u64::MAX);
        }
    }
}
