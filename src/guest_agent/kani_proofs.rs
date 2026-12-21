//! Zero-`kani::assume` bounded formal verification harnesses for `guest_agent`.

use super::clipboard::{CLIPBOARD_HEADER_SIZE, ClipboardEnvelope};
use super::hv_rdp::{
    ENHANCED_SESSION_FRAME_SIZE, EnhancedSessionConfig, EnhancedSessionFsm, EnhancedSessionState,
};
use super::policy::{ClipboardMime, MAX_CLIPBOARD_BYTES, TransferFlow, VmClipboardPolicy};

#[kani::proof]
fn kani_clipboard_policy_fail_closed_default() {
    let policy = VmClipboardPolicy::deny_all("unknown-vm");
    let len: usize = kani::any();
    let flow = if kani::any::<bool>() {
        TransferFlow::HostToGuest
    } else {
        TransferFlow::GuestToHost
    };
    let mime = match kani::any::<u8>() % 3 {
        0 => ClipboardMime::TextPlainUtf8,
        1 => ClipboardMime::ImagePng,
        _ => ClipboardMime::UriList,
    };
    assert!(policy.check_transfer(flow, mime, len).is_err());
}

#[kani::proof]
fn kani_clipboard_envelope_decode_bounded() {
    let raw: [u8; CLIPBOARD_HEADER_SIZE + 4] = kani::any();
    if let Ok(env) = ClipboardEnvelope::decode(&raw) {
        assert!(env.payload.len() <= MAX_CLIPBOARD_BYTES);
        assert!(env.payload.len() <= 4);
    }
}

#[kani::proof]
fn kani_enhanced_session_codec_roundtrip() {
    let raw: [u8; ENHANCED_SESSION_FRAME_SIZE] = kani::any();
    if let Ok(cfg) = EnhancedSessionConfig::decode(&raw) {
        assert!(cfg.vm_cid >= 3);
        assert!(cfg.port > 0);
        assert!(cfg.width >= 320 && cfg.width <= 7680);
        assert!(cfg.height >= 200 && cfg.height <= 4320);
        assert_eq!(EnhancedSessionConfig::decode(&cfg.encode()), Ok(cfg));
    }
}

#[kani::proof]
fn kani_enhanced_session_fsm_denies_by_default() {
    let policy = VmClipboardPolicy::deny_all("vm0");
    let cfg = EnhancedSessionConfig {
        vm_cid: 5,
        port: 3389,
        width: 1920,
        height: 1080,
        color_depth_bpp: 32,
        clipboard_enabled: kani::any(),
    };
    let mut fsm = EnhancedSessionFsm::new();
    assert!(fsm.start_negotiation(&policy, cfg).is_err());
    assert_eq!(fsm.state, EnhancedSessionState::Disconnected);
    assert!(fsm.accept().is_err());
}
