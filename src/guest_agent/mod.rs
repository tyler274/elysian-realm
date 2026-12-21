//! Pure-safe Elysia guest agent (`# ![forbid(unsafe_code)]`).
//!
//! Provides per-VM clipboard policy enforcement, normalized framing across
//! SPICE `vdagent`, QEMU Guest Agent (QGA), and Wayland data-control, plus
//! Hyper-V Enhanced Session RDP negotiation over `vsock:3389`.

pub mod clipboard;
pub mod hv_rdp;
pub mod policy;

#[cfg(kani)]
mod kani_proofs;

pub use clipboard::{
    CLIPBOARD_ENVELOPE_MAGIC, CLIPBOARD_ENVELOPE_VERSION, CLIPBOARD_HEADER_SIZE, ClipboardBackend,
    ClipboardEnvelope, ClipboardError, bridge_clipboard,
};
pub use hv_rdp::{
    ENHANCED_SESSION_FRAME_SIZE, ENHANCED_SESSION_MAGIC, ENHANCED_SESSION_VERSION,
    EnhancedSessionConfig, EnhancedSessionError, EnhancedSessionFsm, EnhancedSessionState,
    HYPERV_ENHANCED_RDP_PORT,
};
pub use policy::{
    ClipboardDirection, ClipboardMime, DEFAULT_CLIPBOARD_BYTES, MAX_CLIPBOARD_BYTES, PolicyError,
    TransferFlow, VmClipboardPolicy, resolve_vm_policy,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_vm_fails_closed_to_deny_all() {
        let policies = [VmClipboardPolicy {
            vm_id: "dev-vm".to_string(),
            direction: ClipboardDirection::HostToGuest,
            max_payload_bytes: 1024,
            allow_images: false,
            allow_files: false,
            allow_rdp_enhanced_session: true,
        }];
        let unknown = resolve_vm_policy(&policies, "untrusted-vm");
        assert!(!unknown.allows_any_clipboard());
        assert!(!unknown.allow_rdp_enhanced_session);
        assert_eq!(
            unknown.check_transfer(TransferFlow::HostToGuest, ClipboardMime::TextPlainUtf8, 1),
            Err(PolicyError::DirectionDenied)
        );
    }

    #[test]
    fn clipboard_envelope_roundtrip_and_policy_bridge() {
        let policy = VmClipboardPolicy {
            vm_id: "ws0".to_string(),
            direction: ClipboardDirection::HostToGuest,
            max_payload_bytes: 64,
            allow_images: false,
            allow_files: false,
            allow_rdp_enhanced_session: false,
        };
        let env = ClipboardEnvelope {
            backend: ClipboardBackend::WaylandDataControl,
            mime: ClipboardMime::TextPlainUtf8,
            flow: TransferFlow::HostToGuest,
            sequence: 42,
            payload: b"hello elysia".to_vec(),
        };
        let encoded = env.encode().unwrap();
        assert_eq!(ClipboardEnvelope::decode(&encoded).unwrap(), env);

        let bridged = bridge_clipboard(&policy, &env, ClipboardBackend::SpiceVdagent).unwrap();
        assert_eq!(bridged.backend, ClipboardBackend::SpiceVdagent);
        assert_eq!(bridged.payload, b"hello elysia");

        // Reverse direction and image MIME denied fail-closed.
        let mut reverse = env.clone();
        reverse.flow = TransferFlow::GuestToHost;
        assert_eq!(
            bridge_clipboard(&policy, &reverse, ClipboardBackend::QemuGuestAgent),
            Err(ClipboardError::Policy(PolicyError::DirectionDenied))
        );
        let mut img = env;
        img.mime = ClipboardMime::ImagePng;
        assert_eq!(
            bridge_clipboard(&policy, &img, ClipboardBackend::SpiceVdagent),
            Err(ClipboardError::Policy(PolicyError::MimeDenied))
        );
    }

    #[test]
    fn hyperv_enhanced_session_lifecycle_and_clipboard_gate() {
        let cfg = EnhancedSessionConfig {
            vm_cid: 7,
            port: HYPERV_ENHANCED_RDP_PORT,
            width: 2560,
            height: 1440,
            color_depth_bpp: 32,
            clipboard_enabled: true,
        };
        assert_eq!(EnhancedSessionConfig::decode(&cfg.encode()), Ok(cfg));

        let no_clip = VmClipboardPolicy {
            vm_id: "win11".to_string(),
            direction: ClipboardDirection::Disabled,
            max_payload_bytes: 1024,
            allow_images: false,
            allow_files: false,
            allow_rdp_enhanced_session: true,
        };
        let mut fsm = EnhancedSessionFsm::new();
        assert_eq!(
            fsm.start_negotiation(&no_clip, cfg),
            Err(EnhancedSessionError::Policy(PolicyError::DirectionDenied))
        );

        let allow = VmClipboardPolicy {
            direction: ClipboardDirection::Bidirectional,
            ..no_clip
        };
        fsm.start_negotiation(&allow, cfg).unwrap();
        assert_eq!(fsm.state, EnhancedSessionState::Negotiating);
        fsm.accept().unwrap();
        assert_eq!(fsm.state, EnhancedSessionState::Active);
        fsm.begin_close().unwrap();
        fsm.finish_close().unwrap();
        assert_eq!(fsm.state, EnhancedSessionState::Disconnected);
    }
}
