//! Zero-`kani::assume` CBMC harnesses for `elysian-cri-runtime`.

use crate::fsm::{
    ContainerPhase, MAX_LATCH_EPOCH, SandboxPhase, pack_sandbox_latch, unpack_sandbox_latch,
};
use crate::net_policy::{
    HostBindAddr, MIN_UNPRIVILEGED_PORT, PortForwardRule, RootlessNetConfig,
    is_ssrf_forbidden_addr, validate_rootless_net_config,
};

#[kani::proof]
fn kani_pack_unpack_sandbox_latch_bijection() {
    let phase_raw: u8 = kani::any();
    let epoch: u64 = kani::any();
    let Some(phase) = SandboxPhase::from_u8(phase_raw) else {
        return;
    };
    let bounded_epoch = epoch & MAX_LATCH_EPOCH;
    let raw = pack_sandbox_latch(phase, bounded_epoch);
    let (p2, e2) = unpack_sandbox_latch(raw).expect("packed latch must decode");
    assert_eq!(p2, phase);
    assert_eq!(e2, bounded_epoch);
}

#[kani::proof]
fn kani_removed_sandbox_and_container_absorbing() {
    let t: u8 = kani::any();
    if let Some(target) = SandboxPhase::from_u8(t) {
        assert!(!SandboxPhase::Removed.can_transition_to(target));
    }
    if let Some(target) = ContainerPhase::from_u8(t) {
        assert!(!ContainerPhase::Removed.can_transition_to(target));
    }
}

#[kani::proof]
fn kani_rootless_net_rejects_host_net_and_ssrf() {
    let host_network: bool = kani::any();
    let privileged: bool = kani::any();
    let netns_isolated: bool = kani::any();
    let userns_isolated: bool = kani::any();
    let o0: u8 = kani::any();
    let o1: u8 = kani::any();
    let o2: u8 = kani::any();
    let o3: u8 = kani::any();
    let host_port: u16 = kani::any();
    let container_port: u16 = kani::any();
    let addr = HostBindAddr::V4([o0, o1, o2, o3]);
    let rules = [PortForwardRule {
        host_addr: addr,
        host_port,
        container_port,
    }];
    let cfg = RootlessNetConfig {
        host_network,
        privileged,
        netns_isolated,
        userns_isolated,
        port_forwards: &rules,
    };
    if validate_rootless_net_config(&cfg).is_ok() {
        assert!(!host_network);
        assert!(!privileged);
        assert!(netns_isolated);
        assert!(userns_isolated);
        assert!(host_port >= MIN_UNPRIVILEGED_PORT);
        assert!(container_port > 0);
        assert!(!is_ssrf_forbidden_addr(addr));
        assert_ne!(o0, 127);
        assert!(!(o0 == 169 && o1 == 254));
        assert!(!(o0 == 100 && o1 >= 64 && o1 <= 127));
    }
}

#[kani::proof]
fn kani_ssrf_loopback_metadata_tailscale_blocked() {
    assert!(is_ssrf_forbidden_addr(HostBindAddr::V4([0, 0, 0, 0])));
    assert!(is_ssrf_forbidden_addr(HostBindAddr::V4([127, 0, 0, 1])));
    assert!(is_ssrf_forbidden_addr(HostBindAddr::V4([
        169, 254, 169, 254
    ])));
    assert!(is_ssrf_forbidden_addr(HostBindAddr::V4([100, 64, 0, 1])));
    assert!(is_ssrf_forbidden_addr(HostBindAddr::V6Loopback));
}
