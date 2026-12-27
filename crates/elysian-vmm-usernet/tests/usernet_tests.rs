//! Unit and integration tests for `elysian-vmm-usernet`.

use elysian_vmm_usernet::{
    DEFAULT_DNS_IP, DEFAULT_GATEWAY_IP, DEFAULT_GUEST_IP, DropReason, ETHERTYPE_ARP,
    ETHERTYPE_IPV4, FlowKey, FlowTable, HostFwdRule, IP_PROTO_TCP, IP_PROTO_UDP, MAX_FRAME_BYTES,
    ParsedFrame, Proto, SwitchAction, UsernetPolicy, UsernetSwitch, build_arp_reply, ipv4_checksum,
    is_blocked_private_or_metadata_ip, parse_frame,
};

fn build_ipv4_tcp_frame(
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let ip_total_len = (20 + 20 + payload.len()) as u16;
    let mut f = vec![0u8; 14 + ip_total_len as usize];
    // Ethernet header
    f[0..6].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
    f[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    f[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    // IPv4 header
    f[14] = 0x45;
    f[16..18].copy_from_slice(&ip_total_len.to_be_bytes());
    f[22] = 64;
    f[23] = IP_PROTO_TCP;
    f[26..30].copy_from_slice(&src_ip);
    f[30..34].copy_from_slice(&dst_ip);
    let csum = ipv4_checksum(&f[14..34]);
    f[24..26].copy_from_slice(&csum.to_be_bytes());
    // TCP header
    f[34..36].copy_from_slice(&src_port.to_be_bytes());
    f[36..38].copy_from_slice(&dst_port.to_be_bytes());
    f[46] = 0x50; // data offset = 5 words (20 bytes)
    f[47] = 0x18; // PSH | ACK
    f[48..50].copy_from_slice(&4096u16.to_be_bytes());
    f[54..].copy_from_slice(payload);
    f
}

fn build_ipv4_udp_frame(
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let ip_total_len = 20 + udp_len;
    let mut f = vec![0u8; 14 + ip_total_len as usize];
    f[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    f[14] = 0x45;
    f[16..18].copy_from_slice(&ip_total_len.to_be_bytes());
    f[22] = 64;
    f[23] = IP_PROTO_UDP;
    f[26..30].copy_from_slice(&src_ip);
    f[30..34].copy_from_slice(&dst_ip);
    let csum = ipv4_checksum(&f[14..34]);
    f[24..26].copy_from_slice(&csum.to_be_bytes());
    f[34..36].copy_from_slice(&src_port.to_be_bytes());
    f[36..38].copy_from_slice(&dst_port.to_be_bytes());
    f[38..40].copy_from_slice(&udp_len.to_be_bytes());
    f[42..].copy_from_slice(payload);
    f
}

fn build_arp_request(spa: [u8; 4], tpa: [u8; 4]) -> [u8; 42] {
    let mut f = [0u8; 42];
    f[0..6].copy_from_slice(&[0xFF; 6]);
    f[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    f[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    f[14..16].copy_from_slice(&1u16.to_be_bytes());
    f[16..18].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    f[18] = 6;
    f[19] = 4;
    f[20..22].copy_from_slice(&1u16.to_be_bytes());
    f[22..28].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    f[28..32].copy_from_slice(&spa);
    f[38..42].copy_from_slice(&tpa);
    f
}

#[test]
fn hostfwd_validation_enforces_loopback_and_unprivileged_ports() {
    // Valid SSH hostfwd: 127.0.0.1:2222 -> 10.0.2.15:22
    assert!(HostFwdRule::loopback_default(Proto::Tcp, 2222, DEFAULT_GUEST_IP, 22).is_ok());
    // Reject non-loopback bind.
    assert_eq!(
        HostFwdRule::new(
            Proto::Tcp,
            [0, 0, 0, 0],
            2222,
            DEFAULT_GUEST_IP,
            22,
            DEFAULT_GATEWAY_IP,
            DEFAULT_DNS_IP
        ),
        Err(DropReason::InvalidRule)
    );
    // Reject privileged host port.
    assert_eq!(
        HostFwdRule::loopback_default(Proto::Tcp, 22, DEFAULT_GUEST_IP, 22),
        Err(DropReason::InvalidRule)
    );
    assert_eq!(
        HostFwdRule::loopback_default(Proto::Tcp, 1023, DEFAULT_GUEST_IP, 22),
        Err(DropReason::InvalidRule)
    );
    // Accept boundary ports 1024 and 65535.
    assert!(HostFwdRule::loopback_default(Proto::Tcp, 1024, DEFAULT_GUEST_IP, 22).is_ok());
    assert!(HostFwdRule::loopback_default(Proto::Udp, 65535, DEFAULT_GUEST_IP, 5353).is_ok());
    // Reject zero guest port and invalid guest IPs (network, gateway, DNS, broadcast, other subnet).
    assert_eq!(
        HostFwdRule::loopback_default(Proto::Tcp, 2222, DEFAULT_GUEST_IP, 0),
        Err(DropReason::InvalidRule)
    );
    for bad_ip in [
        [10, 0, 2, 0],
        DEFAULT_GATEWAY_IP,
        DEFAULT_DNS_IP,
        [10, 0, 2, 255],
        [192, 168, 1, 10],
    ] {
        assert_eq!(
            HostFwdRule::loopback_default(Proto::Tcp, 2222, bad_ip, 22),
            Err(DropReason::InvalidRule)
        );
    }
}

#[test]
fn cidr_policy_blocks_private_loopback_link_local_metadata() {
    for blocked in [
        [0, 0, 0, 0],
        [10, 0, 0, 1],
        [10, 0, 2, 1],
        [100, 64, 0, 1],
        [127, 0, 0, 1],
        [169, 254, 169, 254],
        [172, 16, 0, 1],
        [172, 31, 255, 254],
        [192, 168, 1, 1],
        [224, 0, 0, 1],
        [255, 255, 255, 255],
    ] {
        assert!(
            is_blocked_private_or_metadata_ip(blocked),
            "expected blocked: {blocked:?}"
        );
    }
    for public in [
        [1, 1, 1, 1],
        [8, 8, 8, 8],
        [172, 32, 0, 1],
        [100, 128, 0, 1],
    ] {
        assert!(
            !is_blocked_private_or_metadata_ip(public),
            "expected allowed: {public:?}"
        );
    }
}

#[test]
fn switch_handles_arp_hostfwd_and_blocks_private_cidrs() {
    let mut policy = UsernetPolicy::new();
    let ssh_rule = HostFwdRule::loopback_default(Proto::Tcp, 2222, DEFAULT_GUEST_IP, 22).unwrap();
    policy.add_hostfwd(ssh_rule).unwrap();
    // Duplicate (proto, host_port) rejected.
    assert_eq!(policy.add_hostfwd(ssh_rule), Err(DropReason::InvalidRule));
    let mut sw = UsernetSwitch::new(policy);

    // ARP request for gateway gets valid reply.
    let arp_req = build_arp_request(DEFAULT_GUEST_IP, DEFAULT_GATEWAY_IP);
    match sw.process_guest_frame(&arp_req, 10) {
        SwitchAction::TxToGuest(reply) => {
            assert_eq!(reply.len(), 42);
            assert!(
                matches!(parse_frame(&reply), Ok(ParsedFrame::Arp { arp, .. }) if arp.oper == 2 && arp.spa == DEFAULT_GATEWAY_IP)
            );
        }
        other => panic!("expected ARP reply, got {other:?}"),
    }

    // Inbound hostfwd on 127.0.0.1:2222 establishes flow; non-loopback or wrong port rejected.
    assert_eq!(
        sw.accept_hostfwd_ingress(Proto::Tcp, [0, 0, 0, 0], 2222, [127, 0, 0, 1], 50000, 10),
        Err(DropReason::NoMatchingHostFwd)
    );
    let ingress = sw
        .accept_hostfwd_ingress(Proto::Tcp, [127, 0, 0, 1], 2222, [127, 0, 0, 1], 50000, 10)
        .unwrap();
    assert_eq!(ingress.guest_ip, DEFAULT_GUEST_IP);
    assert_eq!(ingress.guest_port, 22);

    // Guest reply on that established hostfwd flow forwards back to loopback host rule.
    let reply_frame = build_ipv4_tcp_frame(DEFAULT_GUEST_IP, 22, [127, 0, 0, 1], 50000, b"SSH-2.0");
    match sw.process_guest_frame(&reply_frame, 11) {
        SwitchAction::ForwardToHost {
            rule_host_ip,
            rule_host_port,
            payload_range,
            ..
        } => {
            assert_eq!(rule_host_ip, [127, 0, 0, 1]);
            assert_eq!(rule_host_port, 2222);
            assert_eq!(&reply_frame[payload_range], b"SSH-2.0");
        }
        other => panic!("expected ForwardToHost, got {other:?}"),
    }

    // Guest attempting direct connection to cloud metadata is strictly blocked.
    let meta_frame =
        build_ipv4_tcp_frame(DEFAULT_GUEST_IP, 40000, [169, 254, 169, 254], 80, b"GET /");
    assert_eq!(
        sw.process_guest_frame(&meta_frame, 12),
        SwitchAction::Drop(DropReason::BlockedCidr)
    );

    // Guest attempting public IP while outbound internet disabled is dropped.
    let pub_frame = build_ipv4_udp_frame(DEFAULT_GUEST_IP, 50000, [1, 1, 1, 1], 53, b"dns");
    assert_eq!(
        sw.process_guest_frame(&pub_frame, 12),
        SwitchAction::Drop(DropReason::OutboundDisabled)
    );

    let snap = sw.stats().snapshot();
    assert_eq!(snap.arp_replies, 1);
    assert_eq!(snap.dropped_blocked_cidr, 1);
    assert_eq!(snap.dropped_outbound_disabled, 1);
    assert_eq!(snap.dropped_no_hostfwd, 1);
    assert_eq!(snap.active_flows, 1);
}

#[test]
fn malformed_and_oversized_frames_never_panic() {
    assert_eq!(parse_frame(&[]), Err(DropReason::MalformedFrame));
    assert_eq!(parse_frame(&[0u8; 13]), Err(DropReason::MalformedFrame));
    assert_eq!(
        parse_frame(&vec![0u8; MAX_FRAME_BYTES + 1]),
        Err(DropReason::FrameTooLarge)
    );
    // Truncated ARP
    let mut arp = build_arp_request(DEFAULT_GUEST_IP, DEFAULT_GATEWAY_IP);
    assert_eq!(parse_frame(&arp[..30]), Err(DropReason::MalformedFrame));
    // Valid ARP roundtrip
    arp = build_arp_reply(
        [1, 2, 3, 4, 5, 6],
        [10, 0, 2, 2],
        [7, 8, 9, 10, 11, 12],
        [10, 0, 2, 15],
    );
    assert!(matches!(parse_frame(&arp), Ok(ParsedFrame::Arp { .. })));

    // Truncated IPv4 / TCP / UDP at every prefix length.
    let tcp = build_ipv4_tcp_frame(DEFAULT_GUEST_IP, 1234, [8, 8, 8, 8], 443, b"hello");
    for cut in 0..tcp.len() {
        assert!(parse_frame(&tcp[..cut]).is_err());
    }
    let udp = build_ipv4_udp_frame(DEFAULT_GUEST_IP, 1234, [8, 8, 8, 8], 53, b"world");
    for cut in 0..udp.len() {
        assert!(parse_frame(&udp[..cut]).is_err());
    }
    // Bogus TCP data offset < 5.
    let mut bad_tcp = tcp.clone();
    bad_tcp[46] = 0x30;
    assert_eq!(parse_frame(&bad_tcp), Err(DropReason::MalformedTransport));
    // Bogus IPv4 version != 4.
    let mut bad_ip = tcp;
    bad_ip[14] = 0x65;
    assert_eq!(parse_frame(&bad_ip), Err(DropReason::MalformedIpv4));
}

#[test]
fn flow_table_bounds_and_deterministic_expiry() {
    let mut table = FlowTable::new(2, 60);
    let mk = |gp: u16| FlowKey {
        proto: Proto::Tcp,
        guest_ip: DEFAULT_GUEST_IP,
        guest_port: gp,
        remote_ip: [1, 1, 1, 1],
        remote_port: 443,
    };
    assert!(
        table
            .lookup_or_insert(mk(1), 10001, false, 10, 100, true)
            .is_ok()
    );
    assert!(
        table
            .lookup_or_insert(mk(2), 10002, false, 20, 100, true)
            .is_ok()
    );
    assert_eq!(
        table.lookup_or_insert(mk(3), 10003, false, 30, 100, true),
        Err(DropReason::FlowTableFull)
    );
    assert_eq!(table.len(), 2);
    // At t = 70, flow 1 (last_seen=10, age=60) expires and frees a slot for flow 3.
    assert!(
        table
            .lookup_or_insert(mk(3), 10003, false, 70, 50, true)
            .is_ok()
    );
    assert!(table.get(&mk(1)).is_none());
    assert!(table.get(&mk(2)).is_some());
    assert!(table.get(&mk(3)).is_some());
    assert_eq!(table.len(), 2);
    // Clock moving backwards must not panic or falsely expire entries.
    assert_eq!(table.evict_expired(0), 0);
    assert_eq!(table.len(), 2);
}
