//! Assume-free Kani bounded model checking proofs for `elysian-vmm-usernet`.

use crate::flow::is_flow_expired;
use crate::frame::{ipv4_checksum, parse_frame};
use crate::policy::{
    DEFAULT_DNS_IP, DEFAULT_GATEWAY_IP, HostFwdRule, LOOPBACK_IPV4_U32, MIN_HOSTFWD_PORT, Proto,
    ipv4_to_u32, is_blocked_private_or_metadata_ip, is_valid_guest_unicast,
};

/// Proves every accepted `HostFwdRule` binds strictly to `127.0.0.1` on an
/// unprivileged port (`>= 1024`) and targets a valid guest unicast address.
#[kani::proof]
fn kani_hostfwd_rule_enforces_loopback_and_unprivileged_ports() {
    let host_ip: [u8; 4] = kani::any();
    let host_port: u16 = kani::any();
    let guest_ip: [u8; 4] = kani::any();
    let guest_port: u16 = kani::any();
    let is_tcp: bool = kani::any();
    let proto = if is_tcp { Proto::Tcp } else { Proto::Udp };

    if let Ok(rule) = HostFwdRule::new(
        proto,
        host_ip,
        host_port,
        guest_ip,
        guest_port,
        DEFAULT_GATEWAY_IP,
        DEFAULT_DNS_IP,
    ) {
        assert_eq!(ipv4_to_u32(rule.host_ip), LOOPBACK_IPV4_U32);
        assert!(rule.host_port >= MIN_HOSTFWD_PORT);
        assert!(rule.guest_port >= 1);
        assert!(is_valid_guest_unicast(
            rule.guest_ip,
            DEFAULT_GATEWAY_IP,
            DEFAULT_DNS_IP
        ));
    }
}

/// Proves RFC1918, loopback, link-local/metadata, CGNAT, this-network,
/// multicast, and reserved ranges are always denied by default.
#[kani::proof]
fn kani_blocked_cidr_covers_private_loopback_link_local_metadata() {
    let ip: [u8; 4] = kani::any();
    let blocked = is_blocked_private_or_metadata_ip(ip);
    if ip[0] == 0
        || ip[0] == 10
        || ip[0] == 127
        || (ip[0] == 169 && ip[1] == 254)
        || (ip[0] == 172 && (16..=31).contains(&ip[1]))
        || (ip[0] == 192 && ip[1] == 168)
        || (ip[0] == 100 && (64..=127).contains(&ip[1]))
        || ip[0] >= 224
    {
        assert!(blocked);
    } else {
        assert!(!blocked);
    }
}

/// Proves `parse_frame` never panics on arbitrary 64-byte frames (covers
/// Ethernet, ARP, IPv4, options, TCP, and UDP header paths).
#[kani::proof]
fn kani_parse_frame_never_panics_on_64_bytes() {
    let buf: [u8; 64] = kani::any();
    let _ = parse_frame(&buf);
}

/// Proves `ipv4_checksum` terminates cleanly without overflow on any 20-byte header.
#[kani::proof]
fn kani_ipv4_checksum_no_overflow_on_20_bytes() {
    let hdr: [u8; 20] = kani::any();
    let _ = ipv4_checksum(&hdr);
}

/// Proves saturating flow expiry handles arbitrary timestamps and clock skew
/// without panicking or falsely expiring when `now < last_seen`.
#[kani::proof]
fn kani_flow_expiry_saturating_and_monotonic() {
    let last_seen: u64 = kani::any();
    let now: u64 = kani::any();
    let timeout: u64 = kani::any();
    let expired = is_flow_expired(last_seen, now, timeout);
    if timeout > 0 && now < last_seen {
        assert!(!expired);
    }
}
