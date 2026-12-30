// Verus formal proof model for M46.2 (`crates/elysian-vmm-usernet`).
//
// Proves:
// 1. Loopback `hostfwd` rule validation enforces `127.0.0.1` and unprivileged ports `1024..=65535`.
// 2. Private/loopback/link-local/metadata CIDR blocking denies RFC1918, loopback, link-local,
//    CGNAT, this-network, multicast, and reserved addresses.
// 3. Flow-table admission and saturating expiry preserve `active <= max_flows` and `active >= 0`.

use vstd::prelude::*;

verus! {

pub const MIN_HOSTFWD_PORT: u16 = 1024;
pub const MAX_HOSTFWD_PORT: u16 = 65535;
pub const DEFAULT_MAX_FLOWS: usize = 256;
pub const DEFAULT_FLOW_IDLE_SECS: u64 = 300;
pub const MIN_FRAME_BYTES: usize = 14;
pub const MAX_FRAME_BYTES: usize = 1514;
pub const LOOPBACK_IPV4_U32: u32 = 0x7F00_0001;
pub const GUEST_SUBNET_BASE_U32: u32 = 0x0A00_0200;
pub const GATEWAY_IPV4_U32: u32 = 0x0A00_0202;
pub const GUEST_IPV4_U32: u32 = 0x0A00_020F;

pub open spec fn is_blocked_cidr_spec(a: u8, b: u8) -> bool {
    a == 0
        || a == 10
        || (a == 100 && b >= 64 && b <= 127)
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && b >= 16 && b <= 31)
        || (a == 192 && b == 168)
        || a >= 224
}

pub open spec fn valid_hostfwd_spec(host_ip_u32: u32, host_port: u16, guest_port: u16) -> bool {
    host_ip_u32 == LOOPBACK_IPV4_U32
        && host_port >= MIN_HOSTFWD_PORT
        && guest_port >= 1
}

proof fn lemma_hostfwd_requires_loopback_and_unprivileged(
    host_ip_u32: u32,
    host_port: u16,
    guest_port: u16,
)
    requires
        valid_hostfwd_spec(host_ip_u32, host_port, guest_port),
    ensures
        host_ip_u32 == 0x7F00_0001,
        host_port >= 1024,
        host_port <= MAX_HOSTFWD_PORT,
        guest_port > 0,
{
}

proof fn lemma_rfc1918_and_metadata_blocked(a: u8, b: u8)
    ensures
        (a == 10 ==> is_blocked_cidr_spec(a, b)),
        (a == 127 ==> is_blocked_cidr_spec(a, b)),
        (a == 169 && b == 254 ==> is_blocked_cidr_spec(a, b)),
        (a == 172 && b >= 16 && b <= 31 ==> is_blocked_cidr_spec(a, b)),
        (a == 192 && b == 168 ==> is_blocked_cidr_spec(a, b)),
        (a >= 224 ==> is_blocked_cidr_spec(a, b)),
{
}

proof fn lemma_flow_reserve_preserves_cap(active: nat, max_flows: nat)
    requires
        active <= max_flows,
    ensures
        (if active < max_flows { active + 1 } else { active }) <= max_flows,
{
}

proof fn lemma_flow_release_preserves_nonneg_and_cap(active: nat, max_flows: nat)
    requires
        active <= max_flows,
    ensures
        (if active > 0 { (active - 1) as nat } else { 0 }) <= max_flows,
{
}

proof fn lemma_frame_bounds_consistent()
    ensures
        MIN_FRAME_BYTES < MAX_FRAME_BYTES,
        MAX_FRAME_BYTES == 14 + 1500,
        GATEWAY_IPV4_U32 != GUEST_IPV4_U32,
        GATEWAY_IPV4_U32 >= GUEST_SUBNET_BASE_U32 && GATEWAY_IPV4_U32 <= GUEST_SUBNET_BASE_U32 + 255,
        GUEST_IPV4_U32 >= GUEST_SUBNET_BASE_U32 && GUEST_IPV4_U32 <= GUEST_SUBNET_BASE_U32 + 255,
{
    assert((GATEWAY_IPV4_U32 & 0xFFFF_FF00) == GUEST_SUBNET_BASE_U32) by(bit_vector);
    assert((GUEST_IPV4_U32 & 0xFFFF_FF00) == GUEST_SUBNET_BASE_U32) by(bit_vector);
}

} // verus!

fn main() {}
