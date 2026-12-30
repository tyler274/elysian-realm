//! Unprivileged pure-Rust userspace NAT and loopback `hostfwd` switch.
//!
//! Replaces QEMU SLIRP with zero root `TAP` devices and zero C/GPL/LGPL
//! dependencies. All packet parsing is bounds-checked and panic-free.

#![forbid(unsafe_code)]

pub mod flow;
pub mod frame;
pub mod policy;
pub mod stats;
pub mod switch;

#[cfg(kani)]
mod kani_proofs;

pub use flow::{FlowAction, FlowEntry, FlowKey, FlowTable};
pub use frame::{
    ArpPacket, ETHERTYPE_ARP, ETHERTYPE_IPV4, EthernetHeader, IP_PROTO_TCP, IP_PROTO_UDP,
    Ipv4Header, ParsedFrame, TcpHeader, UdpHeader, build_arp_reply, ipv4_checksum, parse_frame,
};
pub use policy::{
    DEFAULT_DNS_IP, DEFAULT_FLOW_IDLE_SECS, DEFAULT_GATEWAY_IP, DEFAULT_GUEST_IP,
    DEFAULT_MAX_FLOWS, DEFAULT_NETMASK, DropReason, HostFwdRule, MAX_FRAME_BYTES, MAX_HOSTFWD_PORT,
    MIN_FRAME_BYTES, MIN_HOSTFWD_PORT, Proto, UsernetPolicy, is_blocked_private_or_metadata_ip,
    is_valid_guest_unicast,
};
pub use stats::{StatsSnapshot, UsernetStats, try_reserve_flow_slot};
pub use switch::{DEFAULT_GATEWAY_MAC, HostFwdIngress, SwitchAction, UsernetSwitch};
