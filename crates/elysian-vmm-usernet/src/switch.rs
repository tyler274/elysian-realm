//! High-level unprivileged userspace NAT and loopback `hostfwd` switch.

use core::ops::Range;

use crate::flow::{FlowAction, FlowKey, FlowTable};
use crate::frame::{ParsedFrame, build_arp_reply, parse_frame};
use crate::policy::{DropReason, Proto, UsernetPolicy};
use crate::stats::UsernetStats;

/// Default locally administered MAC address for the virtual gateway.
pub const DEFAULT_GATEWAY_MAC: [u8; 6] = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];

/// Action produced when [`UsernetSwitch::process_guest_frame`] handles one frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwitchAction {
    /// Drop the frame for the specified security or framing reason.
    Drop(DropReason),
    /// Emit a synthesized Ethernet frame back to the guest (e.g. ARP reply).
    TxToGuest(Vec<u8>),
    /// Forward a guest packet back along an established loopback `hostfwd` flow.
    ForwardToHost {
        /// Loopback host IP (`127.0.0.1`).
        rule_host_ip: [u8; 4],
        /// Unprivileged host port (`1024..=65535`).
        rule_host_port: u16,
        /// Guest source IP.
        guest_ip: [u8; 4],
        /// Guest source port.
        guest_port: u16,
        /// Remote peer IP.
        remote_ip: [u8; 4],
        /// Remote peer port.
        remote_port: u16,
        /// Transport protocol.
        proto: Proto,
        /// Byte range of the transport payload within the input frame.
        payload_range: Range<usize>,
    },
    /// Forward a guest packet outbound to a non-private, non-metadata IPv4 destination.
    ForwardOutbound {
        /// Remote IPv4 destination.
        remote_ip: [u8; 4],
        /// Remote destination port.
        remote_port: u16,
        /// Transport protocol.
        proto: Proto,
        /// Byte range of the transport payload within the input frame.
        payload_range: Range<usize>,
    },
}

/// Validated inbound connection decision for a loopback `hostfwd` listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostFwdIngress {
    /// Matched target guest IPv4 address.
    pub guest_ip: [u8; 4],
    /// Matched target guest port.
    pub guest_port: u16,
    /// Flow key inserted or refreshed in the table.
    pub flow_key: FlowKey,
}

/// Stateful userspace NAT + loopback `hostfwd` switch.
#[derive(Debug)]
pub struct UsernetSwitch {
    policy: UsernetPolicy,
    flows: FlowTable,
    stats: UsernetStats,
    gateway_mac: [u8; 6],
}

impl UsernetSwitch {
    /// Creates a new switch governed by `policy`.
    #[must_use]
    pub fn new(policy: UsernetPolicy) -> Self {
        let flows = FlowTable::new(policy.max_flows, policy.flow_idle_secs);
        Self {
            policy,
            flows,
            stats: UsernetStats::new(),
            gateway_mac: DEFAULT_GATEWAY_MAC,
        }
    }

    /// Overrides the virtual gateway MAC address.
    #[must_use]
    pub fn with_gateway_mac(mut self, mac: [u8; 6]) -> Self {
        self.gateway_mac = mac;
        self
    }

    /// Returns a reference to the active security policy.
    #[must_use]
    pub fn policy(&self) -> &UsernetPolicy {
        &self.policy
    }

    /// Returns a reference to the bounded flow table.
    #[must_use]
    pub fn flows(&self) -> &FlowTable {
        &self.flows
    }

    /// Returns a reference to the atomic stats counters.
    #[must_use]
    pub fn stats(&self) -> &UsernetStats {
        &self.stats
    }

    /// Evicts expired flows deterministically and updates stats.
    pub fn evict_expired(&mut self, now_secs: u64) -> usize {
        let evicted = self.flows.evict_expired(now_secs);
        self.stats.record_flows_expired(evicted as u64);
        evicted
    }

    /// Validates an inbound loopback `hostfwd` packet/connection and reserves a flow entry.
    pub fn accept_hostfwd_ingress(
        &mut self,
        proto: Proto,
        host_ip: [u8; 4],
        host_port: u16,
        peer_ip: [u8; 4],
        peer_port: u16,
        now_secs: u64,
    ) -> Result<HostFwdIngress, DropReason> {
        let Some(rule) = self.policy.find_hostfwd_for_host(proto, host_ip, host_port) else {
            self.stats.record_drop(DropReason::NoMatchingHostFwd);
            return Err(DropReason::NoMatchingHostFwd);
        };
        let key = FlowKey {
            proto,
            guest_ip: rule.guest_ip,
            guest_port: rule.guest_port,
            remote_ip: peer_ip,
            remote_port: peer_port,
        };
        match self
            .flows
            .lookup_or_insert(key, rule.host_port, true, now_secs, 0, false)
        {
            Ok(FlowAction::Existing) => {}
            Ok(FlowAction::Inserted { evicted }) => {
                self.stats.record_flows_expired(evicted as u64);
                self.stats.record_flow_created();
            }
            Err(reason) => {
                self.stats.record_drop(reason);
                return Err(reason);
            }
        }
        Ok(HostFwdIngress {
            guest_ip: rule.guest_ip,
            guest_port: rule.guest_port,
            flow_key: key,
        })
    }

    /// Processes a single raw Ethernet II frame transmitted by the guest.
    pub fn process_guest_frame(&mut self, frame: &[u8], now_secs: u64) -> SwitchAction {
        self.stats.record_rx();
        let parsed = match parse_frame(frame) {
            Ok(p) => p,
            Err(reason) => {
                self.stats.record_drop(reason);
                return SwitchAction::Drop(reason);
            }
        };

        match parsed {
            ParsedFrame::Arp { arp, .. } => {
                if arp.oper == 1
                    && (arp.tpa == self.policy.gateway_ip || arp.tpa == self.policy.dns_ip)
                {
                    let reply = build_arp_reply(self.gateway_mac, arp.tpa, arp.sha, arp.spa);
                    self.stats.record_arp_reply();
                    SwitchAction::TxToGuest(reply.to_vec())
                } else {
                    self.stats.record_drop(DropReason::UnsupportedEtherType);
                    SwitchAction::Drop(DropReason::UnsupportedEtherType)
                }
            }
            ParsedFrame::Ipv4Tcp {
                ip, tcp, payload, ..
            } => self.handle_l4_from_guest(
                Proto::Tcp,
                ip.src_ip,
                tcp.src_port,
                ip.dst_ip,
                tcp.dst_port,
                tcp.payload_range,
                payload.len() as u64,
                now_secs,
            ),
            ParsedFrame::Ipv4Udp {
                ip, udp, payload, ..
            } => self.handle_l4_from_guest(
                Proto::Udp,
                ip.src_ip,
                udp.src_port,
                ip.dst_ip,
                udp.dst_port,
                udp.payload_range,
                payload.len() as u64,
                now_secs,
            ),
            ParsedFrame::Ipv4Other { .. } => {
                self.stats.record_drop(DropReason::UnsupportedEtherType);
                SwitchAction::Drop(DropReason::UnsupportedEtherType)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_l4_from_guest(
        &mut self,
        proto: Proto,
        guest_ip: [u8; 4],
        guest_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload_range: Range<usize>,
        payload_len: u64,
        now_secs: u64,
    ) -> SwitchAction {
        let key = FlowKey {
            proto,
            guest_ip,
            guest_port,
            remote_ip: dst_ip,
            remote_port: dst_port,
        };
        // First check if this packet replies along an existing explicit loopback hostfwd flow.
        if let Some(existing) = self.flows.get(&key)
            && existing.via_hostfwd
            && let Some(rule) = self
                .policy
                .find_hostfwd_for_guest(proto, guest_ip, guest_port)
        {
            if let Ok(FlowAction::Inserted { evicted }) =
                self.flows
                    .lookup_or_insert(key, rule.host_port, true, now_secs, payload_len, true)
            {
                self.stats.record_flows_expired(evicted as u64);
                self.stats.record_flow_created();
            }
            return SwitchAction::ForwardToHost {
                rule_host_ip: rule.host_ip,
                rule_host_port: rule.host_port,
                guest_ip,
                guest_port,
                remote_ip: dst_ip,
                remote_port: dst_port,
                proto,
                payload_range,
            };
        }

        // Enforce default-deny CIDR protection before permitting any outbound flow.
        if crate::policy::is_blocked_private_or_metadata_ip(dst_ip) {
            self.stats.record_drop(DropReason::BlockedCidr);
            return SwitchAction::Drop(DropReason::BlockedCidr);
        }
        if !self.policy.allow_outbound_internet {
            self.stats.record_drop(DropReason::OutboundDisabled);
            return SwitchAction::Drop(DropReason::OutboundDisabled);
        }

        match self
            .flows
            .lookup_or_insert(key, guest_port, false, now_secs, payload_len, true)
        {
            Ok(FlowAction::Existing) => {}
            Ok(FlowAction::Inserted { evicted }) => {
                self.stats.record_flows_expired(evicted as u64);
                self.stats.record_flow_created();
            }
            Err(reason) => {
                self.stats.record_drop(reason);
                return SwitchAction::Drop(reason);
            }
        }
        SwitchAction::ForwardOutbound {
            remote_ip: dst_ip,
            remote_port: dst_port,
            proto,
            payload_range,
        }
    }
}
