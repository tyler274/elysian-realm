//! Security policy, network constants, CIDR blocking, and `hostfwd` validation.

/// Default virtual gateway IPv4 address (`10.0.2.2`).
pub const DEFAULT_GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];
/// Default virtual DNS proxy IPv4 address (`10.0.2.3`).
pub const DEFAULT_DNS_IP: [u8; 4] = [10, 0, 2, 3];
/// Default guest IPv4 address (`10.0.2.15`).
pub const DEFAULT_GUEST_IP: [u8; 4] = [10, 0, 2, 15];
/// Default subnet mask (`255.255.255.0`).
pub const DEFAULT_NETMASK: [u8; 4] = [255, 255, 255, 0];

/// Minimum allowed host port for unprivileged loopback `hostfwd` rules.
pub const MIN_HOSTFWD_PORT: u16 = 1024;
/// Maximum allowed host port for unprivileged loopback `hostfwd` rules.
pub const MAX_HOSTFWD_PORT: u16 = 65535;
/// Default maximum concurrent flows tracked in [`crate::FlowTable`].
pub const DEFAULT_MAX_FLOWS: usize = 256;
/// Default flow idle timeout in seconds.
pub const DEFAULT_FLOW_IDLE_SECS: u64 = 300;
/// Minimum Ethernet II frame size (header without FCS).
pub const MIN_FRAME_BYTES: usize = 14;
/// Maximum standard Ethernet II frame size (14-byte header + 1500-byte MTU).
pub const MAX_FRAME_BYTES: usize = 1514;
/// Numeric representation of `127.0.0.1` for formal proof constant parity.
pub const LOOPBACK_IPV4_U32: u32 = 0x7F00_0001;
/// Numeric representation of `10.0.2.0` guest subnet base.
pub const GUEST_SUBNET_BASE_U32: u32 = 0x0A00_0200;
/// Numeric representation of `10.0.2.2` gateway address.
pub const GATEWAY_IPV4_U32: u32 = 0x0A00_0202;
/// Numeric representation of `10.0.2.15` default guest address.
pub const GUEST_IPV4_U32: u32 = 0x0A00_020F;

/// Transport protocol supported by NAT and `hostfwd` rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    /// TCP (`IPPROTO_TCP = 6`).
    Tcp,
    /// UDP (`IPPROTO_UDP = 17`).
    Udp,
}

impl Proto {
    /// Returns the IPv4 protocol number.
    #[must_use]
    pub const fn ip_proto(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
        }
    }
}

/// Deterministic drop reason emitted when a frame or rule is rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DropReason {
    /// Ethernet header truncated or invalid.
    MalformedFrame,
    /// Frame exceeds [`MAX_FRAME_BYTES`].
    FrameTooLarge,
    /// EtherType is neither ARP nor IPv4.
    UnsupportedEtherType,
    /// IPv4 header truncated, wrong version, or inconsistent length.
    MalformedIpv4,
    /// IPv4 header options exceed total length or packet buffer.
    Ipv4OptionsTruncated,
    /// TCP/UDP header truncated or invalid length/data offset.
    MalformedTransport,
    /// Destination falls inside a blocked private, loopback, link-local, or metadata CIDR.
    BlockedCidr,
    /// Outbound traffic denied by default policy without a matching `hostfwd` rule.
    OutboundDisabled,
    /// Flow table is at its configured maximum capacity.
    FlowTableFull,
    /// No explicit loopback `hostfwd` rule matched the requested endpoint.
    NoMatchingHostFwd,
    /// Invalid `hostfwd` configuration rule.
    InvalidRule,
}

/// Validated loopback `hostfwd` rule (`127.0.0.1:<host_port> -> <guest_ip>:<guest_port>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HostFwdRule {
    /// Transport protocol.
    pub proto: Proto,
    /// Host bind IPv4 address (always `[127, 0, 0, 1]`).
    pub host_ip: [u8; 4],
    /// Host bind port (always in `1024..=65535`).
    pub host_port: u16,
    /// Guest destination IPv4 address inside the virtual `/24`.
    pub guest_ip: [u8; 4],
    /// Guest destination port (always `>= 1`).
    pub guest_port: u16,
}

/// Converts an IPv4 byte array to a big-endian `u32`.
#[must_use]
pub const fn ipv4_to_u32(ip: [u8; 4]) -> u32 {
    u32::from_be_bytes(ip)
}

/// Returns `true` when `ip` is a valid unicast guest address inside `gateway`'s `/24`.
///
/// Rejects network address (`.0`), broadcast (`.255`), and the gateway address itself.
#[must_use]
pub const fn is_valid_guest_unicast(ip: [u8; 4], gateway_ip: [u8; 4], dns_ip: [u8; 4]) -> bool {
    if ip[0] != gateway_ip[0] || ip[1] != gateway_ip[1] || ip[2] != gateway_ip[2] {
        return false;
    }
    let host = ip[3];
    if host == 0 || host == 255 {
        return false;
    }
    if host == gateway_ip[3] || host == dns_ip[3] {
        return false;
    }
    true
}

impl HostFwdRule {
    /// Constructs and validates a strict loopback `hostfwd` rule.
    ///
    /// Rejects non-loopback `host_ip`, privileged `host_port < 1024`,
    /// `guest_port == 0`, and guest addresses outside the virtual `/24`
    /// subnet or colliding with network/broadcast/gateway/DNS.
    pub const fn new(
        proto: Proto,
        host_ip: [u8; 4],
        host_port: u16,
        guest_ip: [u8; 4],
        guest_port: u16,
        gateway_ip: [u8; 4],
        dns_ip: [u8; 4],
    ) -> Result<Self, DropReason> {
        if ipv4_to_u32(host_ip) != LOOPBACK_IPV4_U32 {
            return Err(DropReason::InvalidRule);
        }
        if host_port < MIN_HOSTFWD_PORT {
            return Err(DropReason::InvalidRule);
        }
        if guest_port == 0 {
            return Err(DropReason::InvalidRule);
        }
        if !is_valid_guest_unicast(guest_ip, gateway_ip, dns_ip) {
            return Err(DropReason::InvalidRule);
        }
        Ok(Self {
            proto,
            host_ip,
            host_port,
            guest_ip,
            guest_port,
        })
    }

    /// Convenience constructor using default gateway (`10.0.2.2`) and DNS (`10.0.2.3`).
    pub const fn loopback_default(
        proto: Proto,
        host_port: u16,
        guest_ip: [u8; 4],
        guest_port: u16,
    ) -> Result<Self, DropReason> {
        Self::new(
            proto,
            [127, 0, 0, 1],
            host_port,
            guest_ip,
            guest_port,
            DEFAULT_GATEWAY_IP,
            DEFAULT_DNS_IP,
        )
    }

    /// Returns `true` if this rule matches an inbound host socket binding.
    #[must_use]
    pub const fn matches_host(&self, proto: Proto, host_ip: [u8; 4], host_port: u16) -> bool {
        self.proto.ip_proto() == proto.ip_proto()
            && ipv4_to_u32(self.host_ip) == ipv4_to_u32(host_ip)
            && self.host_port == host_port
    }

    /// Returns `true` if this rule matches a guest source endpoint (reverse forwarding).
    #[must_use]
    pub const fn matches_guest(&self, proto: Proto, guest_ip: [u8; 4], guest_port: u16) -> bool {
        self.proto.ip_proto() == proto.ip_proto()
            && ipv4_to_u32(self.guest_ip) == ipv4_to_u32(guest_ip)
            && self.guest_port == guest_port
    }
}

/// Returns `true` if `ip` belongs to a host-private, loopback, link-local,
/// cloud-metadata, CGNAT, multicast, or reserved CIDR blocked by default.
#[must_use]
pub const fn is_blocked_private_or_metadata_ip(ip: [u8; 4]) -> bool {
    let a = ip[0];
    let b = ip[1];
    // 0.0.0.0/8 (this network)
    if a == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC1918)
    if a == 10 {
        return true;
    }
    // 100.64.0.0/10 (RFC6598 CGNAT)
    if a == 100 && (b & 0xC0) == 64 {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if a == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local + cloud metadata 169.254.169.254)
    if a == 169 && b == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC1918)
    if a == 172 && (b & 0xF0) == 16 {
        return true;
    }
    // 192.168.0.0/16 (RFC1918)
    if a == 192 && b == 168 {
        return true;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved/broadcast)
    if a >= 224 {
        return true;
    }
    false
}

/// Security and capacity policy governing a [`crate::UsernetSwitch`].
#[derive(Clone, Debug)]
pub struct UsernetPolicy {
    /// Virtual gateway IPv4 address.
    pub gateway_ip: [u8; 4],
    /// Virtual DNS proxy IPv4 address.
    pub dns_ip: [u8; 4],
    /// Default guest IPv4 address.
    pub guest_ip: [u8; 4],
    /// Maximum concurrent flow entries permitted.
    pub max_flows: usize,
    /// Idle timeout (seconds) before a flow is evicted.
    pub flow_idle_secs: u64,
    /// Whether outbound public-Internet destinations are permitted.
    ///
    /// Even when `true`, all ranges in [`is_blocked_private_or_metadata_ip`]
    /// remain strictly denied outside explicit `hostfwd` rules.
    pub allow_outbound_internet: bool,
    /// Explicitly configured loopback `hostfwd` rules.
    hostfwd_rules: Vec<HostFwdRule>,
}

impl Default for UsernetPolicy {
    fn default() -> Self {
        Self {
            gateway_ip: DEFAULT_GATEWAY_IP,
            dns_ip: DEFAULT_DNS_IP,
            guest_ip: DEFAULT_GUEST_IP,
            max_flows: DEFAULT_MAX_FLOWS,
            flow_idle_secs: DEFAULT_FLOW_IDLE_SECS,
            allow_outbound_internet: false,
            hostfwd_rules: Vec::new(),
        }
    }
}

impl UsernetPolicy {
    /// Creates a new default-deny policy with zero `hostfwd` rules.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a validated loopback `hostfwd` rule, rejecting duplicates
    /// on the same `(proto, host_port)` binding.
    pub fn add_hostfwd(&mut self, rule: HostFwdRule) -> Result<(), DropReason> {
        if ipv4_to_u32(rule.host_ip) != LOOPBACK_IPV4_U32
            || rule.host_port < MIN_HOSTFWD_PORT
            || rule.guest_port == 0
            || !is_valid_guest_unicast(rule.guest_ip, self.gateway_ip, self.dns_ip)
        {
            return Err(DropReason::InvalidRule);
        }
        if self
            .hostfwd_rules
            .iter()
            .any(|r| r.proto == rule.proto && r.host_port == rule.host_port)
        {
            return Err(DropReason::InvalidRule);
        }
        self.hostfwd_rules.push(rule);
        Ok(())
    }

    /// Returns the registered `hostfwd` rules.
    #[must_use]
    pub fn hostfwd_rules(&self) -> &[HostFwdRule] {
        &self.hostfwd_rules
    }

    /// Finds the explicit `hostfwd` rule matching an inbound host binding.
    #[must_use]
    pub fn find_hostfwd_for_host(
        &self,
        proto: Proto,
        host_ip: [u8; 4],
        host_port: u16,
    ) -> Option<HostFwdRule> {
        self.hostfwd_rules
            .iter()
            .copied()
            .find(|r| r.matches_host(proto, host_ip, host_port))
    }

    /// Finds an explicit `hostfwd` rule matching a guest source endpoint.
    #[must_use]
    pub fn find_hostfwd_for_guest(
        &self,
        proto: Proto,
        guest_ip: [u8; 4],
        guest_port: u16,
    ) -> Option<HostFwdRule> {
        self.hostfwd_rules
            .iter()
            .copied()
            .find(|r| r.matches_guest(proto, guest_ip, guest_port))
    }

    /// Returns `true` if outbound traffic to `dst_ip` is permitted by policy.
    #[must_use]
    pub const fn is_outbound_ip_allowed(&self, dst_ip: [u8; 4]) -> bool {
        if !self.allow_outbound_internet {
            return false;
        }
        !is_blocked_private_or_metadata_ip(dst_ip)
    }
}
