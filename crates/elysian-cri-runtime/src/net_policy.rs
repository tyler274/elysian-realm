//! Rootless network-namespace and port-forward policy validator blocking
//! `host_network`, `privileged`, missing namespace isolation, privileged host
//! ports, and SSRF loopback/metadata/Tailscale bind targets.

use crate::CriError;

/// Minimum unprivileged TCP/UDP port number.
pub const MIN_UNPRIVILEGED_PORT: u16 = 1024;

/// Host bind address class for rootless port forwarding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostBindAddr {
    /// IPv4 address octets.
    V4([u8; 4]),
    /// IPv6 loopback (`::1`).
    V6Loopback,
}

/// Returns `true` iff `addr` targets a forbidden SSRF/host-control range:
/// `0.0.0.0`, `127.0.0.0/8`, `169.254.0.0/16`, `100.64.0.0/10`, or `::1`.
#[must_use]
pub const fn is_ssrf_forbidden_addr(addr: HostBindAddr) -> bool {
    match addr {
        HostBindAddr::V6Loopback => true,
        HostBindAddr::V4(o) => {
            if o[0] == 0 && o[1] == 0 && o[2] == 0 && o[3] == 0 {
                return true;
            }
            if o[0] == 127 {
                return true;
            }
            if o[0] == 169 && o[1] == 254 {
                return true;
            }
            if o[0] == 100 && o[1] >= 64 && o[1] <= 127 {
                return true;
            }
            false
        }
    }
}

/// Single rootless port-forward rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortForwardRule {
    /// Bound host address (must not target SSRF/loopback/metadata/Tailscale ranges).
    pub host_addr: HostBindAddr,
    /// Exposed host port (`>= 1024`).
    pub host_port: u16,
    /// Target container port (`>= 1`).
    pub container_port: u16,
}

/// Rootless container network-namespace security configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootlessNetConfig<'a> {
    /// Sharing the host network namespace is strictly forbidden.
    pub host_network: bool,
    /// Running privileged is strictly forbidden.
    pub privileged: bool,
    /// Must reside in a dedicated network namespace.
    pub netns_isolated: bool,
    /// Must reside in a dedicated user namespace.
    pub userns_isolated: bool,
    /// Port-forward rules to validate.
    pub port_forwards: &'a [PortForwardRule],
}

/// Validates a rootless netns configuration fail-closed.
pub fn validate_rootless_net_config(cfg: &RootlessNetConfig<'_>) -> Result<(), CriError> {
    if cfg.host_network || cfg.privileged || !cfg.netns_isolated || !cfg.userns_isolated {
        return Err(CriError::NetPolicyDenied);
    }
    let mut i = 0;
    while i < cfg.port_forwards.len() {
        let rule = cfg.port_forwards[i];
        if rule.host_port < MIN_UNPRIVILEGED_PORT || rule.container_port == 0 {
            return Err(CriError::NetPolicyDenied);
        }
        if is_ssrf_forbidden_addr(rule.host_addr) {
            return Err(CriError::NetPolicyDenied);
        }
        let mut j = i + 1;
        while j < cfg.port_forwards.len() {
            if cfg.port_forwards[j].host_port == rule.host_port {
                return Err(CriError::NetPolicyDenied);
            }
            j += 1;
        }
        i += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_host_net_privileged_ssrf_and_low_ports() {
        let ok_rules = [PortForwardRule {
            host_addr: HostBindAddr::V4([10, 88, 0, 1]),
            host_port: 8080,
            container_port: 80,
        }];
        let base = RootlessNetConfig {
            host_network: false,
            privileged: false,
            netns_isolated: true,
            userns_isolated: true,
            port_forwards: &ok_rules,
        };
        assert!(validate_rootless_net_config(&base).is_ok());

        for bad_cfg in [
            RootlessNetConfig {
                host_network: true,
                ..base
            },
            RootlessNetConfig {
                privileged: true,
                ..base
            },
            RootlessNetConfig {
                netns_isolated: false,
                ..base
            },
            RootlessNetConfig {
                userns_isolated: false,
                ..base
            },
        ] {
            assert_eq!(
                validate_rootless_net_config(&bad_cfg),
                Err(CriError::NetPolicyDenied)
            );
        }

        for bad_addr in [
            HostBindAddr::V4([0, 0, 0, 0]),
            HostBindAddr::V4([127, 0, 0, 1]),
            HostBindAddr::V4([169, 254, 169, 254]),
            HostBindAddr::V4([100, 64, 0, 1]),
            HostBindAddr::V4([100, 127, 255, 254]),
            HostBindAddr::V6Loopback,
        ] {
            let r = [PortForwardRule {
                host_addr: bad_addr,
                host_port: 8080,
                container_port: 80,
            }];
            assert_eq!(
                validate_rootless_net_config(&RootlessNetConfig {
                    port_forwards: &r,
                    ..base
                }),
                Err(CriError::NetPolicyDenied)
            );
        }

        let low = [PortForwardRule {
            host_addr: HostBindAddr::V4([10, 88, 0, 1]),
            host_port: 443,
            container_port: 443,
        }];
        assert_eq!(
            validate_rootless_net_config(&RootlessNetConfig {
                port_forwards: &low,
                ..base
            }),
            Err(CriError::NetPolicyDenied)
        );
    }
}
