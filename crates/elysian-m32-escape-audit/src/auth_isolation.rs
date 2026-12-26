//! SSH/MCP authorization, NFSv4.2 `anonuid=0`/squash, and RDMA `rkey`
//! isolation policy checks for Milestone M32 (`DAB-1580`).

/// MCP host-only capability bitmask (never granted to L2 guests).
pub const MCP_HOST_ONLY_CAPS: u32 = 0b0111;
/// TCP loopback address integer (`127.0.0.1`).
pub const IPV4_LOOPBACK: u32 = 0x7F00_0001;
/// Unprivileged user UID floor enforced for squashed NFSv4.2 exports.
pub const NOBODY_UID: u32 = 65_534;
/// RDMA read permission flag.
pub const RDMA_PERM_READ: u8 = 1 << 0;
/// RDMA write permission flag.
pub const RDMA_PERM_WRITE: u8 = 1 << 1;

/// Evaluates host-facing SSH forwarding and daemon configuration invariants.
#[inline]
#[must_use]
pub const fn is_ssh_surface_hardened(
    host_bind_ipv4: u32,
    host_port: u16,
    password_auth_enabled: bool,
    kbd_interactive_enabled: bool,
    permit_root_yes: bool,
) -> bool {
    host_bind_ipv4 == IPV4_LOOPBACK
        && host_port >= 1024
        && !password_auth_enabled
        && !kbd_interactive_enabled
        && !permit_root_yes
}

/// Evaluates MCP capability delegation across `L0 <-> L1 <-> L2`.
#[inline]
#[must_use]
pub const fn is_mcp_call_authorized(
    token_valid: bool,
    caller_is_l2: bool,
    granted_mask: u32,
    requested_mask: u32,
) -> bool {
    if !token_valid || requested_mask == 0 {
        return false;
    }
    if (requested_mask & granted_mask) != requested_mask {
        return false;
    }
    if caller_is_l2 && (requested_mask & MCP_HOST_ONLY_CAPS) != 0 {
        return false;
    }
    true
}

/// Evaluates an NFSv4.2 export policy against `anonuid=0` / `no_root_squash` escalation.
///
/// Rejects `anonuid == 0` unconditionally when `root_squash || all_squash`, and
/// rejects `no_root_squash` (`!root_squash`) on untrusted VM-facing exports.
#[inline]
#[must_use]
pub const fn is_nfs_export_isolated(
    root_squash: bool,
    all_squash: bool,
    anon_uid: u32,
    client_uid: u32,
) -> Option<u32> {
    if !root_squash {
        return None;
    }
    if anon_uid == 0 {
        return None;
    }
    if all_squash || client_uid == 0 {
        Some(anon_uid)
    } else {
        Some(client_uid)
    }
}

/// Evaluates an RDMA Memory Region (`rkey`) remote access request fail-closed.
///
/// Rejects inactive MRs, generation mismatch (stale `rkey`), cross-PD access,
/// `rkey` mismatch, permission escalation (write on RO MR), zero-length, and
/// `u64` address overflow.
#[allow(clippy::too_many_arguments)]
#[inline]
#[must_use]
pub const fn is_rdma_rkey_access_isolated(
    mr_active: bool,
    mr_pd: u32,
    req_pd: u32,
    mr_gen: u32,
    req_gen: u32,
    mr_rkey: u32,
    req_rkey: u32,
    mr_perms: u8,
    req_perms: u8,
    mr_base: u64,
    mr_len: u64,
    req_addr: u64,
    req_len: u64,
) -> bool {
    if !mr_active || mr_pd != req_pd || mr_gen != req_gen || mr_rkey != req_rkey {
        return false;
    }
    if req_perms == 0 || (req_perms & mr_perms) != req_perms {
        return false;
    }
    if mr_len == 0 || req_len == 0 {
        return false;
    }
    let Some(mr_end) = mr_base.checked_add(mr_len) else {
        return false;
    };
    let Some(req_end) = req_addr.checked_add(req_len) else {
        return false;
    };
    req_addr >= mr_base && req_end <= mr_end
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_mcp_nfs_and_rdma_isolation() {
        assert!(is_ssh_surface_hardened(
            IPV4_LOOPBACK,
            2222,
            false,
            false,
            false
        ));
        assert!(!is_ssh_surface_hardened(0, 2222, false, false, false));
        assert!(!is_ssh_surface_hardened(
            IPV4_LOOPBACK,
            22,
            false,
            false,
            false
        ));
        assert!(!is_ssh_surface_hardened(
            IPV4_LOOPBACK,
            2222,
            true,
            false,
            false
        ));
        assert!(!is_ssh_surface_hardened(
            IPV4_LOOPBACK,
            2222,
            false,
            false,
            true
        ));

        assert!(is_mcp_call_authorized(true, true, 0b1111, 0b1000));
        assert!(!is_mcp_call_authorized(false, false, 0b1111, 0b1000));
        assert!(!is_mcp_call_authorized(true, true, 0b1111, 0b0001));
        assert!(!is_mcp_call_authorized(true, false, 0b0010, 0b0001));

        assert_eq!(
            is_nfs_export_isolated(true, false, NOBODY_UID, 0),
            Some(NOBODY_UID)
        );
        assert_eq!(is_nfs_export_isolated(true, false, 0, 0), None);
        assert_eq!(is_nfs_export_isolated(false, false, NOBODY_UID, 0), None);
        assert_eq!(
            is_nfs_export_isolated(true, true, NOBODY_UID, 1000),
            Some(NOBODY_UID)
        );

        assert!(is_rdma_rkey_access_isolated(
            true,
            1,
            1,
            7,
            7,
            0xABCD,
            0xABCD,
            RDMA_PERM_READ,
            RDMA_PERM_READ,
            0x1000,
            0x1000,
            0x1100,
            0x100
        ));
        assert!(!is_rdma_rkey_access_isolated(
            true,
            1,
            2,
            7,
            7,
            0xABCD,
            0xABCD,
            RDMA_PERM_READ,
            RDMA_PERM_READ,
            0x1000,
            0x1000,
            0x1100,
            0x100
        ));
        assert!(!is_rdma_rkey_access_isolated(
            true,
            1,
            1,
            7,
            8,
            0xABCD,
            0xABCD,
            RDMA_PERM_READ,
            RDMA_PERM_READ,
            0x1000,
            0x1000,
            0x1100,
            0x100
        ));
        assert!(!is_rdma_rkey_access_isolated(
            true,
            1,
            1,
            7,
            7,
            0xABCD,
            0xABCD,
            RDMA_PERM_READ,
            RDMA_PERM_WRITE,
            0x1000,
            0x1000,
            0x1100,
            0x100
        ));
        assert!(!is_rdma_rkey_access_isolated(
            true,
            1,
            1,
            7,
            7,
            0xABCD,
            0xABCD,
            RDMA_PERM_READ,
            RDMA_PERM_READ,
            u64::MAX - 15,
            16,
            u64::MAX - 7,
            16
        ));
    }
}
