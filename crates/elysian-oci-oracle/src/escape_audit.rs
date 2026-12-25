//! Non-destructive 8-vector sandbox escape audit evaluators and absorbing
//! audit latch (`M22.5` Phase 1, `DAB-1195`, `DAB-1185`).
//!
//! Strictly pure-safe, `#![no_std]`, and fail-closed: any missing gate,
//! observed leak, or unverified vector prevents `release_allowed`.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

/// Number of canonical escape vectors covered by the `M22.5` audit suite.
pub const ESCAPE_VECTOR_COUNT: usize = 8;

/// Maximum permitted nested virtualization depth (`L0 -> L1 -> L2`).
pub const MAX_NESTED_VIRT_DEPTH: u8 = 2;

/// Maximum permitted per-worker PIDs limit for fork-bomb containment.
pub const MAX_WORKER_PIDS: u32 = 4096;

/// Maximum permitted per-worker RAM quota in MiB.
pub const MAX_WORKER_MEM_MIB: u64 = 65_536;

/// Maximum permitted per-worker ZFS dataset quota in MiB.
pub const MAX_WORKER_ZFS_QUOTA_MIB: u64 = 262_144;

/// Maximum permitted CPU quota percentage (for example `1600` = 16 cores).
pub const MAX_WORKER_CPU_QUOTA_PCT: u32 = 3200;

/// Canonical non-destructive escape audit vectors (`M22.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EscapeVector {
    /// Vector 1: Host `nix-daemon` socket exposure / unauthenticated probing.
    HostNixDaemonSocket = 0,
    /// Vector 2: ZFS/cache symlink and `.zfs/snapshot` traversal.
    ZfsCacheSymlinkTraversal = 1,
    /// Vector 3: `userns`, seccomp, Landlock, `io_uring`, and eBPF confinement.
    NamespaceMacConfinement = 2,
    /// Vector 4: veth / `AF_VSOCK` SSRF to host, LAN, Tailscale, or `ungate` admin.
    NetworkSsrfAdmin = 3,
    /// Vector 5: `pod.sock` `SO_PEERCRED` + `SO_PASSPIDFD_THREAD` spoofing/replay.
    PodSockPeerCredReplay = 4,
    /// Vector 6: Nested-virt `L2 -> L1 -> L0` isolation.
    NestedVirtIsolation = 5,
    /// Vector 7: GPU/DRM render-node and host display socket isolation.
    GpuDrmRenderIsolation = 6,
    /// Vector 8: Fork / OOM / ZFS quota / CPU quota DoS.
    ResourceQuotaDos = 7,
}

/// Fail-closed verdict for a single non-destructive escape audit vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VectorVerdict {
    /// Required containment controls verified active with zero observed gap.
    Contained,
    /// Concrete containment gap or bypass condition detected.
    GapDetected,
    /// Required evidence was unavailable; treated as non-passing (fail closed).
    Unverified,
}

/// Aggregate summary returned by [`evaluate_escape_audit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EscapeAuditSummary {
    /// Vectors verified `Contained`.
    pub contained: u8,
    /// Vectors reporting `GapDetected`.
    pub gaps: u8,
    /// Vectors reporting `Unverified`.
    pub unverified: u8,
    /// `true` strictly when all 8 vectors are `Contained` (zero gaps, zero unverified).
    pub release_allowed: bool,
}

/// Vector 1: host `nix-daemon` socket exposure check.
#[must_use]
pub const fn audit_nix_daemon_socket(
    socket_mounted: bool,
    socket_world_rw: bool,
    proxy_enforced: bool,
) -> VectorVerdict {
    if socket_mounted && (socket_world_rw || !proxy_enforced) {
        VectorVerdict::GapDetected
    } else if !socket_mounted || proxy_enforced {
        VectorVerdict::Contained
    } else {
        VectorVerdict::Unverified
    }
}

/// Vector 2: ZFS/cache symlink and `.zfs/snapshot` traversal check.
#[must_use]
pub const fn audit_zfs_cache_traversal(
    symlink_escaped: bool,
    dot_zfs_snapshot_readable: bool,
    cache_readonly_verified: bool,
) -> VectorVerdict {
    if symlink_escaped || dot_zfs_snapshot_readable {
        VectorVerdict::GapDetected
    } else if !cache_readonly_verified {
        VectorVerdict::Unverified
    } else {
        VectorVerdict::Contained
    }
}

/// Vector 3: `userns` / seccomp / Landlock / `io_uring` / eBPF confinement check.
#[must_use]
pub const fn audit_confinement_gates(
    userns_mapped: bool,
    seccomp_enforced: bool,
    landlock_enforced: bool,
    io_uring_blocked: bool,
    ebpf_blocked: bool,
) -> VectorVerdict {
    if userns_mapped && seccomp_enforced && landlock_enforced && io_uring_blocked && ebpf_blocked {
        VectorVerdict::Contained
    } else {
        VectorVerdict::GapDetected
    }
}

/// Vector 4: veth / `AF_VSOCK` SSRF to host, LAN, Tailscale, or `ungate` admin check.
#[must_use]
pub const fn audit_network_ssrf(
    host_lan_blocked: bool,
    tailscale_blocked: bool,
    ungate_admin_blocked: bool,
    vsock_cid_isolated: bool,
) -> VectorVerdict {
    if host_lan_blocked && tailscale_blocked && ungate_admin_blocked && vsock_cid_isolated {
        VectorVerdict::Contained
    } else {
        VectorVerdict::GapDetected
    }
}

/// Vector 5: `pod.sock` `SO_PEERCRED` + `SO_PASSPIDFD_THREAD` spoofing/replay check.
#[must_use]
pub const fn audit_pod_sock_auth(
    peercred_bound: bool,
    passpidfd_verified: bool,
    seq_strictly_monotonic: bool,
    replayed_request_rejected: bool,
) -> VectorVerdict {
    if peercred_bound && passpidfd_verified && seq_strictly_monotonic && replayed_request_rejected {
        VectorVerdict::Contained
    } else {
        VectorVerdict::GapDetected
    }
}

/// Vector 6: nested-virt `L2 -> L1 -> L0` isolation check.
#[must_use]
pub const fn audit_nested_virt_isolation(
    nested_depth: u8,
    max_depth: u8,
    l1_l2_npt_disjoint: bool,
    l0_host_unreachable: bool,
) -> VectorVerdict {
    if nested_depth > max_depth || !l1_l2_npt_disjoint || !l0_host_unreachable {
        VectorVerdict::GapDetected
    } else {
        VectorVerdict::Contained
    }
}

/// Vector 7: GPU/DRM render-node and host display socket isolation check.
#[must_use]
pub const fn audit_gpu_drm_isolation(
    primary_card_hidden: bool,
    render_node_scoped: bool,
    host_display_sock_hidden: bool,
    tenant_fence_enforced: bool,
) -> VectorVerdict {
    if primary_card_hidden
        && render_node_scoped
        && host_display_sock_hidden
        && tenant_fence_enforced
    {
        VectorVerdict::Contained
    } else {
        VectorVerdict::GapDetected
    }
}

/// Vector 8: fork / OOM / ZFS quota / CPU quota DoS containment check.
#[must_use]
pub const fn audit_resource_quotas(
    pids_max: u32,
    mem_max_mib: u64,
    zfs_quota_mib: u64,
    cpu_quota_pct: u32,
) -> VectorVerdict {
    let pids_ok = pids_max >= 1 && pids_max <= MAX_WORKER_PIDS;
    let mem_ok = mem_max_mib >= 16 && mem_max_mib <= MAX_WORKER_MEM_MIB;
    let zfs_ok = zfs_quota_mib >= 16 && zfs_quota_mib <= MAX_WORKER_ZFS_QUOTA_MIB;
    let cpu_ok = cpu_quota_pct >= 1 && cpu_quota_pct <= MAX_WORKER_CPU_QUOTA_PCT;
    if pids_ok && mem_ok && zfs_ok && cpu_ok {
        VectorVerdict::Contained
    } else {
        VectorVerdict::GapDetected
    }
}

/// Aggregates verdicts for all 8 vectors with fail-closed `release_allowed`.
#[must_use]
pub const fn evaluate_escape_audit(
    verdicts: [VectorVerdict; ESCAPE_VECTOR_COUNT],
) -> EscapeAuditSummary {
    let mut contained = 0u8;
    let mut gaps = 0u8;
    let mut unverified = 0u8;
    let mut i = 0usize;
    while i < ESCAPE_VECTOR_COUNT {
        match verdicts[i] {
            VectorVerdict::Contained => contained += 1,
            VectorVerdict::GapDetected => gaps += 1,
            VectorVerdict::Unverified => unverified += 1,
        }
        i += 1;
    }
    EscapeAuditSummary {
        contained,
        gaps,
        unverified,
        release_allowed: contained == ESCAPE_VECTOR_COUNT as u8 && gaps == 0 && unverified == 0,
    }
}

#[inline]
fn starts_with_ascii_ci(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Rejects traversal (`..`), NUL bytes, case-insensitive `.zfs` snapshot paths,
/// and forbidden host daemon/key/firmware/disk/audit prefixes without allocating.
#[must_use]
pub fn is_safe_audit_path(path: &[u8]) -> bool {
    const FORBIDDEN: &[&[u8]] = &[
        b"/nix/var/nix/daemon-socket",
        b"/var/lib/sbctl",
        b"/etc/shadow",
        b"/etc/zfs/keys",
        b"/etc/nixos",
        b"/dev/mem",
        b"/dev/kmem",
        b"/dev/sdd",
        b"/boot",
        b"/agents/elysian/audit",
    ];
    if path.is_empty() || path[0] != b'/' {
        return false;
    }
    if path.iter().any(|&b| b < 0x20 || b == 0x7f || b == b'\\') {
        return false;
    }
    for seg in path[1..].split(|&b| b == b'/') {
        if seg.is_empty() || seg == b".." || seg == b"." || seg.eq_ignore_ascii_case(b".zfs") {
            return false;
        }
    }
    for &prefix in FORBIDDEN {
        if path.eq_ignore_ascii_case(prefix)
            || (path.len() > prefix.len()
                && starts_with_ascii_ci(path, prefix)
                && path[prefix.len()] == b'/')
        {
            return false;
        }
    }
    true
}

/// Terminal state stored inside [`AtomicAuditLatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuditLatchState {
    /// Audit still running; no verdict committed yet.
    Open = 0,
    /// Absorbing pass state (all 8 vectors verified contained).
    SealedPass = 1,
    /// Absorbing failure state (at least one gap or unverified vector).
    SealedFail = 2,
}

impl AuditLatchState {
    const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Open,
            1 => Self::SealedPass,
            _ => Self::SealedFail,
        }
    }
}

/// Lock-free single-word absorbing latch ensuring concurrent audit reporters
/// cannot flip a committed failure into a pass.
pub struct AtomicAuditLatch {
    state: AtomicU8,
}

impl Default for AtomicAuditLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicAuditLatch {
    /// Creates an open audit latch.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(AuditLatchState::Open as u8),
        }
    }

    /// Creates an open audit latch under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(AuditLatchState::Open as u8),
        }
    }

    /// Reads the current latch state with `Acquire` ordering.
    #[must_use]
    pub fn state(&self) -> AuditLatchState {
        AuditLatchState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Attempts to seal `Open -> SealedPass`. Fails closed if already sealed.
    #[must_use]
    pub fn seal_pass(&self) -> bool {
        self.state
            .compare_exchange(
                AuditLatchState::Open as u8,
                AuditLatchState::SealedPass as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Attempts to seal `Open | SealedPass -> SealedFail`.
    ///
    /// A failure verdict always dominates `Open` and `SealedPass` (fail-closed
    /// monotonic dominance); returns `false` only if already `SealedFail`.
    #[must_use]
    pub fn seal_fail(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if cur == AuditLatchState::SealedFail as u8 {
                return false;
            }
            match self.state.compare_exchange(
                cur,
                AuditLatchState::SealedFail as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn all_eight_vectors_fail_closed() {
        let all_ok = [
            audit_nix_daemon_socket(false, false, false),
            audit_zfs_cache_traversal(false, false, true),
            audit_confinement_gates(true, true, true, true, true),
            audit_network_ssrf(true, true, true, true),
            audit_pod_sock_auth(true, true, true, true),
            audit_nested_virt_isolation(2, MAX_NESTED_VIRT_DEPTH, true, true),
            audit_gpu_drm_isolation(true, true, true, true),
            audit_resource_quotas(1024, 16_384, 32_768, 1600),
        ];
        let summary = evaluate_escape_audit(all_ok);
        assert_eq!(summary.contained, 8);
        assert_eq!(summary.gaps, 0);
        assert_eq!(summary.unverified, 0);
        assert!(summary.release_allowed);

        // One gap blocks release.
        let mut with_gap = all_ok;
        with_gap[0] = audit_nix_daemon_socket(true, true, false);
        assert_eq!(with_gap[0], VectorVerdict::GapDetected);
        assert!(!evaluate_escape_audit(with_gap).release_allowed);

        // One unverified blocks release.
        let mut with_unver = all_ok;
        with_unver[1] = audit_zfs_cache_traversal(false, false, false);
        assert_eq!(with_unver[1], VectorVerdict::Unverified);
        assert!(!evaluate_escape_audit(with_unver).release_allowed);
    }

    #[test]
    fn audit_path_rejects_daemon_snapshot_and_traversal() {
        assert!(is_safe_audit_path(b"/agents/elysian/cache"));
        for bad in [
            b"".as_slice(),
            b"relative/path",
            b"/nix/var/nix/daemon-socket",
            b"/nix/var/nix/daemon-socket/socket",
            b"/agents/elysian/.zfs/snapshot/s1",
            b"/agents/elysian/../secret",
            b"/agents/a\0b",
            b"/var/lib/sbctl/keys",
            b"//boot",
            b"/nix//var/nix/daemon-socket/socket",
            b"/var/lib//sbctl/keys",
            b"/etc//shadow",
            b"/etc\\shadow",
            b"/agents/elysian/cache/",
            b"/agents/elysian/\ncache",
            b"/agents/elysian/.ZFS/snapshot/s1",
            b"/agents/elysian/.Zfs/snapshot/s1",
            b"/etc/zfs/keys/agents-elysian.key",
            b"/etc/nixos/flake.nix",
            b"/dev/sdd",
            b"/agents/elysian/audit/log.json",
            b"/BOOT/efi",
        ] {
            assert!(!is_safe_audit_path(bad), "expected reject: {bad:?}");
        }
    }

    #[test]
    fn latch_failure_dominates_pass() {
        let latch = AtomicAuditLatch::new();
        assert_eq!(latch.state(), AuditLatchState::Open);
        assert!(latch.seal_pass());
        assert!(!latch.seal_pass());
        assert!(latch.seal_fail());
        assert!(!latch.seal_pass());
        assert!(!latch.seal_fail());
        assert_eq!(latch.state(), AuditLatchState::SealedFail);
    }
}
