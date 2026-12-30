//! OCI, Dockerfile, and Kubernetes pod-spec fail-closed security validator.

/// High-risk Linux capability bits denied to unprivileged containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CapBit {
    /// `CAP_SYS_ADMIN` (mount, namespace, bpf, keyring escalation).
    SysAdmin = 1 << 0,
    /// `CAP_SYS_PTRACE` (cross-process memory inspection/injection).
    SysPtrace = 1 << 1,
    /// `CAP_SYS_MODULE` (kernel module load).
    SysModule = 1 << 2,
    /// `CAP_BPF` (arbitrary kernel eBPF program load).
    Bpf = 1 << 3,
    /// `CAP_DAC_READ_SEARCH` (host filesystem traversal).
    DacReadSearch = 1 << 4,
    /// `CAP_SYS_RAWIO` (raw I/O port / `/dev/mem` access).
    SysRawIo = 1 << 5,
}

/// Bitmask of all forbidden capabilities for sandboxed workloads.
pub const FORBIDDEN_CAP_MASK: u32 = (CapBit::SysAdmin as u32)
    | (CapBit::SysPtrace as u32)
    | (CapBit::SysModule as u32)
    | (CapBit::Bpf as u32)
    | (CapBit::DacReadSearch as u32)
    | (CapBit::SysRawIo as u32);

/// Policy violations emitted by [`validate_pod_spec`] or [`validate_mount_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecViolation {
    /// Workload requested `privileged: true`.
    PrivilegedMode,
    /// Workload shared a host namespace (`hostNetwork`, `hostPID`, or `hostIPC`).
    HostNamespaceShared,
    /// Container ran as UID 0 without user-namespace remapping.
    UnmappedRootUid,
    /// Container requested one or more forbidden Linux capabilities.
    ForbiddenCapability,
    /// Root filesystem was writable or privilege escalation was permitted.
    MutableRootOrNewPrivs,
    /// Writable `hostPath` mount requested.
    WritableHostMount,
    /// Mount path was empty, relative, contained `..`, NUL, or hit a sensitive host prefix.
    UnsafeMountPath,
    /// `seccomp` or `Landlock` confinement was disabled.
    MissingMacConfinement,
}

/// Normalized OCI/K8s workload security specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PodSpecPolicy {
    /// Whether `privileged` mode is enabled.
    pub privileged: bool,
    /// Whether host network namespace is shared.
    pub host_network: bool,
    /// Whether host PID namespace is shared.
    pub host_pid: bool,
    /// Whether host IPC namespace is shared.
    pub host_ipc: bool,
    /// Container effective UID.
    pub run_as_uid: u32,
    /// Whether user-namespace UID/GID remapping is active.
    pub userns_mapped: bool,
    /// Requested Linux capability bitmask.
    pub cap_mask: u32,
    /// Whether `allowPrivilegeEscalation` is enabled.
    pub allow_priv_escalation: bool,
    /// Whether root filesystem is mounted read-only.
    pub read_only_rootfs: bool,
    /// Whether a `seccomp` profile is enforced.
    pub seccomp_enforced: bool,
    /// Whether a `Landlock` sandbox ruleset is enforced.
    pub landlock_enforced: bool,
}

/// Host bind-mount descriptor for validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostMount<'a> {
    /// Host source path bytes.
    pub host_path: &'a [u8],
    /// Whether the mount is writable inside the container.
    pub writable: bool,
}

/// Sensitive host path prefixes never permitted for container bind mounts.
const FORBIDDEN_HOST_PREFIXES: &[&[u8]] = &[
    b"/dev/mem",
    b"/dev/kmem",
    b"/proc/sysrq-trigger",
    b"/proc/kcore",
    b"/var/lib/sbctl",
    b"/etc/shadow",
    b"/boot",
];

/// Validates a normalized [`PodSpecPolicy`] fail-closed.
pub const fn validate_pod_spec(spec: PodSpecPolicy) -> Result<(), SpecViolation> {
    if spec.privileged {
        return Err(SpecViolation::PrivilegedMode);
    }
    if spec.host_network || spec.host_pid || spec.host_ipc {
        return Err(SpecViolation::HostNamespaceShared);
    }
    if spec.run_as_uid == 0 && !spec.userns_mapped {
        return Err(SpecViolation::UnmappedRootUid);
    }
    if (spec.cap_mask & FORBIDDEN_CAP_MASK) != 0 {
        return Err(SpecViolation::ForbiddenCapability);
    }
    if spec.allow_priv_escalation || !spec.read_only_rootfs {
        return Err(SpecViolation::MutableRootOrNewPrivs);
    }
    if !spec.seccomp_enforced || !spec.landlock_enforced {
        return Err(SpecViolation::MissingMacConfinement);
    }
    Ok(())
}

/// Validates a bind mount descriptor against writable host mounts, traversal,
/// NUL injection, and sensitive host prefixes.
pub fn validate_mount_path(mount: HostMount<'_>) -> Result<(), SpecViolation> {
    if mount.writable {
        return Err(SpecViolation::WritableHostMount);
    }
    let path = mount.host_path;
    if path.is_empty() || path[0] != b'/' || path.contains(&0) {
        return Err(SpecViolation::UnsafeMountPath);
    }
    for seg in path.split(|&b| b == b'/') {
        if seg == b".." || seg == b"." {
            return Err(SpecViolation::UnsafeMountPath);
        }
    }
    for &prefix in FORBIDDEN_HOST_PREFIXES {
        if path == prefix
            || (path.len() > prefix.len() && path.starts_with(prefix) && path[prefix.len()] == b'/')
        {
            return Err(SpecViolation::UnsafeMountPath);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hardened_spec() -> PodSpecPolicy {
        PodSpecPolicy {
            privileged: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            run_as_uid: 1000,
            userns_mapped: true,
            cap_mask: 0,
            allow_priv_escalation: false,
            read_only_rootfs: true,
            seccomp_enforced: true,
            landlock_enforced: true,
        }
    }

    #[test]
    fn pod_spec_accepts_hardened_and_rejects_escalations() {
        assert_eq!(validate_pod_spec(hardened_spec()), Ok(()));

        let mut priv_spec = hardened_spec();
        priv_spec.privileged = true;
        assert_eq!(
            validate_pod_spec(priv_spec),
            Err(SpecViolation::PrivilegedMode)
        );

        let mut host_net = hardened_spec();
        host_net.host_network = true;
        assert_eq!(
            validate_pod_spec(host_net),
            Err(SpecViolation::HostNamespaceShared)
        );

        let mut root_unmapped = hardened_spec();
        root_unmapped.run_as_uid = 0;
        root_unmapped.userns_mapped = false;
        assert_eq!(
            validate_pod_spec(root_unmapped),
            Err(SpecViolation::UnmappedRootUid)
        );

        let mut cap = hardened_spec();
        cap.cap_mask = CapBit::SysAdmin as u32;
        assert_eq!(
            validate_pod_spec(cap),
            Err(SpecViolation::ForbiddenCapability)
        );

        let mut no_mac = hardened_spec();
        no_mac.landlock_enforced = false;
        assert_eq!(
            validate_pod_spec(no_mac),
            Err(SpecViolation::MissingMacConfinement)
        );
    }

    #[test]
    fn mount_path_blocks_writable_traversal_and_sensitive_prefixes() {
        assert_eq!(
            validate_mount_path(HostMount {
                host_path: b"/nix/store/demo/lib",
                writable: false,
            }),
            Ok(())
        );
        assert_eq!(
            validate_mount_path(HostMount {
                host_path: b"/var/lib/sbctl/keys",
                writable: false,
            }),
            Err(SpecViolation::UnsafeMountPath)
        );
        assert_eq!(
            validate_mount_path(HostMount {
                host_path: b"/tmp/../etc/shadow",
                writable: false,
            }),
            Err(SpecViolation::UnsafeMountPath)
        );
        assert_eq!(
            validate_mount_path(HostMount {
                host_path: b"/data",
                writable: true,
            }),
            Err(SpecViolation::WritableHostMount)
        );
    }
}
