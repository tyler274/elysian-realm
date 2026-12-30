//! Fail-closed policy and path validation for the L1 Elysian sub-host VM
//! (`DAB-1475`, `M28.1`).
//!
//! Composes with [`elysian_nested_virt_oracle`] for `L0 -> L1 -> L2` capability
//! intersection and guest security posture validation.

use elysian_nested_virt_oracle::{
    GuestAuditVerdict, GuestProfile, NestedCaps, OracleError, negotiate_l2_caps,
    validate_guest_profile,
};

/// Default parent ZFS dataset on the `agents` pool holding L1 VM datasets.
pub const DEFAULT_DATASET_ROOT: &str = "agents/elysian/vms";

/// Default golden base ZFS dataset cloned for L1 sub-host VMs.
pub const DEFAULT_BASE_DATASET: &str = "agents/elysian/vms/base";

/// Default snapshot name on [`DEFAULT_BASE_DATASET`].
pub const DEFAULT_BASE_SNAPSHOT: &str = "golden";

/// Default active ZFS CoW clone dataset for the primary L1 sub-host VM.
pub const DEFAULT_ACTIVE_DATASET: &str = "agents/elysian/vms/subhost-l1";

/// Default host mount path for the L1 sub-host VM backing directory.
pub const DEFAULT_VM_DIR: &str = "/agents/elysian/vms/subhost-l1";

/// Default per-VM `TMPDIR` strictly inside `/agents/`.
pub const DEFAULT_TMP_DIR: &str = "/agents/elysian/vms/subhost-l1/.tmp";

/// Default runtime directory holding QMP and `swtpm` Unix sockets.
pub const DEFAULT_RUNTIME_DIR: &str = "/run/elysian-subhost";

/// Minimum RAM allocation allowed for an L1 sub-host VM (MiB).
pub const MIN_MEMORY_MIB: u64 = 4096;

/// Minimum vCPU count allowed for an L1 sub-host VM.
pub const MIN_VCPUS: u16 = 2;

/// Minimum `vhost-vsock` guest CID (0..=2 are reserved by hypervisor/host).
pub const MIN_VSOCK_CID: u32 = 3;

/// Fail-closed error returned by `elysian-subhost-ctl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubhostError {
    /// Path or dataset string is empty or contains ASCII control characters.
    InvalidChars,
    /// Path or dataset contains traversal (`..`), backslash, or `.zfs`.
    ForbiddenSegment,
    /// ZFS dataset is outside the allowed `agents/` pool prefix or targets `rpool`.
    DatasetOutsideAgentsPool,
    /// Child dataset is not strictly nested under `dataset_root`.
    DatasetNotUnderRoot,
    /// Operation attempted to mutate or target the protected base dataset.
    ProtectedBaseDataset,
    /// Snapshot name contains disallowed characters.
    InvalidSnapshotName,
    /// VM backing or temp path is outside `/agents/` or targets `/tmp` / `/var/tmp`.
    PathOutsideAgentsMount,
    /// QMP or runtime socket path is outside `/run/`.
    SocketOutsideRunDir,
    /// `kvm_amd.nested` sysfs parameter is absent or disabled.
    NestedVirtDisabled,
    /// Guest RAM allocation is below [`MIN_MEMORY_MIB`] or exceeds host quota.
    InvalidMemoryQuota,
    /// Guest vCPU count is below [`MIN_VCPUS`] or exceeds host quota.
    InvalidVcpuQuota,
    /// `vhost-vsock` CID is in the reserved range (`0..=2`).
    InvalidVsockCid,
    /// Secure Boot requires attached TPM 2.0 (`swtpm`).
    Tpm2RequiredForSecureBoot,
    /// Nested virtualization oracle rejected the capability or guest profile.
    Oracle(OracleError),
    /// Requested lifecycle transition is illegal from the current state.
    InvalidTransition,
    /// Supplied epoch does not match the current atomic latch generation.
    EpochMismatch,
    /// QMP response payload could not be parsed as valid status JSON.
    MalformedQmpResponse,
    /// QMP command or response exceeds fixed-size buffer limits.
    BufferTooSmall,
}

impl From<OracleError> for SubhostError {
    fn from(value: OracleError) -> Self {
        Self::Oracle(value)
    }
}

/// Configuration descriptor for an L1 Elysian sub-host VM instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubhostConfig<'a> {
    /// Parent ZFS dataset under `agents/`.
    pub dataset_root: &'a str,
    /// Protected golden base ZFS dataset under `dataset_root`.
    pub base_dataset: &'a str,
    /// Snapshot name on `base_dataset`.
    pub base_snapshot: &'a str,
    /// Active writable ZFS CoW clone dataset under `dataset_root`.
    pub active_dataset: &'a str,
    /// Host mount directory for `active_dataset` under `/agents/`.
    pub vm_dir: &'a str,
    /// Per-VM `TMPDIR` under `/agents/`.
    pub tmp_dir: &'a str,
    /// Runtime socket directory under `/run/`.
    pub runtime_dir: &'a str,
    /// Guest memory allocation in MiB.
    pub memory_mib: u64,
    /// Guest vCPU count.
    pub vcpus: u16,
    /// `vhost-vsock` guest CID (`>= 3`).
    pub vsock_cid: u32,
    /// Whether Secure Boot firmware enforcement is enabled.
    pub secure_boot: bool,
    /// Whether an emulated TPM 2.0 (`swtpm`) device is attached.
    pub tpm2_attached: bool,
    /// `L0` host nested virtualization capabilities.
    pub l0_caps: NestedCaps,
    /// `L1` sub-host hypervisor nested virtualization capabilities.
    pub l1_caps: NestedCaps,
    /// Target nesting depth (`1` or `2`).
    pub target_depth: u8,
    /// Guest profile audited against effective nested capabilities.
    pub guest_profile: GuestProfile,
    /// Host maximum vCPU quota for validation.
    pub max_host_vcpus: u16,
    /// Host maximum RAM quota (MiB) for validation.
    pub max_host_ram_mib: u64,
}

/// Validated plan produced by [`validate_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedSubhostPlan {
    /// Monotonically intersected `L0 & L1` nested virtualization capabilities.
    pub effective_caps: NestedCaps,
    /// Audit verdict returned by `elysian-nested-virt-oracle`.
    pub guest_verdict: GuestAuditVerdict,
    /// Validated `vhost-vsock` guest CID.
    pub vsock_cid: u32,
}

/// Returns `true` if `bytes` contains ASCII control bytes (`< 0x20` or `0x7F`).
#[inline]
#[must_use]
pub(crate) fn has_control_bytes(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 || b == 0x7F {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` if `s` contains ASCII control bytes (`< 0x20` or `0x7F`).
#[inline]
#[must_use]
pub fn has_control_chars(s: &str) -> bool {
    has_control_bytes(s.as_bytes())
}

/// Returns `true` if `bytes` contains `\\`, a `.` or `..` segment, or a
/// case-insensitive `.zfs` segment.
#[must_use]
pub(crate) fn has_forbidden_bytes(bytes: &[u8]) -> bool {
    let mut start = 0usize;
    let mut i = 0usize;
    while i <= bytes.len() {
        if i < bytes.len() && bytes[i] == b'\\' {
            return true;
        }
        if i == bytes.len() || bytes[i] == b'/' {
            let seg = &bytes[start..i];
            if seg == b"."
                || seg == b".."
                || (seg.len() == 4
                    && seg[0] == b'.'
                    && seg[1].eq_ignore_ascii_case(&b'z')
                    && seg[2].eq_ignore_ascii_case(&b'f')
                    && seg[3].eq_ignore_ascii_case(&b's'))
            {
                return true;
            }
            start = i + 1;
        }
        i += 1;
    }
    false
}

/// Returns `true` if `s` contains `\\`, a `.` or `..` segment, or a
/// case-insensitive `.zfs` segment.
#[inline]
#[must_use]
pub fn has_forbidden_segment(s: &str) -> bool {
    has_forbidden_bytes(s.as_bytes())
}

/// Returns `true` if `bytes` contains two consecutive `/` bytes.
#[inline]
#[must_use]
pub(crate) fn has_double_slash(bytes: &[u8]) -> bool {
    let mut i = 1usize;
    while i < bytes.len() {
        if bytes[i - 1] == b'/' && bytes[i] == b'/' {
            return true;
        }
        i += 1;
    }
    false
}

/// Validates that `dataset` is safe and resides strictly under `agents/`
/// (never `rpool/` or bare `agents`).
pub fn validate_dataset_path(dataset: &str) -> Result<(), SubhostError> {
    if dataset.is_empty() || has_control_chars(dataset) {
        return Err(SubhostError::InvalidChars);
    }
    if has_forbidden_segment(dataset) {
        return Err(SubhostError::ForbiddenSegment);
    }
    if dataset.starts_with('/') || dataset.ends_with('/') || has_double_slash(dataset.as_bytes()) {
        return Err(SubhostError::DatasetOutsideAgentsPool);
    }
    if dataset.starts_with("rpool") || !dataset.starts_with("agents/") {
        return Err(SubhostError::DatasetOutsideAgentsPool);
    }
    if !dataset
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        return Err(SubhostError::InvalidChars);
    }
    Ok(())
}

/// Validates that `child` is strictly nested under `root/`.
pub fn validate_child_dataset(root: &str, child: &str) -> Result<(), SubhostError> {
    validate_dataset_path(root)?;
    validate_dataset_path(child)?;
    let Some(rest) = child.strip_prefix(root) else {
        return Err(SubhostError::DatasetNotUnderRoot);
    };
    if !rest.starts_with('/') || rest.len() < 2 {
        return Err(SubhostError::DatasetNotUnderRoot);
    }
    Ok(())
}

/// Validates that `path` is an absolute path strictly under `/agents/`
/// (rejecting `/tmp`, `/var/tmp`, `rpool`, traversal, and `.zfs`).
pub fn validate_vm_abs_path(path: &str) -> Result<(), SubhostError> {
    if path.is_empty() || has_control_chars(path) {
        return Err(SubhostError::InvalidChars);
    }
    if has_forbidden_segment(path) {
        return Err(SubhostError::ForbiddenSegment);
    }
    if path.starts_with("/tmp")
        || path.starts_with("/var/tmp")
        || path.starts_with("/rpool")
        || !path.starts_with("/agents/")
        || path.ends_with('/')
        || has_double_slash(path.as_bytes())
        || path.len() <= "/agents/".len()
    {
        return Err(SubhostError::PathOutsideAgentsMount);
    }
    Ok(())
}

/// Parses `/sys/module/kvm_amd/parameters/nested` contents (`"1"`, `"Y"`, `"y"`).
pub fn parse_nested_virt_param(raw: &str) -> Result<bool, SubhostError> {
    match raw.trim() {
        "1" | "Y" | "y" => Ok(true),
        "0" | "N" | "n" | "" => Err(SubhostError::NestedVirtDisabled),
        _ => Err(SubhostError::NestedVirtDisabled),
    }
}

/// Validates a full [`SubhostConfig`] fail-closed, composing with
/// [`negotiate_l2_caps`] and [`validate_guest_profile`] from
/// `elysian-nested-virt-oracle`.
pub fn validate_config(cfg: &SubhostConfig<'_>) -> Result<ValidatedSubhostPlan, SubhostError> {
    validate_child_dataset(cfg.dataset_root, cfg.base_dataset)?;
    validate_child_dataset(cfg.dataset_root, cfg.active_dataset)?;
    if cfg.active_dataset == cfg.base_dataset {
        return Err(SubhostError::ProtectedBaseDataset);
    }
    crate::zfs_cow::validate_snapshot_name(cfg.base_snapshot)?;
    validate_vm_abs_path(cfg.vm_dir)?;
    validate_vm_abs_path(cfg.tmp_dir)?;
    crate::qmp::validate_qmp_runtime_dir(cfg.runtime_dir)?;

    if cfg.memory_mib < MIN_MEMORY_MIB || cfg.memory_mib > cfg.max_host_ram_mib {
        return Err(SubhostError::InvalidMemoryQuota);
    }
    if cfg.vcpus < MIN_VCPUS || cfg.vcpus > cfg.max_host_vcpus {
        return Err(SubhostError::InvalidVcpuQuota);
    }
    if cfg.vsock_cid < MIN_VSOCK_CID {
        return Err(SubhostError::InvalidVsockCid);
    }
    if cfg.secure_boot && !cfg.tpm2_attached {
        return Err(SubhostError::Tpm2RequiredForSecureBoot);
    }

    let effective_caps = negotiate_l2_caps(cfg.l0_caps, cfg.l1_caps, cfg.target_depth)?;
    let guest_verdict = validate_guest_profile(
        cfg.guest_profile,
        effective_caps,
        cfg.max_host_vcpus,
        cfg.max_host_ram_mib,
    )?;

    Ok(ValidatedSubhostPlan {
        effective_caps,
        guest_verdict,
        vsock_cid: cfg.vsock_cid,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use elysian_nested_virt_oracle::{GuestOsKind, HypervisorBackend};

    fn sample_caps() -> NestedCaps {
        NestedCaps {
            backend: HypervisorBackend::AmdSvm,
            nested_paging: true,
            iommu_passthrough: true,
            virtual_irq_accel: true,
            tso_mode: false,
            cet_shadow_stack_virt: true,
            confidential_vm: true,
            max_depth: 2,
        }
    }

    fn sample_config<'a>() -> SubhostConfig<'a> {
        let caps = sample_caps();
        SubhostConfig {
            dataset_root: DEFAULT_DATASET_ROOT,
            base_dataset: DEFAULT_BASE_DATASET,
            base_snapshot: DEFAULT_BASE_SNAPSHOT,
            active_dataset: DEFAULT_ACTIVE_DATASET,
            vm_dir: DEFAULT_VM_DIR,
            tmp_dir: DEFAULT_TMP_DIR,
            runtime_dir: DEFAULT_RUNTIME_DIR,
            memory_mib: 16384,
            vcpus: 8,
            vsock_cid: 3,
            secure_boot: true,
            tpm2_attached: true,
            l0_caps: caps,
            l1_caps: caps,
            target_depth: 2,
            guest_profile: GuestProfile {
                os: GuestOsKind::Elysia,
                backend: HypervisorBackend::AmdSvm,
                vcpus: 4,
                ram_mib: 8192,
                require_nested_paging: true,
                require_confidential_vm: false,
                require_cet_shadow_stack: false,
                secure_boot_enforcing: true,
                tpm2_attached: true,
                target_depth: 2,
            },
            max_host_vcpus: 32,
            max_host_ram_mib: 65536,
        }
    }

    #[test]
    fn valid_config_composes_with_oracle() {
        let plan = validate_config(&sample_config()).unwrap();
        assert_eq!(plan.effective_caps.backend, HypervisorBackend::AmdSvm);
        assert_eq!(plan.effective_caps.max_depth, 2);
        assert_eq!(plan.vsock_cid, 3);
    }

    #[test]
    fn rejects_rpool_tmp_traversal_and_weak_posture() {
        let mut cfg = sample_config();
        cfg.dataset_root = "rpool/vms";
        assert_eq!(
            validate_config(&cfg),
            Err(SubhostError::DatasetOutsideAgentsPool)
        );

        cfg = sample_config();
        cfg.active_dataset = DEFAULT_BASE_DATASET;
        assert_eq!(
            validate_config(&cfg),
            Err(SubhostError::ProtectedBaseDataset)
        );

        cfg = sample_config();
        cfg.tmp_dir = "/tmp/subhost";
        assert_eq!(
            validate_config(&cfg),
            Err(SubhostError::PathOutsideAgentsMount)
        );

        cfg = sample_config();
        cfg.vm_dir = "/agents/elysian/vms/../escape";
        assert_eq!(validate_config(&cfg), Err(SubhostError::ForbiddenSegment));

        cfg = sample_config();
        cfg.vm_dir = "/agents/elysian/vms/.zfs/snapshot/a";
        assert_eq!(validate_config(&cfg), Err(SubhostError::ForbiddenSegment));

        cfg = sample_config();
        cfg.vm_dir = "/agents/elysian/vms/./subhost-l1";
        assert_eq!(validate_config(&cfg), Err(SubhostError::ForbiddenSegment));

        cfg = sample_config();
        cfg.vm_dir = "/agents/elysian/vms/subhost-l1/";
        assert_eq!(
            validate_config(&cfg),
            Err(SubhostError::PathOutsideAgentsMount)
        );

        cfg = sample_config();
        cfg.vm_dir = "/agents/elysian/vms/subhost-l1\n";
        assert_eq!(validate_config(&cfg), Err(SubhostError::InvalidChars));

        cfg = sample_config();
        cfg.tpm2_attached = false;
        assert_eq!(
            validate_config(&cfg),
            Err(SubhostError::Tpm2RequiredForSecureBoot)
        );

        cfg = sample_config();
        cfg.vsock_cid = 2;
        assert_eq!(validate_config(&cfg), Err(SubhostError::InvalidVsockCid));

        assert_eq!(parse_nested_virt_param("1\n"), Ok(true));
        assert_eq!(parse_nested_virt_param("Y"), Ok(true));
        assert_eq!(
            parse_nested_virt_param("0"),
            Err(SubhostError::NestedVirtDisabled)
        );
        assert_eq!(
            parse_nested_virt_param("N\n"),
            Err(SubhostError::NestedVirtDisabled)
        );
    }
}
