//! Declarative `agents/elysian/*` dataset hierarchy, shared cache layout,
//! drop-only bundle spool invariants (`0o1733`), pool quotas, and Zed
//! Remote-SSH / `AF_VSOCK` config generation.

use crate::SandboxError;
use crate::validate::{
    AGENTS_ROOT_DATASET, validate_dataset_name, validate_profile_name, validate_worker_id,
};

/// Required mode for the drop-only bundle spool (sticky + write/search, zero read/list).
pub const DROP_ONLY_SPOOL_MODE: u16 = 0o1733;
/// Minimum allowed `AF_VSOCK` CID for agent sandboxes (0=hypervisor, 1=local, 2=host).
pub const MIN_AGENT_VSOCK_CID: u32 = 100;
/// Maximum allowed concurrent workers in a single agent sandbox pool.
pub const MAX_POOL_WORKERS: u32 = 64;
/// Maximum per-worker ZFS `refquota` in GiB.
pub const MAX_REFQUOTA_GIB: u32 = 2048;

/// Monotonic containment tier for an agent sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ContainmentTier {
    /// Tier 0/1 namespace, seccomp, and Landlock isolation (`elysian-ns`).
    Ns = 0,
    /// Tier 2 microVM containment (`elysian-microvm`).
    MicroVm = 1,
    /// Tier 3 VTL1/nested-isolated containment (`elysian-vtl1`).
    Vtl1 = 2,
}

impl ContainmentTier {
    /// Parses a CLI tier string (`ns`, `microvm`, or `vtl1`).
    pub fn parse(raw: &str) -> Result<Self, SandboxError> {
        match raw {
            "ns" => Ok(Self::Ns),
            "microvm" => Ok(Self::MicroVm),
            "vtl1" => Ok(Self::Vtl1),
            _ => Err(SandboxError::InvalidTier),
        }
    }

    /// Returns the canonical wire/CLI label for this tier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ns => "ns",
            Self::MicroVm => "microvm",
            Self::Vtl1 => "vtl1",
        }
    }

    /// Decodes a 2-bit tier tag safely.
    pub const fn from_u8(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Ns),
            1 => Some(Self::MicroVm),
            2 => Some(Self::Vtl1),
            _ => None,
        }
    }

    /// Returns `true` iff transitioning `self -> target` does not downgrade containment.
    #[must_use]
    pub const fn can_transition_to(self, target: Self) -> bool {
        (target as u8) >= (self as u8)
    }

    /// Fails closed with [`SandboxError::TierDowngradeForbidden`] on any downgrade.
    pub const fn enforce_no_downgrade(self, target: Self) -> Result<Self, SandboxError> {
        if self.can_transition_to(target) {
            Ok(target)
        } else {
            Err(SandboxError::TierDowngradeForbidden)
        }
    }
}

/// Validates an `AF_VSOCK` guest CID (rejects reserved 0..99 and `VMADDR_CID_ANY`).
pub const fn is_valid_vsock_cid(cid: u32) -> bool {
    cid >= MIN_AGENT_VSOCK_CID && cid < u32::MAX
}

/// Validates that every `AF_VSOCK` CID in a worker pool is non-reserved and unique.
pub fn validate_unique_vsock_cids(cids: &[u32]) -> Result<(), SandboxError> {
    let mut i = 0;
    while i < cids.len() {
        if !is_valid_vsock_cid(cids[i]) {
            return Err(SandboxError::InvalidVsockCid);
        }
        let mut j = i + 1;
        while j < cids.len() {
            if cids[i] == cids[j] {
                return Err(SandboxError::InvalidVsockCid);
            }
            j += 1;
        }
        i += 1;
    }
    Ok(())
}

/// Validates that a POSIX mode enforces sticky drop-only semantics (`0o1733`).
///
/// Rejects missing sticky bit (`0o1000`), any group/other read permission
/// (`0o044`), or setuid/setgid bits (`0o6000`).
pub const fn is_valid_drop_only_spool_mode(mode: u16) -> bool {
    (mode & 0o7777) == DROP_ONLY_SPOOL_MODE
}

/// Validates a drop-only spool directory mode.
pub fn validate_spool_mode(mode: u16) -> Result<u16, SandboxError> {
    if is_valid_drop_only_spool_mode(mode) {
        Ok(mode)
    } else {
        Err(SandboxError::InvalidSpoolMode)
    }
}

/// Shared cache dataset paths under `agents/elysian/cache/*` (zero raw host nix-daemon socket).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedCacheLayout {
    /// CAS-gated Cargo artifact cache dataset.
    pub elynix_cargo_cas: String,
    /// Shared `sccache` dataset.
    pub sccache: String,
    /// Shared shader / SPIR-V cache dataset.
    pub shader_cache: String,
    /// Drop-only bundle spool dataset (mode `0o1733`).
    pub bundle_spool: String,
    /// Host-owned append-only audit dataset.
    pub audit_log: String,
}

impl SharedCacheLayout {
    /// Builds and validates the canonical shared cache layout beneath `root`.
    pub fn under_root(root: &str) -> Result<Self, SandboxError> {
        let root = validate_dataset_name(root)?;
        let layout = Self {
            elynix_cargo_cas: format!("{root}/cache/elynix-cargo-cas"),
            sccache: format!("{root}/cache/sccache"),
            shader_cache: format!("{root}/cache/shader-cache"),
            bundle_spool: format!("{root}/audit/spool"),
            audit_log: format!("{root}/audit"),
        };
        validate_dataset_name(&layout.elynix_cargo_cas)?;
        validate_dataset_name(&layout.sccache)?;
        validate_dataset_name(&layout.shader_cache)?;
        validate_dataset_name(&layout.bundle_spool)?;
        validate_dataset_name(&layout.audit_log)?;
        Ok(layout)
    }

    /// Returns the default layout under `agents/elysian`.
    #[must_use]
    pub fn default_layout() -> Self {
        Self::under_root(AGENTS_ROOT_DATASET).expect("static root is valid")
    }
}

/// Bounded quota configuration for an agent sandbox pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolQuota {
    /// Maximum concurrent workers allowed in the pool (`1..=64`).
    pub max_workers: u32,
    /// Per-worker ZFS `refquota` in GiB (`1..=2048`).
    pub refquota_gib: u32,
    /// Per-worker vCPU cap (`1..=64`).
    pub max_vcpus: u32,
    /// Per-worker memory cap in MiB (`256..=131072`).
    pub max_memory_mib: u32,
}

impl Default for PoolQuota {
    fn default() -> Self {
        Self {
            max_workers: 8,
            refquota_gib: 64,
            max_vcpus: 8,
            max_memory_mib: 16_384,
        }
    }
}

impl PoolQuota {
    /// Validates pool bounds and checks total aggregate `refquota` overflow.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.max_workers == 0 || self.max_workers > MAX_POOL_WORKERS {
            return Err(SandboxError::InvalidPoolQuota);
        }
        if self.refquota_gib == 0 || self.refquota_gib > MAX_REFQUOTA_GIB {
            return Err(SandboxError::InvalidPoolQuota);
        }
        if self.max_vcpus == 0 || self.max_vcpus > 64 {
            return Err(SandboxError::InvalidPoolQuota);
        }
        if self.max_memory_mib < 256 || self.max_memory_mib > 131_072 {
            return Err(SandboxError::InvalidPoolQuota);
        }
        if self.max_workers.checked_mul(self.refquota_gib).is_none() {
            return Err(SandboxError::InvalidPoolQuota);
        }
        Ok(())
    }

    /// Computes total pool `refquota` ceiling in GiB using checked multiplication.
    pub fn total_refquota_gib(&self) -> Result<u32, SandboxError> {
        self.validate()?;
        self.max_workers
            .checked_mul(self.refquota_gib)
            .ok_or(SandboxError::InvalidPoolQuota)
    }
}

/// Deterministic Zed Remote-SSH configuration targeting a worker over `AF_VSOCK`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZedRemoteConfig {
    /// Validated worker identifier.
    pub worker_id: String,
    /// Validated sandbox profile name.
    pub profile: String,
    /// Guest `AF_VSOCK` CID (`>= 100`, `< u32::MAX`).
    pub vsock_cid: u32,
    /// SSH port inside the guest over `vsock`.
    pub vsock_port: u16,
}

impl ZedRemoteConfig {
    /// Constructs a validated Zed Remote-SSH config descriptor.
    pub fn new(
        worker_id: &str,
        profile: &str,
        vsock_cid: u32,
        vsock_port: u16,
    ) -> Result<Self, SandboxError> {
        let worker_id = validate_worker_id(worker_id)?.to_owned();
        let profile = validate_profile_name(profile)?.to_owned();
        if !is_valid_vsock_cid(vsock_cid) || vsock_port == 0 {
            return Err(SandboxError::InvalidVsockCid);
        }
        Ok(Self {
            worker_id,
            profile,
            vsock_cid,
            vsock_port,
        })
    }

    /// Renders a locked-down OpenSSH client config stanza for Zed Remote-SSH.
    #[must_use]
    pub fn render_ssh_config(&self) -> String {
        format!(
            "Host elysian-{worker}\n  User agent\n  ProxyCommand elysian-vsock-proxy --cid {cid} --port {port}\n  StrictHostKeyChecking yes\n  ForwardAgent no\n  ClearAllForwardings yes\n  IdentitiesOnly yes\n  ServerAliveInterval 15\n  ServerAliveCountMax 3\n",
            worker = self.worker_id,
            cid = self.vsock_cid,
            port = self.vsock_port,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_monotonic_no_downgrade() {
        assert!(ContainmentTier::Ns.can_transition_to(ContainmentTier::Ns));
        assert!(ContainmentTier::Ns.can_transition_to(ContainmentTier::MicroVm));
        assert!(ContainmentTier::MicroVm.can_transition_to(ContainmentTier::Vtl1));
        assert_eq!(
            ContainmentTier::MicroVm.enforce_no_downgrade(ContainmentTier::Ns),
            Err(SandboxError::TierDowngradeForbidden)
        );
        assert_eq!(
            ContainmentTier::Vtl1.enforce_no_downgrade(ContainmentTier::MicroVm),
            Err(SandboxError::TierDowngradeForbidden)
        );
    }

    #[test]
    fn spool_mode_and_cid_checks() {
        assert!(validate_spool_mode(0o1733).is_ok());
        for bad in [0o0733, 0o1777, 0o1755, 0o0755, 0o5733, 0o3733] {
            assert_eq!(
                validate_spool_mode(bad),
                Err(SandboxError::InvalidSpoolMode)
            );
        }
        assert!(is_valid_vsock_cid(100));
        assert!(!is_valid_vsock_cid(0));
        assert!(!is_valid_vsock_cid(1));
        assert!(!is_valid_vsock_cid(2));
        assert!(!is_valid_vsock_cid(u32::MAX));
    }

    #[test]
    fn zed_ssh_config_is_locked_down() {
        let cfg = ZedRemoteConfig::new("worker-1", "elysian-fields", 142, 2222).unwrap();
        let rendered = cfg.render_ssh_config();
        assert!(rendered.contains("Host elysian-worker-1"));
        assert!(rendered.contains("StrictHostKeyChecking yes"));
        assert!(rendered.contains("ForwardAgent no"));
        assert!(rendered.contains("ClearAllForwardings yes"));
        assert!(rendered.contains("--cid 142 --port 2222"));
        assert!(ZedRemoteConfig::new("bad;id", "elysian-fields", 142, 2222).is_err());
        assert!(ZedRemoteConfig::new("worker-1", "elysian-fields", 2, 2222).is_err());
    }
}
