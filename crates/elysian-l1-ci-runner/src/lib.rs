//! Pure-safe `#![no_std]` isolation policy and CoW clone-per-job planner for
//! L1 self-hosted CI runners (`DAB-1647`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{format, string::String, vec::Vec};
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Required ZFS dataset prefix confining all CI clones and job scratch.
pub const CI_DATASET_PREFIX: &str = "agents/elysian/ci";
/// Maximum allowed concurrent CI jobs on a single L1 host.
pub const MAX_CONCURRENT_JOBS: u16 = 8;
/// Maximum allowed wall-clock timeout per CI job in seconds (2 hours).
pub const MAX_JOB_TIMEOUT_SECS: u32 = 7_200;
/// Maximum length of a job identifier or repository slug.
pub const MAX_JOB_ID_LEN: usize = 64;
/// Maximum length of a mount path or dataset name.
pub const MAX_PATH_LEN: usize = 256;
/// Maximum number of mounts configured for a single CI job.
pub const MAX_JOB_MOUNTS: usize = 16;
/// Denylisted host primary NVMe PCI ID (`rpool` boot/system drive).
pub const DENYLIST_PCI_NVME_PRIMARY: &str = "144d:a80a";
/// Denylisted host secondary NVMe PCI ID.
pub const DENYLIST_PCI_NVME_SECONDARY: &str = "144d:a80c";

/// Mount mode enforced inside an L1 CI job sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountMode {
    /// Strictly read-only (`ro,nosuid,nodev,noexec`).
    ReadOnlyHardened,
    /// Read-write scoped solely to the ephemeral job clone workspace.
    JobScratchRw,
}

/// Declared mount binding for a CI job sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountSpec {
    /// Source path on L1.
    pub source: String,
    /// Destination path inside the job sandbox.
    pub target: String,
    /// Enforced mount mode.
    pub mode: MountMode,
}

/// Planned CoW clone lifecycle for a single CI job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobClonePlan {
    /// Validated job identifier.
    pub job_id: String,
    /// Base read-only ZFS snapshot source (`agents/elysian/ci/base@<snap>`).
    pub base_snapshot: String,
    /// Ephemeral per-job clone dataset (`agents/elysian/ci/jobs/<job_id>`).
    pub clone_dataset: String,
    /// Validated mount bindings.
    pub mounts: Vec<MountSpec>,
    /// Bounded job timeout in seconds.
    pub timeout_secs: u32,
}

/// Fail-closed policy violation returned by the L1 CI isolation planner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CiPolicyError {
    /// Dataset is outside `agents/elysian/ci` or contains forbidden chars.
    DatasetOutOfScope,
    /// Job identifier is empty, too long, or contains unsafe characters.
    InvalidJobId,
    /// Path is empty, relative, too long, or contains traversal/control chars.
    InvalidPath,
    /// Path targets forbidden host storage, boot, or signing-key material.
    ForbiddenHostPath,
    /// PCI device ID matches the M28.6 host-storage denylist.
    DenylistedPciDevice,
    /// Cache or Nix store mount attempted to request writable access.
    WritableCacheDenied,
    /// Mount count exceeds `MAX_JOB_MOUNTS`.
    TooManyMounts,
    /// Concurrency limit is zero or exceeds `MAX_CONCURRENT_JOBS`.
    InvalidConcurrency,
    /// Job timeout is zero or exceeds `MAX_JOB_TIMEOUT_SECS`.
    InvalidTimeout,
    /// Environment variable name exposes a forbidden host/signing secret.
    ForbiddenSecretEnv,
    /// Job latch is already permanently faulted or revoked.
    JobRevoked,
}

/// Validates a job identifier or snapshot tag (`[A-Za-z0-9][A-Za-z0-9_-]{0,63}`).
pub fn validate_job_id(id: &str) -> Result<(), CiPolicyError> {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_JOB_ID_LEN {
        return Err(CiPolicyError::InvalidJobId);
    }
    if bytes[0] == b'-' {
        return Err(CiPolicyError::InvalidJobId);
    }
    for &b in bytes {
        if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err(CiPolicyError::InvalidJobId);
        }
    }
    Ok(())
}

/// Validates that a ZFS dataset name is strictly scoped beneath `agents/elysian/ci/`.
pub fn validate_ci_dataset(dataset: &str) -> Result<(), CiPolicyError> {
    if dataset.is_empty() || dataset.len() > MAX_PATH_LEN {
        return Err(CiPolicyError::DatasetOutOfScope);
    }
    let prefix_slash = "agents/elysian/ci/";
    if !dataset.starts_with(prefix_slash) || dataset.contains("..") || dataset.contains("//") {
        return Err(CiPolicyError::DatasetOutOfScope);
    }
    for b in dataset.bytes() {
        if !(b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.')) {
            return Err(CiPolicyError::DatasetOutOfScope);
        }
    }
    if dataset.len() == prefix_slash.len() {
        return Err(CiPolicyError::DatasetOutOfScope);
    }
    Ok(())
}

/// Validates that a path is absolute, traversal-free, and outside forbidden host locations.
pub fn validate_sandbox_path(path: &str) -> Result<(), CiPolicyError> {
    if path.is_empty() || path.len() > MAX_PATH_LEN || !path.starts_with('/') {
        return Err(CiPolicyError::InvalidPath);
    }
    if path.contains("..") || path.contains("//") || path.contains('\\') {
        return Err(CiPolicyError::InvalidPath);
    }
    for b in path.bytes() {
        if b < 0x20 || b == 0x7F || matches!(b, b'$' | b'`' | b';' | b'|' | b'&') {
            return Err(CiPolicyError::InvalidPath);
        }
    }
    const FORBIDDEN_PREFIXES: &[&str] = &[
        "/boot",
        "/var/lib/sbctl",
        "/etc/nixos",
        "/dev/nvme",
        "/dev/sd",
        "/rpool",
        "/tmp",
    ];
    for &bad in FORBIDDEN_PREFIXES {
        if path == bad
            || (path.starts_with(bad) && path.as_bytes().get(bad.len()) == Some(&b'/'))
            || (bad == "/dev/nvme" && path.starts_with(bad))
            || (bad == "/dev/sd" && path.starts_with(bad))
        {
            return Err(CiPolicyError::ForbiddenHostPath);
        }
    }
    Ok(())
}

/// Rejects M28.6 denylisted host-storage PCI vendor:device pairs.
pub fn validate_pci_passthrough(pci_id: &str) -> Result<(), CiPolicyError> {
    if pci_id.eq_ignore_ascii_case(DENYLIST_PCI_NVME_PRIMARY)
        || pci_id.eq_ignore_ascii_case(DENYLIST_PCI_NVME_SECONDARY)
    {
        return Err(CiPolicyError::DenylistedPciDevice);
    }
    Ok(())
}

/// Rejects ambient host signing or privileged token environment variable names.
pub fn validate_job_env_key(key: &str) -> Result<(), CiPolicyError> {
    const FORBIDDEN_KEYS: &[&str] = &[
        "CARGO_REGISTRY_TOKEN",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "LINEAR_API_KEY",
        "SSH_AUTH_SOCK",
        "AWS_SECRET_ACCESS_KEY",
    ];
    for &bad in FORBIDDEN_KEYS {
        if key.eq_ignore_ascii_case(bad) {
            return Err(CiPolicyError::ForbiddenSecretEnv);
        }
    }
    Ok(())
}

/// Enforces that cache/store mounts cannot request writable access.
pub const fn check_mount_mode(is_ro_required: bool, mode: MountMode) -> Result<(), CiPolicyError> {
    if is_ro_required && !matches!(mode, MountMode::ReadOnlyHardened) {
        return Err(CiPolicyError::WritableCacheDenied);
    }
    Ok(())
}

/// Validates a single mount specification, forcing cache and Nix store paths read-only.
pub fn validate_mount_spec(spec: &MountSpec) -> Result<(), CiPolicyError> {
    validate_sandbox_path(&spec.source)?;
    validate_sandbox_path(&spec.target)?;
    let is_ro_required = spec.source.starts_with("/nix/store")
        || spec.source.starts_with("/agents/elysian/cache")
        || spec.target.starts_with("/nix/store")
        || spec.target.starts_with("/agents/elysian/cache");
    check_mount_mode(is_ro_required, spec.mode)
}

/// Validates bounded concurrency and timeout limits for an L1 runner instance.
pub const fn validate_runner_limits(
    max_concurrent: u16,
    timeout_secs: u32,
) -> Result<(), CiPolicyError> {
    if max_concurrent == 0 || max_concurrent > MAX_CONCURRENT_JOBS {
        return Err(CiPolicyError::InvalidConcurrency);
    }
    if timeout_secs == 0 || timeout_secs > MAX_JOB_TIMEOUT_SECS {
        return Err(CiPolicyError::InvalidTimeout);
    }
    Ok(())
}

/// Builds a validated CoW clone-per-job isolation plan under `agents/elysian/ci`.
pub fn plan_job_clone(
    job_id: &str,
    base_snapshot_tag: &str,
    mounts: &[MountSpec],
    max_concurrent: u16,
    timeout_secs: u32,
) -> Result<JobClonePlan, CiPolicyError> {
    validate_job_id(job_id)?;
    validate_job_id(base_snapshot_tag)?;
    validate_runner_limits(max_concurrent, timeout_secs)?;
    if mounts.len() > MAX_JOB_MOUNTS {
        return Err(CiPolicyError::TooManyMounts);
    }
    for m in mounts {
        validate_mount_spec(m)?;
    }
    let clone_dataset = format!("{CI_DATASET_PREFIX}/jobs/{job_id}");
    validate_ci_dataset(&clone_dataset)?;
    let base_snapshot = format!("{CI_DATASET_PREFIX}/base@{base_snapshot_tag}");
    Ok(JobClonePlan {
        job_id: String::from(job_id),
        base_snapshot,
        clone_dataset,
        mounts: mounts.to_vec(),
        timeout_secs,
    })
}

const JOB_ACTIVE_BIT: u64 = 1 << 0;
const JOB_REVOKED_BIT: u64 = 1 << 1;
const JOB_EPOCH_STEP: u64 = 1 << 2;

/// Single-word lock-free lifecycle latch for an ephemeral CI job clone.
pub struct AtomicJobLatch {
    word: AtomicU64,
}

impl Default for AtomicJobLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicJobLatch {
    /// Creates a latch in the initial staged state (epoch 0).
    #[cfg(not(all(test, loom)))]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates a latch in the initial staged state (Loom constructor).
    #[cfg(all(test, loom))]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Transitions a staged job clone to active unless permanently revoked.
    pub fn start(&self) -> Result<u64, CiPolicyError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & JOB_REVOKED_BIT) != 0 {
                return Err(CiPolicyError::JobRevoked);
            }
            if (cur & JOB_ACTIVE_BIT) != 0 {
                return Ok(cur >> 2);
            }
            let next = cur.saturating_add(JOB_EPOCH_STEP) | JOB_ACTIVE_BIT;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next >> 2),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently revokes the job clone (forcing teardown) and bumps the epoch.
    pub fn revoke(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let next = (cur.saturating_add(JOB_EPOCH_STEP) & !JOB_ACTIVE_BIT) | JOB_REVOKED_BIT;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next >> 2,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Returns `true` if permanently revoked.
    pub fn is_revoked(&self) -> bool {
        (self.word.load(Ordering::Acquire) & JOB_REVOKED_BIT) != 0
    }
}

#[cfg(all(test, not(loom)))]
mod w95d_tests {
    use super::*;

    #[test]
    fn validate_job_id_rejects_leading_hyphen() {
        assert_eq!(validate_job_id("job-ok_1"), Ok(()));
        assert_eq!(validate_job_id("-rf"), Err(CiPolicyError::InvalidJobId));
        assert_eq!(validate_job_id("--help"), Err(CiPolicyError::InvalidJobId));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_runner_limits_enforced() {
        let conc: u16 = kani::any();
        let timeout: u32 = kani::any();
        match validate_runner_limits(conc, timeout) {
            Ok(()) => {
                assert!(conc >= 1 && conc <= MAX_CONCURRENT_JOBS);
                assert!(timeout >= 1 && timeout <= MAX_JOB_TIMEOUT_SECS);
            }
            Err(_) => {
                assert!(
                    conc == 0
                        || conc > MAX_CONCURRENT_JOBS
                        || timeout == 0
                        || timeout > MAX_JOB_TIMEOUT_SECS
                );
            }
        }
    }

    #[kani::proof]
    fn kani_ro_cache_mount_policy() {
        let is_ro_required: bool = kani::any();
        let is_rw: bool = kani::any();
        let mode = if is_rw {
            MountMode::JobScratchRw
        } else {
            MountMode::ReadOnlyHardened
        };
        assert_eq!(
            check_mount_mode(is_ro_required, mode).is_err(),
            is_ro_required && is_rw
        );
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_job_latch_revocation_absorbs() {
        loom::model(|| {
            let latch = Arc::new(AtomicJobLatch::new());
            let l1 = latch.clone();
            let t1 = thread::spawn(move || {
                let _ = l1.start();
            });
            let l2 = latch.clone();
            let t2 = thread::spawn(move || {
                let _ = l2.revoke();
            });
            t1.join().unwrap();
            t2.join().unwrap();
            assert!(latch.is_revoked());
            assert_eq!(latch.start(), Err(CiPolicyError::JobRevoked));
        });
    }
}
