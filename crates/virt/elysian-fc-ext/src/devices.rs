//! Validated attachment adapters composing `elysian-vmm-faultblk`,
//! `elysian-vmm-seedfat`, and `elysian-vmm-usernet` (`M46.4`, `DAB-1946`).

use alloc::string::String;
use alloc::vec::Vec;

use elysian_vmm_faultblk::{
    FaultBlkDevice, FaultBlkRule, MAX_FAULT_BUDGET, MAX_INJECTOR_RULES, MemBlockDisk,
    validate_fault_rule,
};
use elysian_vmm_seedfat::{SeedDiskBuilder, SeedDiskImage, SeedEntry, validate_authorized_keys};
use elysian_vmm_usernet::{HostFwdRule, UsernetPolicy};

use crate::config::FcExtError;

/// Validated Firecracker `virtio-blk` fault-injection attachment backed by
/// [`elysian_vmm_faultblk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultBlkAttachment {
    /// Firecracker drive identifier (strict ASCII `[a-zA-Z0-9_-]+`).
    pub drive_id: String,
    /// Backing capacity in 512-byte sectors (`>= 1`).
    pub backing_sectors: u64,
    /// Deterministic PRNG seed for basis-point rules.
    pub seed: u64,
    /// Campaign injection budget (`1..=MAX_FAULT_BUDGET`).
    pub budget: u32,
    /// Fault rules validated via [`validate_fault_rule`].
    pub rules: Vec<FaultBlkRule>,
}

impl FaultBlkAttachment {
    /// Validates the attachment configuration.
    pub fn validate(&self) -> Result<(), FcExtError> {
        if !is_valid_id(&self.drive_id) {
            return Err(FcExtError::InvalidConfig);
        }
        if self.backing_sectors == 0 || self.budget == 0 || self.budget > MAX_FAULT_BUDGET {
            return Err(FcExtError::InvalidConfig);
        }
        if self.rules.len() > MAX_INJECTOR_RULES {
            return Err(FcExtError::InvalidConfig);
        }
        for rule in &self.rules {
            validate_fault_rule(rule).map_err(|_| FcExtError::InvalidFaultRule)?;
        }
        Ok(())
    }

    /// Instantiates a live deterministic [`FaultBlkDevice`] from this attachment.
    pub fn build_device(&self) -> Result<FaultBlkDevice, FcExtError> {
        self.validate()?;
        let disk =
            MemBlockDisk::new(self.backing_sectors).map_err(|_| FcExtError::InvalidConfig)?;
        let mut dev = FaultBlkDevice::new(disk, self.seed, self.budget);
        for rule in &self.rules {
            dev.add_rule(*rule)
                .map_err(|_| FcExtError::InvalidFaultRule)?;
        }
        Ok(dev)
    }
}

/// Validated read-only GPT + FAT32 seed disk attachment backed by
/// [`elysian_vmm_seedfat`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedFatAttachment {
    /// Firecracker drive identifier (always attached read-only).
    pub drive_id: String,
    /// 11-byte uppercase ASCII volume label.
    pub volume_label: [u8; 11],
    /// Strict `ssh-ed25519`-only `authorized_keys` bytes.
    pub authorized_keys: Vec<u8>,
}

impl SeedFatAttachment {
    /// Validates drive identifier, volume label, and `authorized_keys`.
    pub fn validate(&self) -> Result<(), FcExtError> {
        if !is_valid_id(&self.drive_id) {
            return Err(FcExtError::InvalidConfig);
        }
        if !self
            .volume_label
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b' ' || *b == b'_')
        {
            return Err(FcExtError::InvalidConfig);
        }
        validate_authorized_keys(&self.authorized_keys).map_err(|_| FcExtError::InvalidSeedKeys)?;
        Ok(())
    }

    /// Synthesizes and seals a read-only GPT + FAT32 [`SeedDiskImage`].
    pub fn build_image(&self) -> Result<SeedDiskImage, FcExtError> {
        self.validate()?;
        let entry = SeedEntry::authorized_keys(self.authorized_keys.clone())
            .map_err(|_| FcExtError::InvalidSeedKeys)?;
        SeedDiskBuilder::new(self.volume_label)
            .add_entry(entry)
            .map_err(|_| FcExtError::InvalidSeedKeys)?
            .build()
            .map_err(|_| FcExtError::InvalidSeedKeys)
    }
}

/// Validated unprivileged userspace NAT attachment backed by
/// [`elysian_vmm_usernet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsernetAttachment {
    /// Firecracker network interface identifier.
    pub iface_id: String,
    /// Explicit loopback `hostfwd` rules (`127.0.0.1:<1024..=65535>`).
    pub hostfwd_rules: Vec<HostFwdRule>,
}

impl UsernetAttachment {
    /// Validates interface id and every loopback `hostfwd` rule using
    /// [`elysian_vmm_usernet::UsernetPolicy`].
    pub fn validate(&self) -> Result<(), FcExtError> {
        if !is_valid_id(&self.iface_id) {
            return Err(FcExtError::InvalidConfig);
        }
        let mut policy = UsernetPolicy::default();
        for rule in &self.hostfwd_rules {
            let checked = HostFwdRule::new(
                rule.proto,
                rule.host_ip,
                rule.host_port,
                rule.guest_ip,
                rule.guest_port,
                policy.gateway_ip,
                policy.dns_ip,
            )
            .map_err(|_| FcExtError::InvalidHostFwd)?;
            policy
                .add_hostfwd(checked)
                .map_err(|_| FcExtError::InvalidHostFwd)?;
        }
        Ok(())
    }
}

#[inline]
pub(crate) fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
