//! Fail-closed plan-then-confirm installer FSM requiring exact disk serial and WWN (`DAB-526`).

/// Minimum target disk size accepted by the installer guard (8 GiB).
pub const MIN_INSTALL_DISK_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Verified hardware identity of a block device candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskIdentity {
    /// Kernel device path (e.g. `/dev/nvme0n1`).
    pub dev_path: String,
    /// Manufacturer serial number (must be non-empty and non-placeholder).
    pub serial: String,
    /// Worldwide Name / EUI-64 identifier (must be non-empty and non-placeholder).
    pub wwn: String,
    /// Total disk capacity in bytes.
    pub size_bytes: u64,
}

impl DiskIdentity {
    /// Validate that path, serial, WWN, and size satisfy strict hardware-pinning rules.
    pub fn validate(&self) -> Result<(), InstallFsmError> {
        if !self.dev_path.starts_with("/dev/") || self.dev_path.contains("..") {
            return Err(InstallFsmError::InvalidDevicePath);
        }
        if !is_credible_id(&self.serial) {
            return Err(InstallFsmError::MissingSerial);
        }
        if !is_credible_id(&self.wwn) {
            return Err(InstallFsmError::MissingWwn);
        }
        if !check_disk_size_ok(self.size_bytes) {
            return Err(InstallFsmError::DiskTooSmall);
        }
        Ok(())
    }
}

/// Check whether a disk meets [`MIN_INSTALL_DISK_BYTES`].
#[inline]
#[must_use]
pub const fn check_disk_size_ok(size_bytes: u64) -> bool {
    size_bytes >= MIN_INSTALL_DISK_BYTES
}

/// Check whether destructive execution is allowed from `phase`.
#[inline]
#[must_use]
pub const fn can_transition_execute(phase: InstallerPhase) -> bool {
    matches!(phase, InstallerPhase::Confirmed)
}

/// Check whether confirmation flags and digest match the pinned plan.
#[inline]
#[must_use]
pub const fn check_confirm_match(
    serial_match: bool,
    wwn_match: bool,
    expected_hash: u64,
    typed_hash: u64,
) -> bool {
    serial_match && wwn_match && expected_hash == typed_hash
}

fn is_credible_id(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 4 {
        return false;
    }
    let upper = trimmed.to_ascii_uppercase();
    if matches!(upper.as_str(), "UNKNOWN" | "NONE" | "N/A" | "NULL" | "0000") {
        return false;
    }
    !trimmed.chars().all(|c| c == '0' || c == '-' || c == '_')
        && !trimmed.chars().any(char::is_control)
}

/// Deterministic 64-bit FNV-1a plan digest binding disk identity and pool options.
#[must_use]
pub fn compute_plan_hash(disk: &DiskIdentity, pool_name: &str, native_encryption: bool) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let feed = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(0x0100_0000_01b3);
        }
        *h ^= 0xff;
        *h = h.wrapping_mul(0x0100_0000_01b3);
    };
    feed(&mut hash, disk.serial.as_bytes());
    feed(&mut hash, disk.wwn.as_bytes());
    feed(&mut hash, &disk.size_bytes.to_le_bytes());
    feed(&mut hash, pool_name.as_bytes());
    feed(&mut hash, &[u8::from(native_encryption)]);
    hash
}

/// Lifecycle phase of the fail-closed plan-then-confirm installer FSM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallerPhase {
    /// No validated plan exists yet.
    Unplanned,
    /// Validated plan recorded; awaiting exact serial + WWN + hash confirmation.
    Planned,
    /// Operator confirmed exact disk serial, WWN, and plan hash.
    Confirmed,
    /// Executing destructive write steps.
    Executing,
    /// Installation finished cleanly.
    Complete,
    /// Installation aborted safely before completion.
    Aborted,
}

/// Rejection reasons emitted by [`InstallFsm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallFsmError {
    /// Device path is not a safe `/dev/...` path.
    InvalidDevicePath,
    /// Target disk lacks a valid hardware serial number.
    MissingSerial,
    /// Target disk lacks a valid WWN / EUI-64 identifier.
    MissingWwn,
    /// Target disk is smaller than [`MIN_INSTALL_DISK_BYTES`].
    DiskTooSmall,
    /// Pool name is empty or contains invalid characters.
    InvalidPoolName,
    /// Native ZFS encryption cannot be disabled in default fail-closed mode.
    EncryptionRequired,
    /// Typed serial does not match the planned disk's serial.
    SerialMismatch,
    /// Typed WWN does not match the planned disk's WWN.
    WwnMismatch,
    /// Plan hash does not match the active plan.
    PlanHashMismatch,
    /// Transition is illegal from the current [`InstallerPhase`].
    InvalidPhase,
}

/// Frozen installation plan pinned to one exact physical disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedInstallPlan {
    /// Pinned hardware identity.
    pub disk: DiskIdentity,
    /// Target ZFS root pool name.
    pub pool_name: String,
    /// Whether native `aes-256-gcm` encryption is enabled.
    pub native_encryption: bool,
    /// Deterministic plan digest (`compute_plan_hash`).
    pub plan_hash: u64,
}

/// Strict fail-closed plan-then-confirm installer state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallFsm {
    /// Current FSM phase.
    pub phase: InstallerPhase,
    /// Active pinned plan (present from `Planned` through `Complete`).
    pub plan: Option<PinnedInstallPlan>,
}

impl Default for InstallFsm {
    fn default() -> Self {
        Self::new()
    }
}

impl InstallFsm {
    /// Construct a new FSM in [`InstallerPhase::Unplanned`].
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: InstallerPhase::Unplanned,
            plan: None,
        }
    }

    /// Build and pin a plan (`Unplanned -> Planned`).
    pub fn plan(
        &mut self,
        disk: DiskIdentity,
        pool_name: &str,
        native_encryption: bool,
    ) -> Result<u64, InstallFsmError> {
        if !matches!(self.phase, InstallerPhase::Unplanned) {
            return Err(InstallFsmError::InvalidPhase);
        }
        disk.validate()?;
        if pool_name.is_empty()
            || !pool_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(InstallFsmError::InvalidPoolName);
        }
        if !native_encryption {
            return Err(InstallFsmError::EncryptionRequired);
        }
        let plan_hash = compute_plan_hash(&disk, pool_name, native_encryption);
        self.plan = Some(PinnedInstallPlan {
            disk,
            pool_name: pool_name.to_string(),
            native_encryption,
            plan_hash,
        });
        self.phase = InstallerPhase::Planned;
        Ok(plan_hash)
    }

    /// Confirm the plan with exact serial, WWN, and digest (`Planned -> Confirmed`).
    pub fn confirm(
        &mut self,
        typed_serial: &str,
        typed_wwn: &str,
        plan_hash: u64,
    ) -> Result<(), InstallFsmError> {
        if !matches!(self.phase, InstallerPhase::Planned) {
            return Err(InstallFsmError::InvalidPhase);
        }
        let Some(ref plan) = self.plan else {
            return Err(InstallFsmError::InvalidPhase);
        };
        if !check_confirm_match(
            typed_serial == plan.disk.serial,
            typed_wwn == plan.disk.wwn,
            plan.plan_hash,
            plan_hash,
        ) {
            if typed_serial != plan.disk.serial {
                return Err(InstallFsmError::SerialMismatch);
            }
            if typed_wwn != plan.disk.wwn {
                return Err(InstallFsmError::WwnMismatch);
            }
            return Err(InstallFsmError::PlanHashMismatch);
        }
        self.phase = InstallerPhase::Confirmed;
        Ok(())
    }

    /// Re-verify live hardware identity immediately before writing (`Confirmed -> Executing`).
    pub fn begin_execute(&mut self, live_disk: &DiskIdentity) -> Result<(), InstallFsmError> {
        if !can_transition_execute(self.phase) {
            return Err(InstallFsmError::InvalidPhase);
        }
        let Some(ref plan) = self.plan else {
            return Err(InstallFsmError::InvalidPhase);
        };
        if live_disk.serial != plan.disk.serial {
            return Err(InstallFsmError::SerialMismatch);
        }
        if live_disk.wwn != plan.disk.wwn {
            return Err(InstallFsmError::WwnMismatch);
        }
        self.phase = InstallerPhase::Executing;
        Ok(())
    }

    /// Mark execution complete (`Executing -> Complete`).
    pub const fn mark_complete(&mut self) -> Result<(), InstallFsmError> {
        if !matches!(self.phase, InstallerPhase::Executing) {
            return Err(InstallFsmError::InvalidPhase);
        }
        self.phase = InstallerPhase::Complete;
        Ok(())
    }

    /// Abort safely from any non-terminal phase.
    pub fn abort(&mut self) {
        if !matches!(self.phase, InstallerPhase::Complete) {
            self.phase = InstallerPhase::Aborted;
            self.plan = None;
        }
    }
}
