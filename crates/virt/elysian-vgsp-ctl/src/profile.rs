//! VRAM slice profiles, canonical UUID validation, and `mdev` lifecycle planner.

use alloc::vec::Vec;

/// VRAM allocation for the `4G` slice profile (MiB).
pub const VGSP_PROFILE_4G_MIB: u64 = 4096;
/// VRAM allocation for the `8G` slice profile (MiB).
pub const VGSP_PROFILE_8G_MIB: u64 = 8192;
/// VRAM allocation for the `12G` slice profile (MiB).
pub const VGSP_PROFILE_12G_MIB: u64 = 12288;
/// Total physical VRAM ceiling for an RTX 4090 (`24 GiB` in MiB).
pub const VGSP_RTX4090_TOTAL_MIB: u64 = 24576;
/// Maximum concurrent mediated instances on a single `24 GiB` GPU.
pub const VGSP_MAX_INSTANCES: usize = 6;

/// Supported clean-room vGSP VRAM slice profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VgspProfile {
    /// 4 GiB VRAM slice.
    Slice4G,
    /// 8 GiB VRAM slice.
    Slice8G,
    /// 12 GiB VRAM slice.
    Slice12G,
}

impl VgspProfile {
    /// Returns the slice size in MiB.
    #[must_use]
    pub const fn vram_mib(self) -> u64 {
        match self {
            Self::Slice4G => VGSP_PROFILE_4G_MIB,
            Self::Slice8G => VGSP_PROFILE_8G_MIB,
            Self::Slice12G => VGSP_PROFILE_12G_MIB,
        }
    }

    /// Parses `"4G"`, `"8G"`, or `"12G"` (ASCII case-insensitive).
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("4g") {
            Some(Self::Slice4G)
        } else if s.eq_ignore_ascii_case("8g") {
            Some(Self::Slice8G)
        } else if s.eq_ignore_ascii_case("12g") {
            Some(Self::Slice12G)
        } else {
            None
        }
    }
}

/// Validated non-zero, non-broadcast 128-bit mediated-device UUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MdevUuid([u8; 16]);

impl MdevUuid {
    /// Returns the raw 16-byte UUID representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Constructs from raw bytes, rejecting all-zero and all-`0xff` UUIDs.
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, ProfileError> {
        let all_zero = bytes.iter().all(|&b| b == 0x00);
        let all_ones = bytes.iter().all(|&b| b == 0xff);
        if all_zero || all_ones {
            return Err(ProfileError::InvalidUuid);
        }
        Ok(Self(bytes))
    }

    /// Parses a canonical `8-4-4-4-12` hexadecimal UUID string.
    pub fn parse_str(s: &str) -> Result<Self, ProfileError> {
        let b = s.as_bytes();
        if b.len() != 36 || b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
            return Err(ProfileError::InvalidUuid);
        }
        let mut out = [0u8; 16];
        let mut out_idx = 0usize;
        let mut i = 0usize;
        while i < 36 {
            if i == 8 || i == 13 || i == 18 || i == 23 {
                i += 1;
                continue;
            }
            let hi = hex_nibble(b[i]).ok_or(ProfileError::InvalidUuid)?;
            let lo = hex_nibble(b[i + 1]).ok_or(ProfileError::InvalidUuid)?;
            out[out_idx] = (hi << 4) | lo;
            out_idx += 1;
            i += 2;
        }
        Self::from_bytes(out)
    }
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Lifecycle state of a planned mediated vGSP instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MdevState {
    /// VRAM slice reserved, not yet bound to a VM.
    Planned,
    /// Bound exclusively to one tenant VM.
    Bound,
    /// Actively executing guest GPU work.
    Active,
    /// Quiesced and awaiting PCIe FLR before destruction or rebind.
    FlrPending,
    /// Cleanly torn down; VRAM slice reclaimed.
    Destroyed,
    /// Absorbing fault quarantine; instance cannot rebind.
    Faulted,
}

/// Errors produced by [`SlicePlanner`] and UUID validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileError {
    /// UUID syntax is invalid or equals all-zero / all-`0xff`.
    InvalidUuid,
    /// Tenant identifier must be non-zero.
    InvalidTenant,
    /// Total VRAM budget cannot hold host reserve.
    InvalidBudget,
    /// Instance count reached `VGSP_MAX_INSTANCES`.
    CapacityExceeded,
    /// Requested VRAM slice plus active allocations and host reserve overflows budget.
    BudgetExceeded,
    /// UUID is already registered.
    DuplicateUuid,
    /// Tenant already owns an active instance.
    DuplicateTenant,
    /// Instance UUID not found.
    NotFound,
    /// Operation denied for a different tenant than the owning tenant.
    CrossTenantDenied,
    /// Illegal lifecycle state transition.
    InvalidTransition,
    /// Instance is latched in [`MdevState::Faulted`].
    FaultedLatched,
    /// Destroy attempted while instance is active or bound without FLR.
    FlrRequired,
}

/// Single planned mediated vGSP instance record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MdevPlanEntry {
    /// Unique instance UUID.
    pub uuid: MdevUuid,
    /// Owning non-zero tenant identifier.
    pub tenant_id: u32,
    /// Assigned VRAM slice profile.
    pub profile: VgspProfile,
    /// Current lifecycle state.
    pub state: MdevState,
    /// True once FLR has been completed for the latest release cycle.
    pub flr_completed: bool,
}

/// Bounded multi-VM slice and `mdev` lifecycle planner.
#[derive(Debug, Clone)]
pub struct SlicePlanner {
    total_vram_mib: u64,
    host_reserve_mib: u64,
    entries: Vec<MdevPlanEntry>,
}

impl SlicePlanner {
    /// Creates a new planner enforcing `host_reserve_mib <= total_vram_mib`.
    pub fn new(total_vram_mib: u64, host_reserve_mib: u64) -> Result<Self, ProfileError> {
        if host_reserve_mib > total_vram_mib {
            return Err(ProfileError::InvalidBudget);
        }
        Ok(Self {
            total_vram_mib,
            host_reserve_mib,
            entries: Vec::new(),
        })
    }

    /// Returns the total MiB currently held by non-destroyed instances.
    #[must_use]
    pub fn allocated_mib(&self) -> u64 {
        self.entries
            .iter()
            .filter(|e| e.state != MdevState::Destroyed)
            .fold(0u64, |acc, e| acc.saturating_add(e.profile.vram_mib()))
    }

    /// Returns the number of non-destroyed instances.
    #[must_use]
    pub fn live_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.state != MdevState::Destroyed)
            .count()
    }

    /// Reserves a new mediated slice for `tenant_id` with `uuid`.
    pub fn create_slice(
        &mut self,
        uuid: MdevUuid,
        tenant_id: u32,
        profile: VgspProfile,
    ) -> Result<(), ProfileError> {
        if tenant_id == 0 {
            return Err(ProfileError::InvalidTenant);
        }
        if self.live_count() >= VGSP_MAX_INSTANCES {
            return Err(ProfileError::CapacityExceeded);
        }
        if self
            .entries
            .iter()
            .any(|e| e.state != MdevState::Destroyed && e.uuid == uuid)
        {
            return Err(ProfileError::DuplicateUuid);
        }
        if self
            .entries
            .iter()
            .any(|e| e.state != MdevState::Destroyed && e.tenant_id == tenant_id)
        {
            return Err(ProfileError::DuplicateTenant);
        }
        let needed = self
            .allocated_mib()
            .checked_add(profile.vram_mib())
            .and_then(|v| v.checked_add(self.host_reserve_mib))
            .ok_or(ProfileError::BudgetExceeded)?;
        if needed > self.total_vram_mib {
            return Err(ProfileError::BudgetExceeded);
        }
        self.entries.push(MdevPlanEntry {
            uuid,
            tenant_id,
            profile,
            state: MdevState::Planned,
            flr_completed: false,
        });
        Ok(())
    }

    fn entry_mut_checked(
        &mut self,
        uuid: MdevUuid,
        tenant_id: u32,
    ) -> Result<&mut MdevPlanEntry, ProfileError> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.uuid == uuid && e.state != MdevState::Destroyed)
            .ok_or(ProfileError::NotFound)?;
        if entry.tenant_id != tenant_id {
            return Err(ProfileError::CrossTenantDenied);
        }
        Ok(entry)
    }

    /// Reads an entry only if `tenant_id` matches the owning tenant.
    pub fn lookup_for_tenant(
        &self,
        uuid: MdevUuid,
        tenant_id: u32,
    ) -> Result<MdevPlanEntry, ProfileError> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.uuid == uuid && e.state != MdevState::Destroyed)
            .ok_or(ProfileError::NotFound)?;
        if entry.tenant_id != tenant_id {
            return Err(ProfileError::CrossTenantDenied);
        }
        Ok(*entry)
    }

    /// Binds a `Planned` slice exclusively to its owning tenant VM.
    pub fn bind(&mut self, uuid: MdevUuid, tenant_id: u32) -> Result<(), ProfileError> {
        let e = self.entry_mut_checked(uuid, tenant_id)?;
        if e.state == MdevState::Faulted {
            return Err(ProfileError::FaultedLatched);
        }
        if e.state != MdevState::Planned {
            return Err(ProfileError::InvalidTransition);
        }
        e.state = MdevState::Bound;
        e.flr_completed = false;
        Ok(())
    }

    /// Marks a `Bound` slice `Active`.
    pub fn activate(&mut self, uuid: MdevUuid, tenant_id: u32) -> Result<(), ProfileError> {
        let e = self.entry_mut_checked(uuid, tenant_id)?;
        if e.state == MdevState::Faulted {
            return Err(ProfileError::FaultedLatched);
        }
        if e.state != MdevState::Bound {
            return Err(ProfileError::InvalidTransition);
        }
        e.state = MdevState::Active;
        Ok(())
    }

    /// Transitions an `Active` or `Bound` slice into `FlrPending`.
    pub fn begin_release(&mut self, uuid: MdevUuid, tenant_id: u32) -> Result<(), ProfileError> {
        let e = self.entry_mut_checked(uuid, tenant_id)?;
        if e.state == MdevState::Faulted {
            return Err(ProfileError::FaultedLatched);
        }
        if !matches!(e.state, MdevState::Active | MdevState::Bound) {
            return Err(ProfileError::InvalidTransition);
        }
        e.state = MdevState::FlrPending;
        e.flr_completed = false;
        Ok(())
    }

    /// Records PCIe FLR completion while in `FlrPending`.
    pub fn complete_flr(&mut self, uuid: MdevUuid, tenant_id: u32) -> Result<(), ProfileError> {
        let e = self.entry_mut_checked(uuid, tenant_id)?;
        if e.state == MdevState::Faulted {
            return Err(ProfileError::FaultedLatched);
        }
        if e.state != MdevState::FlrPending {
            return Err(ProfileError::InvalidTransition);
        }
        e.flr_completed = true;
        Ok(())
    }

    /// Destroys a slice and reclaims VRAM, refusing active/bound slices without FLR.
    pub fn destroy(&mut self, uuid: MdevUuid, tenant_id: u32) -> Result<(), ProfileError> {
        let e = self.entry_mut_checked(uuid, tenant_id)?;
        if e.state == MdevState::Faulted {
            return Err(ProfileError::FaultedLatched);
        }
        if matches!(e.state, MdevState::Active | MdevState::Bound) {
            return Err(ProfileError::FlrRequired);
        }
        if e.state == MdevState::FlrPending && !e.flr_completed {
            return Err(ProfileError::FlrRequired);
        }
        e.state = MdevState::Destroyed;
        Ok(())
    }

    /// Absorbs a hardware/isolation fault on a slice, blocking bind and destroy.
    pub fn latch_fault(&mut self, uuid: MdevUuid, tenant_id: u32) -> Result<(), ProfileError> {
        let e = self.entry_mut_checked(uuid, tenant_id)?;
        e.state = MdevState::Faulted;
        e.flr_completed = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid(n: u8) -> MdevUuid {
        let mut b = [0x10u8; 16];
        b[15] = n;
        MdevUuid::from_bytes(b).unwrap()
    }

    #[test]
    fn uuid_parser_rejects_zero_broadcast_and_malformed() {
        assert_eq!(
            MdevUuid::parse_str("00000000-0000-0000-0000-000000000000"),
            Err(ProfileError::InvalidUuid)
        );
        assert_eq!(
            MdevUuid::parse_str("ffffffff-ffff-ffff-ffff-ffffffffffff"),
            Err(ProfileError::InvalidUuid)
        );
        assert_eq!(
            MdevUuid::parse_str("not-a-uuid"),
            Err(ProfileError::InvalidUuid)
        );
        assert!(MdevUuid::parse_str("12345678-1234-4234-8234-1234567890ab").is_ok());
    }

    #[test]
    fn budget_and_lifecycle_enforce_flr_and_fault_absorption() {
        let mut p = SlicePlanner::new(VGSP_RTX4090_TOTAL_MIB, 0).unwrap();
        let u1 = uuid(1);
        let u2 = uuid(2);
        p.create_slice(u1, 1, VgspProfile::Slice12G).unwrap();
        p.create_slice(u2, 2, VgspProfile::Slice8G).unwrap();
        assert_eq!(p.allocated_mib(), 20480);
        assert_eq!(
            p.create_slice(uuid(3), 3, VgspProfile::Slice8G),
            Err(ProfileError::BudgetExceeded)
        );
        assert_eq!(
            p.lookup_for_tenant(u1, 2),
            Err(ProfileError::CrossTenantDenied)
        );
        p.bind(u1, 1).unwrap();
        p.activate(u1, 1).unwrap();
        assert_eq!(p.destroy(u1, 1), Err(ProfileError::FlrRequired));
        p.begin_release(u1, 1).unwrap();
        assert_eq!(p.destroy(u1, 1), Err(ProfileError::FlrRequired));
        p.complete_flr(u1, 1).unwrap();
        p.destroy(u1, 1).unwrap();
        assert_eq!(p.allocated_mib(), 8192);

        p.bind(u2, 2).unwrap();
        p.latch_fault(u2, 2).unwrap();
        assert_eq!(p.activate(u2, 2), Err(ProfileError::FaultedLatched));
        assert_eq!(p.destroy(u2, 2), Err(ProfileError::FaultedLatched));
    }
}
