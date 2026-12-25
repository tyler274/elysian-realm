//! Lock-free packed 64-bit worker lease state machine coordinating `spawn`,
//! `checkpoint`, `rollback`, and `reap` transitions without races or ABA reuse.
//!
//! Bit layout of the packed `u64`:
//! - bits `0..3`   (`PHASE_MASK = 0x7`): [`LeasePhase`] tag (`0..=6`)
//! - bits `3..5`   (`TIER_MASK  = 0x3`): [`ContainmentTier`] tag (`0..=2`)
//! - bits `8..32`  (`GEN_MASK   = 0x00ff_ffff`): monotonic 24-bit `checkpoint_gen`
//! - bits `32..64` (`SLOT_MASK  = 0xffff_ffff`): monotonic 32-bit `worker_slot_gen`

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::SandboxError;
use crate::config::ContainmentTier;

/// Bit mask for the 3-bit [`LeasePhase`] field.
pub const PHASE_MASK: u64 = 0x7;
/// Bit shift for the 2-bit [`ContainmentTier`] field.
pub const TIER_SHIFT: u64 = 3;
/// Bit mask for the 2-bit [`ContainmentTier`] field.
pub const TIER_MASK: u64 = 0x3;
/// Bit shift for the 24-bit checkpoint generation field.
pub const CHECKPOINT_GEN_SHIFT: u64 = 8;
/// Maximum representable 24-bit checkpoint generation (`2^24 - 1`).
pub const MAX_CHECKPOINT_GEN: u32 = 0x00ff_ffff;
/// Bit shift for the 32-bit worker slot ABA generation field.
pub const SLOT_GEN_SHIFT: u64 = 32;

/// Lifecycle phase of a sandbox worker lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LeasePhase {
    /// Slot is free and has not yet been spawned.
    Empty = 0,
    /// Worker dataset and runtime are currently spawning.
    Spawning = 1,
    /// Worker is active and accepting checkpoint/rollback/reap commands.
    Active = 2,
    /// Worker is taking a ZFS snapshot checkpoint.
    Checkpointing = 3,
    /// Worker is rolling back to an earlier checkpoint generation.
    RollingBack = 4,
    /// Worker is being reaped and cleaned up.
    Reaping = 5,
    /// Absorbing terminal state: worker is fully reaped and cannot resurrect.
    Reaped = 6,
}

impl LeasePhase {
    /// Decodes a 3-bit phase tag into [`LeasePhase`].
    pub const fn from_u8(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Empty),
            1 => Some(Self::Spawning),
            2 => Some(Self::Active),
            3 => Some(Self::Checkpointing),
            4 => Some(Self::RollingBack),
            5 => Some(Self::Reaping),
            6 => Some(Self::Reaped),
            _ => None,
        }
    }

    /// Returns `true` iff `self -> target` is a valid state-machine edge.
    #[must_use]
    pub const fn can_transition_to(self, target: Self) -> bool {
        matches!(
            (self, target),
            (Self::Empty, Self::Spawning)
                | (Self::Spawning, Self::Active | Self::Reaping)
                | (
                    Self::Active,
                    Self::Checkpointing | Self::RollingBack | Self::Reaping
                )
                | (Self::Checkpointing, Self::Active)
                | (Self::RollingBack, Self::Active)
                | (Self::Reaping, Self::Reaped)
        )
    }
}

/// Unpacked snapshot of a [`WorkerLease`]'s 64-bit state word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseState {
    /// Current lifecycle phase.
    pub phase: LeasePhase,
    /// Current monotonic containment tier.
    pub tier: ContainmentTier,
    /// Current 24-bit checkpoint generation.
    pub checkpoint_gen: u32,
    /// Monotonic 32-bit slot generation preventing ABA reuse.
    pub slot_gen: u32,
}

/// Packs `(phase, tier, checkpoint_gen, slot_gen)` into a single `u64`.
#[must_use]
pub const fn pack_lease(
    phase: LeasePhase,
    tier: ContainmentTier,
    checkpoint_gen: u32,
    slot_gen: u32,
) -> u64 {
    ((slot_gen as u64) << SLOT_GEN_SHIFT)
        | (((checkpoint_gen & MAX_CHECKPOINT_GEN) as u64) << CHECKPOINT_GEN_SHIFT)
        | (((tier as u64) & TIER_MASK) << TIER_SHIFT)
        | ((phase as u64) & PHASE_MASK)
}

/// Unpacks a raw `u64` into [`LeaseState`], returning `None` for invalid tags.
#[must_use]
pub const fn unpack_lease(raw: u64) -> Option<LeaseState> {
    let phase = match LeasePhase::from_u8((raw & PHASE_MASK) as u8) {
        Some(p) => p,
        None => return None,
    };
    let tier = match ContainmentTier::from_u8(((raw >> TIER_SHIFT) & TIER_MASK) as u8) {
        Some(t) => t,
        None => return None,
    };
    let checkpoint_gen = ((raw >> CHECKPOINT_GEN_SHIFT) as u32) & MAX_CHECKPOINT_GEN;
    let slot_gen = (raw >> SLOT_GEN_SHIFT) as u32;
    Some(LeaseState {
        phase,
        tier,
        checkpoint_gen,
        slot_gen,
    })
}

/// Atomic coordinator for a single agent sandbox worker lease.
pub struct WorkerLease {
    state: AtomicU64,
}

impl Default for WorkerLease {
    fn default() -> Self {
        Self::new(0)
    }
}

impl WorkerLease {
    /// Creates a new `Empty` worker lease tagged with `slot_gen`.
    #[must_use]
    pub fn new(slot_gen: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_lease(
                LeasePhase::Empty,
                ContainmentTier::Ns,
                0,
                slot_gen,
            )),
        }
    }

    /// Reads the current unpacked lease state with `Acquire` ordering.
    #[must_use]
    pub fn load(&self) -> LeaseState {
        unpack_lease(self.state.load(Ordering::Acquire)).expect("valid packed LeaseState")
    }

    /// Claims an `Empty` lease for spawning at `tier` (`Empty -> Spawning`).
    pub fn try_begin_spawn(&self, tier: ContainmentTier) -> Result<LeaseState, SandboxError> {
        let cur_raw = self.state.load(Ordering::Acquire);
        let cur = unpack_lease(cur_raw).expect("valid packed LeaseState");
        if !cur.phase.can_transition_to(LeasePhase::Spawning) {
            return Err(SandboxError::InvalidLeaseTransition {
                from: cur.phase as u8,
                to: LeasePhase::Spawning as u8,
            });
        }
        let next_tier = cur.tier.enforce_no_downgrade(tier)?;
        let next_raw = pack_lease(LeasePhase::Spawning, next_tier, 0, cur.slot_gen);
        match self
            .state
            .compare_exchange(cur_raw, next_raw, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(unpack_lease(next_raw).expect("valid packed LeaseState")),
            Err(obs) => {
                let obs_state = unpack_lease(obs).expect("valid packed LeaseState");
                Err(SandboxError::InvalidLeaseTransition {
                    from: obs_state.phase as u8,
                    to: LeasePhase::Spawning as u8,
                })
            }
        }
    }

    /// Marks a spawning worker active (`Spawning -> Active`).
    pub fn finish_spawn(&self) -> Result<LeaseState, SandboxError> {
        self.transition_exact(LeasePhase::Spawning, LeasePhase::Active, None)
    }

    /// Escalates containment tier monotonically without downgrading (`from <= to`).
    pub fn escalate_tier(&self, target: ContainmentTier) -> Result<LeaseState, SandboxError> {
        let mut cur_raw = self.state.load(Ordering::Acquire);
        loop {
            let cur = unpack_lease(cur_raw).expect("valid packed LeaseState");
            if cur.phase == LeasePhase::Reaped || cur.phase == LeasePhase::Reaping {
                return Err(SandboxError::InvalidLeaseTransition {
                    from: cur.phase as u8,
                    to: cur.phase as u8,
                });
            }
            let next_tier = cur.tier.enforce_no_downgrade(target)?;
            let next_raw = pack_lease(cur.phase, next_tier, cur.checkpoint_gen, cur.slot_gen);
            match self.state.compare_exchange_weak(
                cur_raw,
                next_raw,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(unpack_lease(next_raw).expect("valid packed LeaseState")),
                Err(obs) => cur_raw = obs,
            }
        }
    }

    /// Begins a checkpoint (`Active -> Checkpointing`).
    pub fn try_begin_checkpoint(&self) -> Result<LeaseState, SandboxError> {
        let cur_raw = self.state.load(Ordering::Acquire);
        let cur = unpack_lease(cur_raw).expect("valid packed LeaseState");
        if !cur.phase.can_transition_to(LeasePhase::Checkpointing) {
            return Err(SandboxError::InvalidLeaseTransition {
                from: cur.phase as u8,
                to: LeasePhase::Checkpointing as u8,
            });
        }
        if cur.checkpoint_gen >= MAX_CHECKPOINT_GEN {
            return Err(SandboxError::CheckpointGenOverflow);
        }
        let next_raw = pack_lease(
            LeasePhase::Checkpointing,
            cur.tier,
            cur.checkpoint_gen,
            cur.slot_gen,
        );
        match self
            .state
            .compare_exchange(cur_raw, next_raw, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(unpack_lease(next_raw).expect("valid packed LeaseState")),
            Err(obs) => {
                let obs_state = unpack_lease(obs).expect("valid packed LeaseState");
                Err(SandboxError::InvalidLeaseTransition {
                    from: obs_state.phase as u8,
                    to: LeasePhase::Checkpointing as u8,
                })
            }
        }
    }

    /// Completes a checkpoint (`Checkpointing -> Active`, incrementing `checkpoint_gen`).
    pub fn finish_checkpoint(&self) -> Result<LeaseState, SandboxError> {
        let cur_raw = self.state.load(Ordering::Acquire);
        let cur = unpack_lease(cur_raw).expect("valid packed LeaseState");
        if cur.phase != LeasePhase::Checkpointing {
            return Err(SandboxError::InvalidLeaseTransition {
                from: cur.phase as u8,
                to: LeasePhase::Active as u8,
            });
        }
        let next_gen = cur
            .checkpoint_gen
            .checked_add(1)
            .filter(|&g| g <= MAX_CHECKPOINT_GEN)
            .ok_or(SandboxError::CheckpointGenOverflow)?;
        self.transition_exact(
            LeasePhase::Checkpointing,
            LeasePhase::Active,
            Some(next_gen),
        )
    }

    /// Begins rollback to an existing generation `target_gen <= current_gen`.
    pub fn try_begin_rollback(&self, target_gen: u32) -> Result<LeaseState, SandboxError> {
        let cur_raw = self.state.load(Ordering::Acquire);
        let cur = unpack_lease(cur_raw).expect("valid packed LeaseState");
        if !cur.phase.can_transition_to(LeasePhase::RollingBack) {
            return Err(SandboxError::InvalidLeaseTransition {
                from: cur.phase as u8,
                to: LeasePhase::RollingBack as u8,
            });
        }
        if target_gen > cur.checkpoint_gen {
            return Err(SandboxError::InvalidRollbackGeneration);
        }
        let next_raw = pack_lease(LeasePhase::RollingBack, cur.tier, target_gen, cur.slot_gen);
        match self
            .state
            .compare_exchange(cur_raw, next_raw, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(unpack_lease(next_raw).expect("valid packed LeaseState")),
            Err(obs) => {
                let obs_state = unpack_lease(obs).expect("valid packed LeaseState");
                Err(SandboxError::InvalidLeaseTransition {
                    from: obs_state.phase as u8,
                    to: LeasePhase::RollingBack as u8,
                })
            }
        }
    }

    /// Completes rollback (`RollingBack -> Active`).
    pub fn finish_rollback(&self) -> Result<LeaseState, SandboxError> {
        self.transition_exact(LeasePhase::RollingBack, LeasePhase::Active, None)
    }

    /// Begins reaping (`Spawning | Active -> Reaping`) using a single CAS loop so
    /// concurrent `Spawning -> Active` transitions cannot dodge reaping.
    pub fn try_begin_reap(&self) -> Result<LeaseState, SandboxError> {
        let mut cur_raw = self.state.load(Ordering::Acquire);
        loop {
            let cur = unpack_lease(cur_raw).expect("valid packed LeaseState");
            if !cur.phase.can_transition_to(LeasePhase::Reaping) {
                return Err(SandboxError::InvalidLeaseTransition {
                    from: cur.phase as u8,
                    to: LeasePhase::Reaping as u8,
                });
            }
            let next_raw = pack_lease(
                LeasePhase::Reaping,
                cur.tier,
                cur.checkpoint_gen,
                cur.slot_gen,
            );
            match self.state.compare_exchange_weak(
                cur_raw,
                next_raw,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(unpack_lease(next_raw).expect("valid packed LeaseState")),
                Err(obs) => cur_raw = obs,
            }
        }
    }

    /// Finalizes reaping (`Reaping -> Reaped`), sealing the slot permanently.
    pub fn finish_reap(&self) -> Result<LeaseState, SandboxError> {
        self.transition_exact(LeasePhase::Reaping, LeasePhase::Reaped, None)
    }

    fn transition_exact(
        &self,
        expected: LeasePhase,
        target: LeasePhase,
        new_gen: Option<u32>,
    ) -> Result<LeaseState, SandboxError> {
        let cur_raw = self.state.load(Ordering::Acquire);
        let cur = unpack_lease(cur_raw).expect("valid packed LeaseState");
        if cur.phase != expected || !cur.phase.can_transition_to(target) {
            return Err(SandboxError::InvalidLeaseTransition {
                from: cur.phase as u8,
                to: target as u8,
            });
        }
        let cp_gen = new_gen.unwrap_or(cur.checkpoint_gen);
        let next_raw = pack_lease(target, cur.tier, cp_gen, cur.slot_gen);
        match self
            .state
            .compare_exchange(cur_raw, next_raw, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(unpack_lease(next_raw).expect("valid packed LeaseState")),
            Err(obs) => {
                let obs_state = unpack_lease(obs).expect("valid packed LeaseState");
                Err(SandboxError::InvalidLeaseTransition {
                    from: obs_state.phase as u8,
                    to: target as u8,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_lifecycle_and_absorbing_reaped() {
        let lease = WorkerLease::new(7);
        assert_eq!(
            lease
                .try_begin_spawn(ContainmentTier::MicroVm)
                .unwrap()
                .phase,
            LeasePhase::Spawning
        );
        assert_eq!(lease.finish_spawn().unwrap().phase, LeasePhase::Active);
        assert_eq!(
            lease.escalate_tier(ContainmentTier::Ns),
            Err(SandboxError::TierDowngradeForbidden)
        );
        assert_eq!(
            lease.escalate_tier(ContainmentTier::Vtl1).unwrap().tier,
            ContainmentTier::Vtl1
        );

        lease.try_begin_checkpoint().unwrap();
        let after_cp = lease.finish_checkpoint().unwrap();
        assert_eq!(after_cp.checkpoint_gen, 1);

        assert_eq!(
            lease.try_begin_rollback(2),
            Err(SandboxError::InvalidRollbackGeneration)
        );
        assert_eq!(
            lease.try_begin_rollback(0).unwrap().phase,
            LeasePhase::RollingBack
        );
        assert_eq!(lease.finish_rollback().unwrap().checkpoint_gen, 0);

        assert_eq!(lease.try_begin_reap().unwrap().phase, LeasePhase::Reaping);
        let done = lease.finish_reap().unwrap();
        assert_eq!(done.phase, LeasePhase::Reaped);
        assert_eq!(done.slot_gen, 7);
        assert!(lease.try_begin_spawn(ContainmentTier::Vtl1).is_err());
        assert!(lease.try_begin_checkpoint().is_err());
        assert!(lease.try_begin_reap().is_err());
    }
}
