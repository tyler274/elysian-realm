//! Idempotent canonical-outward + safe-inbound anti-loop mirroring state
//! machine and concurrent epoch fence (`DAB-1013`, `DAB-1012`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

use crate::entities::{ContentHash, EntityId};

/// Maximum forwarding hops permitted before mirror propagation stops.
pub const MAX_MIRROR_HOPS: u8 = 2;

/// Integer tag for [`MirrorOrigin::Canonical`].
pub const ORIGIN_CANONICAL: u8 = 0;
/// Integer tag for [`MirrorOrigin::MirrorBot`].
pub const ORIGIN_MIRROR_BOT: u8 = 1;
/// Integer tag for [`MirrorOrigin::ExternalUser`].
pub const ORIGIN_EXTERNAL_USER: u8 = 2;

/// Integer tag for [`SyncDirection::NoOp`].
pub const DIR_NO_OP: u8 = 0;
/// Integer tag for [`SyncDirection::CanonicalToExternal`].
pub const DIR_CANONICAL_TO_EXTERNAL: u8 = 1;
/// Integer tag for [`SyncDirection::ExternalToCanonical`].
pub const DIR_EXTERNAL_TO_CANONICAL: u8 = 2;

/// Integer tag for [`ControlPlaneEffect::None`].
pub const EFFECT_NONE: u8 = 0;
/// Integer tag for [`ControlPlaneEffect::CanonicalAllowed`].
pub const EFFECT_CANONICAL_ALLOWED: u8 = 1;

/// Origin of a mirroring event envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MirrorOrigin {
    /// Emitted directly by the canonical forge owner plane.
    Canonical = ORIGIN_CANONICAL,
    /// Emitted by an automated mirror bot (echo candidate).
    MirrorBot = ORIGIN_MIRROR_BOT,
    /// Emitted by a human or external account on a remote forge.
    ExternalUser = ORIGIN_EXTERNAL_USER,
}

/// Direction chosen by the reconciliation state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SyncDirection {
    /// Suppress emission completely.
    NoOp = DIR_NO_OP,
    /// Propagate canonical state outward to an external mirror.
    CanonicalToExternal = DIR_CANONICAL_TO_EXTERNAL,
    /// Ingest external content as untrusted data into the canonical DB.
    ExternalToCanonical = DIR_EXTERNAL_TO_CANONICAL,
}

/// Whether a reconciliation decision may notify the control plane or CI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ControlPlaneEffect {
    /// Zero control-plane or CI side effects allowed.
    None = EFFECT_NONE,
    /// Event originated canonically and may be evaluated by owner policy.
    CanonicalAllowed = EFFECT_CANONICAL_ALLOWED,
}

/// Structured explanation for a [`ReconcileDecision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReconcileReason {
    /// Suppressed because the event carried a mirror echo marker.
    EchoMarkerSuppressed,
    /// Suppressed because the event originated from the mirror bot.
    MirrorBotSuppressed,
    /// Suppressed because `hop_count >= MAX_MIRROR_HOPS`.
    HopLimitReached,
    /// Suppressed because `content_hash == last_synced_hash`.
    DuplicateHashIdempotent,
    /// Suppressed because the incoming epoch was older than canonical state.
    StaleInboundRejected,
    /// Suppressed because the external mirror already holds this or a newer epoch.
    ExternalAlreadyCurrent,
    /// Suppressed because the origin tag was unrecognized.
    UnknownOriginRejected,
    /// Propagating newer canonical state outward to the mirror.
    EmitCanonicalOutward,
    /// Ingesting newer external state strictly as untrusted display data.
    IngestExternalSafe,
}

/// Mirror event envelope evaluated by the reconciliation state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventEnvelope {
    /// Canonical entity identifier.
    pub entity_id: EntityId,
    /// Event producer class.
    pub origin: MirrorOrigin,
    /// Number of mirror hops already traversed by this event.
    pub hop_count: u8,
    /// Sync epoch carried by the incoming event.
    pub incoming_epoch: u64,
    /// Content digest of the event payload.
    pub content_hash: ContentHash,
    /// True when the payload includes the mirror loop-prevention marker.
    pub is_echo_marker: bool,
}

/// Current canonical and mirror tracking state for one entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileState {
    /// Current monotonic canonical epoch.
    pub canonical_epoch: u64,
    /// Last epoch acknowledged by the external mirror.
    pub external_epoch: u64,
    /// Content digest last synchronized between canonical and external state.
    pub last_synced_hash: ContentHash,
}

/// Output of evaluating one [`EventEnvelope`] against [`ReconcileState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileDecision {
    /// Sync direction to perform.
    pub direction: SyncDirection,
    /// Control-plane side-effect permission.
    pub control_plane_effect: ControlPlaneEffect,
    /// Explanation of the chosen transition.
    pub reason: ReconcileReason,
    /// Next hop count when emitting outward (`hop_count + 1`), or unchanged.
    pub next_hop_count: u8,
}

/// Pure scalar reconciliation kernel matching the unbounded Verus model.
///
/// Returns `(direction_code, control_plane_effect_code)`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn decide_reconcile_raw(
    origin: u8,
    is_echo_marker: bool,
    hop_count: u8,
    incoming_epoch: u64,
    canonical_epoch: u64,
    external_epoch: u64,
    content_hash: u64,
    last_synced_hash: u64,
) -> (u8, u8) {
    if is_echo_marker {
        return (DIR_NO_OP, EFFECT_NONE);
    }
    if origin == ORIGIN_MIRROR_BOT {
        return (DIR_NO_OP, EFFECT_NONE);
    }
    if hop_count >= MAX_MIRROR_HOPS {
        return (DIR_NO_OP, EFFECT_NONE);
    }
    if content_hash == last_synced_hash {
        return (DIR_NO_OP, EFFECT_NONE);
    }

    if origin == ORIGIN_CANONICAL {
        if incoming_epoch > external_epoch && incoming_epoch >= canonical_epoch {
            (DIR_CANONICAL_TO_EXTERNAL, EFFECT_CANONICAL_ALLOWED)
        } else {
            (DIR_NO_OP, EFFECT_NONE)
        }
    } else if origin == ORIGIN_EXTERNAL_USER {
        if incoming_epoch > canonical_epoch {
            (DIR_EXTERNAL_TO_CANONICAL, EFFECT_NONE)
        } else {
            (DIR_NO_OP, EFFECT_NONE)
        }
    } else {
        (DIR_NO_OP, EFFECT_NONE)
    }
}

/// Overflow-free monotonic epoch increment.
///
/// Returns `None` at `u64::MAX` instead of wrapping.
#[must_use]
pub const fn next_epoch(current: u64) -> Option<u64> {
    current.checked_add(1)
}

/// Evaluates an incoming mirror event against the current entity state.
#[must_use]
pub fn reconcile_event(state: &ReconcileState, event: &EventEnvelope) -> ReconcileDecision {
    let noop = |reason: ReconcileReason| ReconcileDecision {
        direction: SyncDirection::NoOp,
        control_plane_effect: ControlPlaneEffect::None,
        reason,
        next_hop_count: event.hop_count,
    };

    if event.is_echo_marker {
        return noop(ReconcileReason::EchoMarkerSuppressed);
    }
    if event.origin == MirrorOrigin::MirrorBot {
        return noop(ReconcileReason::MirrorBotSuppressed);
    }
    if event.hop_count >= MAX_MIRROR_HOPS {
        return noop(ReconcileReason::HopLimitReached);
    }
    if event.content_hash == state.last_synced_hash {
        return noop(ReconcileReason::DuplicateHashIdempotent);
    }

    match event.origin {
        MirrorOrigin::Canonical => {
            if event.incoming_epoch > state.external_epoch
                && event.incoming_epoch >= state.canonical_epoch
            {
                ReconcileDecision {
                    direction: SyncDirection::CanonicalToExternal,
                    control_plane_effect: ControlPlaneEffect::CanonicalAllowed,
                    reason: ReconcileReason::EmitCanonicalOutward,
                    next_hop_count: event.hop_count.saturating_add(1),
                }
            } else {
                noop(ReconcileReason::ExternalAlreadyCurrent)
            }
        }
        MirrorOrigin::ExternalUser => {
            if event.incoming_epoch > state.canonical_epoch {
                ReconcileDecision {
                    direction: SyncDirection::ExternalToCanonical,
                    control_plane_effect: ControlPlaneEffect::None,
                    reason: ReconcileReason::IngestExternalSafe,
                    next_hop_count: event.hop_count.saturating_add(1),
                }
            } else {
                noop(ReconcileReason::StaleInboundRejected)
            }
        }
        MirrorOrigin::MirrorBot => noop(ReconcileReason::MirrorBotSuppressed),
    }
}

/// Lock-free monotonic epoch fence coordinating concurrent mirror workers.
///
/// Ensures at most one worker claims each `expected_prev -> expected_prev + 1`
/// mirror transition and that the observed high-water epoch never regresses.
pub struct MirrorFence {
    epoch: AtomicU64,
}

impl MirrorFence {
    /// Creates a new fence initialized to `initial_epoch`.
    #[must_use]
    pub fn new(initial_epoch: u64) -> Self {
        Self {
            epoch: AtomicU64::new(initial_epoch),
        }
    }

    /// Reads the current high-water epoch with acquire ordering.
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Atomically claims the next epoch after `expected_prev`.
    ///
    /// Returns `Some(expected_prev + 1)` to the single winning worker, or
    /// `None` if another worker already advanced the fence or if `expected_prev`
    /// is `u64::MAX`.
    pub fn try_claim_epoch(&self, expected_prev: u64) -> Option<u64> {
        let next = next_epoch(expected_prev)?;
        match self
            .epoch
            .compare_exchange(expected_prev, next, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Some(next),
            Err(_) => None,
        }
    }

    /// Monotonically advances the high-water epoch to at least `candidate`.
    ///
    /// Returns the previous stored value.
    pub fn advance_high_water(&self, candidate: u64) -> u64 {
        self.epoch.fetch_max(candidate, Ordering::AcqRel)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn sample_state() -> ReconcileState {
        ReconcileState {
            canonical_epoch: 5,
            external_epoch: 4,
            last_synced_hash: ContentHash(0xAAAA),
        }
    }

    #[test]
    fn echo_marker_and_bot_events_are_suppressed() {
        let state = sample_state();
        let echo = EventEnvelope {
            entity_id: EntityId(1),
            origin: MirrorOrigin::Canonical,
            hop_count: 0,
            incoming_epoch: 6,
            content_hash: ContentHash(0xBBBB),
            is_echo_marker: true,
        };
        assert_eq!(
            reconcile_event(&state, &echo).reason,
            ReconcileReason::EchoMarkerSuppressed
        );

        let bot = EventEnvelope {
            origin: MirrorOrigin::MirrorBot,
            is_echo_marker: false,
            ..echo
        };
        let decision = reconcile_event(&state, &bot);
        assert_eq!(decision.direction, SyncDirection::NoOp);
        assert_eq!(decision.control_plane_effect, ControlPlaneEffect::None);
        assert_eq!(decision.reason, ReconcileReason::MirrorBotSuppressed);
    }

    #[test]
    fn hop_limit_and_duplicate_hash_prevent_loops() {
        let state = sample_state();
        let at_limit = EventEnvelope {
            entity_id: EntityId(1),
            origin: MirrorOrigin::Canonical,
            hop_count: MAX_MIRROR_HOPS,
            incoming_epoch: 6,
            content_hash: ContentHash(0xBBBB),
            is_echo_marker: false,
        };
        assert_eq!(
            reconcile_event(&state, &at_limit).reason,
            ReconcileReason::HopLimitReached
        );

        let dup = EventEnvelope {
            hop_count: 0,
            content_hash: state.last_synced_hash,
            ..at_limit
        };
        assert_eq!(
            reconcile_event(&state, &dup).reason,
            ReconcileReason::DuplicateHashIdempotent
        );
    }

    #[test]
    fn canonical_outward_and_safe_inbound_semantics() {
        let state = sample_state();
        let canonical = EventEnvelope {
            entity_id: EntityId(1),
            origin: MirrorOrigin::Canonical,
            hop_count: 0,
            incoming_epoch: 6,
            content_hash: ContentHash(0xCCCC),
            is_echo_marker: false,
        };
        let out = reconcile_event(&state, &canonical);
        assert_eq!(out.direction, SyncDirection::CanonicalToExternal);
        assert_eq!(
            out.control_plane_effect,
            ControlPlaneEffect::CanonicalAllowed
        );
        assert_eq!(out.next_hop_count, 1);

        let inbound = EventEnvelope {
            origin: MirrorOrigin::ExternalUser,
            incoming_epoch: 7,
            content_hash: ContentHash(0xDDDD),
            ..canonical
        };
        let inn = reconcile_event(&state, &inbound);
        assert_eq!(inn.direction, SyncDirection::ExternalToCanonical);
        assert_eq!(inn.control_plane_effect, ControlPlaneEffect::None);
        assert_eq!(inn.reason, ReconcileReason::IngestExternalSafe);

        let stale = EventEnvelope {
            incoming_epoch: 5,
            ..inbound
        };
        let stale_dec = reconcile_event(&state, &stale);
        assert_eq!(stale_dec.direction, SyncDirection::NoOp);
        assert_eq!(stale_dec.reason, ReconcileReason::StaleInboundRejected);
    }

    #[test]
    fn mirror_fence_claims_once_and_never_overflows() {
        let fence = MirrorFence::new(10);
        assert_eq!(fence.try_claim_epoch(10), Some(11));
        assert_eq!(fence.try_claim_epoch(10), None);
        assert_eq!(fence.current_epoch(), 11);
        assert_eq!(fence.advance_high_water(9), 11);
        assert_eq!(fence.current_epoch(), 11);
        assert_eq!(fence.advance_high_water(15), 11);
        assert_eq!(fence.current_epoch(), 15);
        assert_eq!(next_epoch(u64::MAX), None);
    }
}
