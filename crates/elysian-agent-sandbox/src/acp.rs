//! `elysian-acp-agent` swarm lifecycle hook envelopes with monotonic sequence
//! validation and strict allowlist enforcement.

use crate::SandboxError;
use crate::config::ContainmentTier;
use crate::validate::{validate_snapshot_label, validate_worker_id};

/// Lifecycle hook kind emitted to the `elysian-acp-agent` swarm coordinator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpHookKind {
    /// Worker sandbox spawned.
    Spawn,
    /// Worker ZFS snapshot created.
    Checkpoint,
    /// Worker ZFS dataset rolled back to a snapshot.
    Rollback,
    /// Worker ZFS diff requested between snapshots.
    Diff,
    /// Worker sandbox reaped.
    Reap,
}

impl AcpHookKind {
    /// Returns the JSON-RPC 2.0 notification method name.
    #[must_use]
    pub const fn method(self) -> &'static str {
        match self {
            Self::Spawn => "elysian/sandbox.spawn",
            Self::Checkpoint => "elysian/sandbox.checkpoint",
            Self::Rollback => "elysian/sandbox.rollback",
            Self::Diff => "elysian/sandbox.diff",
            Self::Reap => "elysian/sandbox.reap",
        }
    }
}

/// Validated JSON-RPC 2.0 notification envelope for ACP swarm lifecycle events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpHookEnvelope {
    /// Strictly monotonic sequence number.
    pub seq: u64,
    /// Hook event kind.
    pub kind: AcpHookKind,
    /// Validated worker identifier.
    pub worker_id: String,
    /// Containment tier of the worker.
    pub tier: ContainmentTier,
    /// Optional validated snapshot label.
    pub snapshot_label: Option<String>,
}

impl AcpHookEnvelope {
    /// Builds a validated hook envelope.
    pub fn new(
        seq: u64,
        kind: AcpHookKind,
        worker_id: &str,
        tier: ContainmentTier,
        snapshot_label: Option<&str>,
    ) -> Result<Self, SandboxError> {
        let worker_id = validate_worker_id(worker_id)?.to_owned();
        let snapshot_label = match snapshot_label {
            Some(label) => Some(validate_snapshot_label(label)?.to_owned()),
            None => None,
        };
        Ok(Self {
            seq,
            kind,
            worker_id,
            tier,
            snapshot_label,
        })
    }

    /// Serializes the envelope as a compact JSON-RPC 2.0 notification string.
    /// All string fields are strictly allowlisted ASCII, so JSON escaping cannot
    /// introduce quotes, backslashes, or control characters.
    #[must_use]
    pub fn to_json_rpc(&self) -> String {
        let snap = match &self.snapshot_label {
            Some(s) => format!("\"{s}\""),
            None => String::from("null"),
        };
        format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"{method}\",\"params\":{{\"seq\":{seq},\"worker_id\":\"{worker}\",\"tier\":\"{tier}\",\"snapshot\":{snap}}}}}",
            method = self.kind.method(),
            seq = self.seq,
            worker = self.worker_id,
            tier = self.tier.as_str(),
        )
    }
}

/// Monotonic sequence validator preventing replayed or out-of-order ACP hooks.
#[derive(Clone, Debug, Default)]
pub struct AcpHookSequence {
    last_seq: u64,
}

impl AcpHookSequence {
    /// Creates a new hook sequence tracker starting before sequence `1`.
    #[must_use]
    pub const fn new() -> Self {
        Self { last_seq: 0 }
    }

    /// Accepts `envelope` iff `envelope.seq > last_seq`.
    pub fn accept(&mut self, envelope: &AcpHookEnvelope) -> Result<(), SandboxError> {
        if envelope.seq <= self.last_seq {
            return Err(SandboxError::NonMonotonicHookSeq);
        }
        self.last_seq = envelope.seq;
        Ok(())
    }

    /// Returns the last accepted sequence number.
    #[must_use]
    pub const fn last_seq(&self) -> u64 {
        self.last_seq
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_hook_sequence_rejects_replay() {
        let mut bus = AcpHookSequence::new();
        let e1 = AcpHookEnvelope::new(
            1,
            AcpHookKind::Spawn,
            "worker-1",
            ContainmentTier::MicroVm,
            None,
        )
        .unwrap();
        let e2 = AcpHookEnvelope::new(
            2,
            AcpHookKind::Checkpoint,
            "worker-1",
            ContainmentTier::MicroVm,
            Some("cp1"),
        )
        .unwrap();
        let e_replay = AcpHookEnvelope::new(
            2,
            AcpHookKind::Reap,
            "worker-1",
            ContainmentTier::MicroVm,
            None,
        )
        .unwrap();
        assert!(bus.accept(&e1).is_ok());
        assert!(bus.accept(&e2).is_ok());
        assert_eq!(
            bus.accept(&e_replay),
            Err(SandboxError::NonMonotonicHookSeq)
        );
        assert!(
            e2.to_json_rpc()
                .contains("\"method\":\"elysian/sandbox.checkpoint\"")
        );
        assert!(e2.to_json_rpc().contains("\"snapshot\":\"cp1\""));
    }
}
