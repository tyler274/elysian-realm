//! ACP runtime coordinating mid-thread provider hot-swap and full-duplex
//! voice-dictation barge-in cancellation via [`KillSwitch`] and
//! [`ActiveRouteSlot`] (`DAB-1058`, `DAB-1055`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

use elysian_agent_guardrails::{
    ApprovalToken, CapSet, GuardrailError, KillSwitch, TokenLedger, UntrustedSource,
};
use elysian_llm_router::{
    ActiveRouteSlot, PrivacyTier, ProviderRegistry, RouteDecision, RouterError,
};

use crate::AcpError;
use crate::approval::{ApprovalEnvelope, StreamChunk, verify_and_consume_approval};
use crate::mcp::{ForwardedToolCall, McpToolRegistry};
use crate::protocol::{AcpSession, AcpSessionState};

/// Lock-free observability counters for ACP streaming, barge-in, and swaps.
pub struct AcpRuntimeMetrics {
    /// Streaming markdown chunks emitted successfully.
    pub chunks_emitted: AtomicU64,
    /// Turns cancelled due to voice-dictation barge-in or kill-switch.
    pub barge_in_cancels: AtomicU64,
    /// Completed mid-thread provider hot-swaps.
    pub swaps_completed: AtomicU64,
    /// Single-use HITL diff/tool approvals consumed.
    pub approvals_consumed: AtomicU64,
}

impl Default for AcpRuntimeMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl AcpRuntimeMetrics {
    /// Initializes all counters to zero.
    #[must_use]
    pub fn new() -> Self {
        Self {
            chunks_emitted: AtomicU64::new(0),
            barge_in_cancels: AtomicU64::new(0),
            swaps_completed: AtomicU64::new(0),
            approvals_consumed: AtomicU64::new(0),
        }
    }

    /// Reads `(chunks_emitted, barge_in_cancels, swaps_completed, approvals_consumed)`.
    #[must_use]
    pub fn snapshot(&self) -> (u64, u64, u64, u64) {
        (
            self.chunks_emitted.load(Ordering::Acquire),
            self.barge_in_cancels.load(Ordering::Acquire),
            self.swaps_completed.load(Ordering::Acquire),
            self.approvals_consumed.load(Ordering::Acquire),
        )
    }

    /// Increments `chunks_emitted`.
    pub fn record_chunk(&self) {
        self.chunks_emitted.fetch_add(1, Ordering::AcqRel);
    }

    /// Increments `barge_in_cancels`.
    pub fn record_barge_in(&self) {
        self.barge_in_cancels.fetch_add(1, Ordering::AcqRel);
    }

    /// Increments `swaps_completed`.
    pub fn record_swap(&self) {
        self.swaps_completed.fetch_add(1, Ordering::AcqRel);
    }

    /// Increments `approvals_consumed`.
    pub fn record_approval(&self) {
        self.approvals_consumed.fetch_add(1, Ordering::AcqRel);
    }
}

/// Pure scalar barge-in fence check matching the formal model.
#[must_use]
pub const fn stream_allowed(killed: bool, expected_epoch: u64, observed_epoch: u64) -> bool {
    !killed && expected_epoch == observed_epoch
}

/// Live ACP agent runtime bound to one session, guardrails ledger, MCP tool
/// registry, kill switch, and tear-free LLM route slot.
pub struct AcpRuntime {
    /// ACP session lifecycle and metadata.
    pub session: AcpSession,
    /// Single-use HITL approval token anti-replay ledger.
    pub ledger: TokenLedger,
    /// Bounded MCP tool forwarding registry.
    pub tools: McpToolRegistry,
    /// Atomic kill-switch and voice-interrupt preemption fence.
    pub kill_switch: KillSwitch,
    /// Lock-free active LLM provider route slot.
    pub route_slot: ActiveRouteSlot,
    /// Lock-free runtime metrics.
    pub metrics: AcpRuntimeMetrics,
}

impl AcpRuntime {
    /// Creates a new uninitialized runtime pinned to `initial_provider_id`.
    #[must_use]
    pub fn new(session_id: impl Into<String>, initial_provider_id: u32) -> Self {
        Self {
            session: AcpSession::new(session_id, initial_provider_id),
            ledger: TokenLedger::new(),
            tools: McpToolRegistry::new(),
            kill_switch: KillSwitch::new(),
            route_slot: ActiveRouteSlot::new(initial_provider_id),
            metrics: AcpRuntimeMetrics::new(),
        }
    }

    /// Negotiates protocol version and moves the session to `Initialized`.
    pub fn initialize(&mut self, protocol_version: &str) -> Result<(), AcpError> {
        self.session.initialize(protocol_version)
    }

    /// Starts a new prompt turn at the current voice-interrupt epoch.
    pub fn begin_turn(&mut self) -> Result<u64, AcpError> {
        let snap = self.kill_switch.snapshot();
        if snap.killed {
            return Err(GuardrailError::KillSwitchEngaged.into());
        }
        self.session.transition(AcpSessionState::Active)?;
        self.session.turn_epoch = snap.interrupt_epoch;
        self.session.next_chunk_seq = 0;
        Ok(snap.interrupt_epoch)
    }

    /// Emits one streaming markdown chunk after verifying the kill-switch and
    /// voice-dictation barge-in fence.
    pub fn emit_stream_chunk(
        &mut self,
        markdown: impl Into<String>,
        is_final: bool,
    ) -> Result<StreamChunk, AcpError> {
        if self.session.state != AcpSessionState::Active {
            return Err(AcpError::InvalidSessionTransition {
                from: self.session.state.as_u8(),
                to: AcpSessionState::Active.as_u8(),
            });
        }
        if let Err(err) = self.kill_switch.check_fence(self.session.turn_epoch) {
            self.metrics.record_barge_in();
            if matches!(err, GuardrailError::KillSwitchEngaged) {
                let _ = self.session.transition(AcpSessionState::Closed);
            } else {
                let _ = self.session.transition(AcpSessionState::Cancelled);
            }
            return Err(err.into());
        }
        let seq = self.session.next_chunk_seq;
        let next_seq = seq.checked_add(1).ok_or(AcpError::NonMonotonicChunkSeq)?;
        self.session.next_chunk_seq = next_seq;
        let chunk = StreamChunk {
            seq,
            session_id: self.session.session_id.clone(),
            turn_epoch: self.session.turn_epoch,
            markdown: markdown.into(),
            is_final,
        };
        self.metrics.record_chunk();
        if is_final {
            self.session.transition(AcpSessionState::Initialized)?;
        }
        Ok(chunk)
    }

    /// Triggers full-duplex voice-dictation barge-in: advances the interrupt
    /// epoch and cancels any active or approval-pending turn without tripping
    /// the permanent kill switch.
    pub fn voice_barge_in(&mut self) -> u64 {
        let new_epoch = self.kill_switch.voice_interrupt();
        self.metrics.record_barge_in();
        if matches!(
            self.session.state,
            AcpSessionState::Active | AcpSessionState::AwaitingApproval
        ) {
            let _ = self.session.transition(AcpSessionState::Cancelled);
        }
        new_epoch
    }

    /// Resets a cancelled turn back to `Initialized` at the latest epoch.
    pub fn resume_after_barge_in(&mut self) -> Result<u64, AcpError> {
        let snap = self.kill_switch.snapshot();
        if snap.killed {
            return Err(GuardrailError::KillSwitchEngaged.into());
        }
        self.session.transition(AcpSessionState::Initialized)?;
        self.session.turn_epoch = snap.interrupt_epoch;
        self.session.next_chunk_seq = 0;
        Ok(snap.interrupt_epoch)
    }

    /// Permanently engages the kill switch and closes the session.
    pub fn emergency_kill(&mut self) {
        self.kill_switch.trip();
        self.metrics.record_barge_in();
        let _ = self.session.transition(AcpSessionState::Closed);
    }

    /// Pauses the active turn to request HITL approval for a diff preview.
    pub fn request_diff_approval(&mut self) -> Result<(), AcpError> {
        self.kill_switch.check_fence(self.session.turn_epoch)?;
        self.session.transition(AcpSessionState::AwaitingApproval)
    }

    /// Verifies and consumes a single-use HITL diff approval token, resuming
    /// the turn to `Active` only if the kill-switch and epoch fence hold.
    pub fn complete_diff_approval(
        &mut self,
        envelope: &ApprovalEnvelope,
        granted_caps: CapSet,
        now_tick: u64,
    ) -> Result<u64, AcpError> {
        if self.session.state != AcpSessionState::AwaitingApproval {
            return Err(AcpError::InvalidSessionTransition {
                from: self.session.state.as_u8(),
                to: AcpSessionState::Active.as_u8(),
            });
        }
        if let Err(err) = self.kill_switch.check_fence(self.session.turn_epoch) {
            self.metrics.record_barge_in();
            let _ = self.session.transition(AcpSessionState::Cancelled);
            return Err(err.into());
        }
        let digest =
            verify_and_consume_approval(envelope, &mut self.ledger, granted_caps, now_tick)?;
        self.metrics.record_approval();
        self.session.transition(AcpSessionState::Active)?;
        Ok(digest)
    }

    /// Authorizes and forwards an MCP tool call after checking the barge-in fence.
    #[allow(clippy::too_many_arguments)]
    pub fn forward_mcp_tool(
        &mut self,
        tool_name: &str,
        raw_args: &str,
        source: UntrustedSource,
        granted_caps: CapSet,
        approval: Option<ApprovalToken>,
        now_tick: u64,
    ) -> Result<ForwardedToolCall, AcpError> {
        self.kill_switch.check_fence(self.session.turn_epoch)?;
        let forwarded = self.tools.authorize_forward(
            tool_name,
            raw_args,
            source,
            granted_caps,
            approval,
            &mut self.ledger,
            now_tick,
        )?;
        if approval.is_some() {
            self.metrics.record_approval();
        }
        Ok(forwarded)
    }

    /// Atomically hot-swaps the active LLM provider mid-thread after verifying
    /// eligibility against `registry` and `privacy_tier`.
    pub fn hotswap_provider(
        &mut self,
        registry: &ProviderRegistry,
        privacy_tier: PrivacyTier,
        now_s: u64,
        target_provider_id: u32,
    ) -> Result<RouteDecision, AcpError> {
        if self.session.state == AcpSessionState::Closed {
            return Err(AcpError::InvalidSessionTransition {
                from: AcpSessionState::Closed.as_u8(),
                to: AcpSessionState::Active.as_u8(),
            });
        }
        self.kill_switch.check_fence(self.session.turn_epoch)?;
        let decision = registry.select_route(privacy_tier, now_s, Some(target_provider_id))?;
        if decision.provider_id != target_provider_id {
            return Err(RouterError::PrivacyPolicyDenied.into());
        }
        let (pid, generation) = self.route_slot.swap_active(decision.provider_id);
        self.session.active_provider_id = pid;
        self.session.route_generation = generation;
        self.metrics.record_swap();
        Ok(decision)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::approval::DiffPreview;
    use crate::protocol::ACP_PROTOCOL_VERSION;
    use elysian_agent_guardrails::capability::Capability;
    use elysian_llm_router::{CredentialHandle, CredentialScope, ProviderKind};

    fn test_registry() -> ProviderRegistry {
        let mut reg = ProviderRegistry::new();
        reg.register_provider(1, ProviderKind::Ollama, "http://127.0.0.1:11434", 10, false)
            .unwrap();
        reg.register_provider(2, ProviderKind::Candle, "http://127.0.0.1:8080", 20, false)
            .unwrap();
        reg.register_provider(
            3,
            ProviderKind::OpenRouter,
            "https://openrouter.ai/api/v1",
            30,
            true,
        )
        .unwrap();
        let cred = CredentialHandle::new(
            10,
            CredentialScope::OPENROUTER | CredentialScope::PRIVATE_REPO,
            ProviderKind::OpenRouter,
            1_000,
        );
        reg.register_account(10, 3, cred).unwrap();
        reg
    }

    #[test]
    fn streaming_barge_in_and_resume_flow() {
        let mut rt = AcpRuntime::new("sess-live", 1);
        rt.initialize(ACP_PROTOCOL_VERSION).unwrap();
        let epoch0 = rt.begin_turn().unwrap();
        assert_eq!(epoch0, 0);

        let c0 = rt.emit_stream_chunk("Thinking...", false).unwrap();
        assert_eq!(c0.seq, 0);
        assert_eq!(c0.turn_epoch, 0);

        // Concurrent voice barge-in advances epoch and cancels turn cleanly.
        let epoch1 = rt.voice_barge_in();
        assert_eq!(epoch1, 1);
        assert_eq!(rt.session.state, AcpSessionState::Cancelled);

        // Resuming picks up epoch 1 and accepts streaming chunks again.
        assert_eq!(rt.resume_after_barge_in(), Ok(1));
        assert_eq!(rt.begin_turn(), Ok(1));
        let c1 = rt.emit_stream_chunk("Done.", true).unwrap();
        assert_eq!(c1.turn_epoch, 1);
        assert_eq!(rt.session.state, AcpSessionState::Initialized);
        assert_eq!(rt.metrics.snapshot(), (2, 1, 0, 0));
    }

    #[test]
    fn hotswap_mid_thread_enforces_privacy_tier_and_bumps_generation() {
        let reg = test_registry();
        let mut rt = AcpRuntime::new("sess-swap", 1);
        rt.initialize(ACP_PROTOCOL_VERSION).unwrap();
        rt.begin_turn().unwrap();

        // Local-to-local hot-swap succeeds mid-thread under LocalOnly.
        let d = rt
            .hotswap_provider(&reg, PrivacyTier::LocalOnly, 100, 2)
            .unwrap();
        assert_eq!(d.provider_id, 2);
        assert_eq!(rt.route_slot.load_active(), (2, 1));
        assert_eq!(rt.session.active_provider_id, 2);
        assert_eq!(rt.session.route_generation, 1);

        // LocalOnly refuses swapping to remote OpenRouter provider 3.
        assert_eq!(
            rt.hotswap_provider(&reg, PrivacyTier::LocalOnly, 100, 3),
            Err(AcpError::Router(RouterError::PrivacyPolicyDenied))
        );
        assert_eq!(rt.route_slot.load_active(), (2, 1));
        assert_eq!(rt.metrics.snapshot().2, 1);
    }

    #[test]
    fn diff_approval_and_kill_switch_abort() {
        let mut rt = AcpRuntime::new("sess-hitl", 1);
        rt.initialize(ACP_PROTOCOL_VERSION).unwrap();
        rt.begin_turn().unwrap();
        rt.request_diff_approval().unwrap();

        let caps = CapSet::singleton(Capability::SystemConfig);
        let diff = DiffPreview::new("hosts/cyrene/default.nix", "+foo\n", caps);
        let tok = ApprovalToken {
            token_id: 55,
            action_digest: diff.action_digest,
            approved_caps: caps,
            expires_at_tick: 100,
        };
        let env = ApprovalEnvelope {
            envelope_id: 1,
            session_id: "sess-hitl".to_owned(),
            diff,
            required_caps: caps,
            token: Some(tok),
        };

        assert!(rt.complete_diff_approval(&env, caps, 20).is_ok());
        assert_eq!(rt.session.state, AcpSessionState::Active);
        assert_eq!(rt.metrics.snapshot().3, 1);

        rt.emergency_kill();
        assert_eq!(rt.session.state, AcpSessionState::Closed);
        assert_eq!(
            rt.begin_turn(),
            Err(AcpError::Guardrail(GuardrailError::KillSwitchEngaged))
        );
    }
}
