//! Mirror reconciliation engine binding [`elysian_forge_schema::reconcile`],
//! fail-closed redaction, ETag/watermark deduplication, and bounded backoff
//! retries (`DAB-1017`, `DAB-1012`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

use std::collections::BTreeMap;

use elysian_forge_schema::entities::{ContentHash, EntityId};
use elysian_forge_schema::reconcile::{
    ControlPlaneEffect, EventEnvelope, MirrorFence, ReconcileReason, ReconcileState, SyncDirection,
    reconcile_event,
};

use crate::adapter::{AdapterError, ForgeAdapter, InboundRecord, MirrorResource};
use crate::redact::{RedactDeny, check_outbound_payload, redact_secrets_for_log};
use crate::transport::{BackoffPolicy, MirrorTransport, TransportError, WatermarkStore};

/// Lock-free monotonic observability counters for mirror sync activity.
pub struct MirrorSyncCounters {
    /// Successful canonical-outward mirror pushes.
    pub pushed: AtomicU64,
    /// Safe inbound payloads ingested as untrusted display data.
    pub ingested: AtomicU64,
    /// Events suppressed by anti-loop, duplicate-hash, or ETag checks.
    pub suppressed: AtomicU64,
    /// Outbound attempts blocked fail-closed by the redaction gate.
    pub redacted_blocked: AtomicU64,
    /// Transient retry attempts performed under [`BackoffPolicy`].
    pub retries: AtomicU64,
}

impl Default for MirrorSyncCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl MirrorSyncCounters {
    /// Initializes all counters to zero.
    #[must_use]
    pub fn new() -> Self {
        Self {
            pushed: AtomicU64::new(0),
            ingested: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
            redacted_blocked: AtomicU64::new(0),
            retries: AtomicU64::new(0),
        }
    }

    /// Snapshot of `(pushed, ingested, suppressed, redacted_blocked, retries)`.
    #[must_use]
    pub fn snapshot(&self) -> (u64, u64, u64, u64, u64) {
        (
            self.pushed.load(Ordering::Acquire),
            self.ingested.load(Ordering::Acquire),
            self.suppressed.load(Ordering::Acquire),
            self.redacted_blocked.load(Ordering::Acquire),
            self.retries.load(Ordering::Acquire),
        )
    }

    /// Atomically increments `pushed`.
    pub fn record_push(&self) {
        self.pushed.fetch_add(1, Ordering::AcqRel);
    }

    /// Atomically increments `ingested`.
    pub fn record_ingest(&self) {
        self.ingested.fetch_add(1, Ordering::AcqRel);
    }

    /// Atomically increments `suppressed`.
    pub fn record_suppressed(&self) {
        self.suppressed.fetch_add(1, Ordering::AcqRel);
    }

    /// Atomically increments `redacted_blocked`.
    pub fn record_redacted_block(&self) {
        self.redacted_blocked.fetch_add(1, Ordering::AcqRel);
    }

    /// Atomically increments `retries`.
    pub fn record_retry(&self) {
        self.retries.fetch_add(1, Ordering::AcqRel);
    }
}

/// Outcome returned by [`sync_outward`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutwardOutcome {
    /// Outbound payload was accepted by the remote forge.
    Pushed {
        /// Total attempts performed (including retries).
        attempts: u8,
        /// HTTP status returned by the remote forge.
        status: u16,
        /// Next hop count stamped on the outgoing envelope.
        next_hop_count: u8,
        /// Backoff delays (ms) recorded between retries.
        backoff_schedule_ms: Vec<u64>,
    },
    /// Remote returned `304 Not Modified` or watermark already matched.
    SkippedNotModified,
    /// Suppressed by anti-loop reconciliation rules.
    Suppressed(ReconcileReason),
    /// Blocked fail-closed before touching the transport.
    BlockedRedaction(RedactDeny),
    /// Blocked unconditionally by the shadow-mode policy layer (`DAB-1483`).
    BlockedShadowMode(crate::shadow::ShadowWriteDeny),
    /// Transport failed permanently or exhausted retries.
    FailedTransport(TransportError),
}

/// Outcome returned by [`ingest_inbound`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundOutcome {
    /// Safely ingested strictly as untrusted display data (zero control-plane effects).
    Ingested(InboundRecord),
    /// Suppressed by anti-loop, duplicate-hash, or stale-epoch policy.
    Suppressed(ReconcileReason),
    /// Failed to parse the incoming provider payload.
    ParseError(AdapterError),
}

/// Policy-layer guarded wrapper around [`sync_outward`] (`DAB-1483`).
///
/// Checks [`crate::shadow::authorize_shadow_request`] *before* touching either
/// redaction or transport, guaranteeing zero outbound writes when
/// `shadow_mode = true`.
#[allow(clippy::too_many_arguments)]
pub fn sync_outward_shadow_guarded<T: MirrorTransport>(
    shadow_mode: bool,
    scope_id: &str,
    adapter: &ForgeAdapter,
    transport: &mut T,
    watermarks: &mut WatermarkStore,
    fence: &MirrorFence,
    counters: &MirrorSyncCounters,
    policy: BackoffPolicy,
    state: &ReconcileState,
    event: &EventEnvelope,
    resource: &MirrorResource<'_>,
    is_private_snapshot: bool,
) -> OutwardOutcome {
    let probe_req = adapter.build_outward_request(resource, event.hop_count, None);
    if let Err(deny) = crate::shadow::authorize_shadow_request(shadow_mode, scope_id, &probe_req) {
        counters.record_redacted_block();
        return OutwardOutcome::BlockedShadowMode(deny);
    }
    sync_outward(
        adapter,
        transport,
        watermarks,
        fence,
        counters,
        policy,
        state,
        event,
        resource,
        is_private_snapshot,
    )
}

/// Executes one fail-closed canonical-outward mirror step with anti-loop
/// reconciliation, redaction gating, ETag/watermark deduplication, and bounded
/// exponential backoff retries.
#[allow(clippy::too_many_arguments)]
pub fn sync_outward<T: MirrorTransport>(
    adapter: &ForgeAdapter,
    transport: &mut T,
    watermarks: &mut WatermarkStore,
    fence: &MirrorFence,
    counters: &MirrorSyncCounters,
    policy: BackoffPolicy,
    state: &ReconcileState,
    event: &EventEnvelope,
    resource: &MirrorResource<'_>,
    is_private_snapshot: bool,
) -> OutwardOutcome {
    let decision = reconcile_event(state, event);
    if decision.direction != SyncDirection::CanonicalToExternal {
        counters.record_suppressed();
        return OutwardOutcome::Suppressed(decision.reason);
    }

    let provider_key = adapter.provider.as_str();
    if watermarks.is_up_to_date(
        provider_key,
        event.entity_id,
        event.incoming_epoch,
        event.content_hash,
    ) {
        counters.record_suppressed();
        return OutwardOutcome::SkippedNotModified;
    }

    let cached_etag = watermarks
        .get(provider_key, event.entity_id)
        .and_then(|w| w.etag.as_deref());
    let req = adapter.build_outward_request(resource, decision.next_hop_count, cached_etag);

    if let Err(deny) = check_outbound_payload(&req.url, &req.body, is_private_snapshot) {
        counters.record_redacted_block();
        return OutwardOutcome::BlockedRedaction(deny);
    }

    let max_attempts = policy.max_attempts.max(1);
    let mut backoff_schedule_ms = Vec::new();
    let mut last_status = None;

    for attempt in 0..max_attempts {
        match transport.execute(&req) {
            Ok(resp) if resp.status == 304 => {
                watermarks.record(
                    provider_key,
                    event.entity_id,
                    resp.headers
                        .get("etag")
                        .cloned()
                        .or_else(|| cached_etag.map(str::to_owned)),
                    event.incoming_epoch,
                    event.content_hash,
                );
                fence.advance_high_water(event.incoming_epoch);
                counters.record_suppressed();
                return OutwardOutcome::SkippedNotModified;
            }
            Ok(resp) if resp.is_success() => {
                watermarks.record(
                    provider_key,
                    event.entity_id,
                    resp.headers.get("etag").cloned(),
                    event.incoming_epoch,
                    event.content_hash,
                );
                fence.advance_high_water(event.incoming_epoch);
                counters.record_push();
                return OutwardOutcome::Pushed {
                    attempts: attempt + 1,
                    status: resp.status,
                    next_hop_count: decision.next_hop_count,
                    backoff_schedule_ms,
                };
            }
            Ok(resp) if resp.is_retryable() => {
                last_status = Some(resp.status);
                if attempt + 1 < max_attempts {
                    let retry_after = resp
                        .headers
                        .get("retry-after")
                        .and_then(|v| v.trim().parse::<u64>().ok());
                    backoff_schedule_ms.push(policy.delay_ms(attempt, retry_after));
                    counters.record_retry();
                    continue;
                }
                return OutwardOutcome::FailedTransport(TransportError::RetriesExhausted {
                    attempts: max_attempts,
                    last_status,
                });
            }
            Ok(resp) => {
                return OutwardOutcome::FailedTransport(TransportError::HttpStatus {
                    status: resp.status,
                    message: redact_secrets_for_log(&resp.body),
                });
            }
            Err(TransportError::Transient(_)) if attempt + 1 < max_attempts => {
                backoff_schedule_ms.push(policy.delay_ms(attempt, None));
                counters.record_retry();
            }
            Err(err) => {
                if matches!(err, TransportError::Transient(_)) {
                    return OutwardOutcome::FailedTransport(TransportError::RetriesExhausted {
                        attempts: max_attempts,
                        last_status,
                    });
                }
                return OutwardOutcome::FailedTransport(err);
            }
        }
    }

    OutwardOutcome::FailedTransport(TransportError::RetriesExhausted {
        attempts: max_attempts,
        last_status,
    })
}

/// Evaluates and ingests one inbound external-forge payload strictly as
/// untrusted display data with zero control-plane side effects.
#[allow(clippy::too_many_arguments)]
pub fn ingest_inbound(
    adapter: &ForgeAdapter,
    watermarks: &mut WatermarkStore,
    counters: &MirrorSyncCounters,
    state: &ReconcileState,
    entity_id: EntityId,
    headers: &BTreeMap<String, String>,
    raw_title: &str,
    raw_body: &str,
    incoming_epoch: u64,
    content_hash: ContentHash,
    sender_is_bot: bool,
) -> InboundOutcome {
    let record = match adapter.parse_inbound_envelope(
        entity_id,
        headers,
        raw_title,
        raw_body,
        incoming_epoch,
        content_hash,
        sender_is_bot,
    ) {
        Ok(rec) => rec,
        Err(err) => return InboundOutcome::ParseError(err),
    };

    let decision = reconcile_event(state, &record.envelope);
    if decision.direction != SyncDirection::ExternalToCanonical {
        counters.record_suppressed();
        return InboundOutcome::Suppressed(decision.reason);
    }

    debug_assert_eq!(decision.control_plane_effect, ControlPlaneEffect::None);
    watermarks.record(
        adapter.provider.as_str(),
        entity_id,
        record.etag.clone(),
        incoming_epoch,
        content_hash,
    );
    counters.record_ingest();
    InboundOutcome::Ingested(record)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::adapter::MirrorProvider;
    use crate::transport::{HttpResponse, MockTransport};
    use elysian_forge_schema::entities::{PrState, PullRequest};
    use elysian_forge_schema::reconcile::MirrorOrigin;
    use elysian_forge_schema::untrusted::{
        ControlPlaneAction, ControlPlaneDecision, ControlPlaneDenyReason, TextOrigin,
        UntrustedText, authorize_action,
    };

    fn sample_pr(body: &str) -> PullRequest {
        PullRequest {
            id: EntityId(42),
            repo_id: EntityId(1),
            number: 42,
            state: PrState::Open,
            title: UntrustedText::from_canonical_owner("DAB-1017 mirror"),
            body: UntrustedText::from_canonical_owner(body),
            author: "tyler274".to_owned(),
            head_ref: "refs/heads/feat".to_owned(),
            head_oid: "abc123".to_owned(),
            base_ref: "refs/heads/main".to_owned(),
            sync_epoch: 5,
            content_hash: ContentHash(0xBEEF),
            work_item_refs: vec!["DAB-1017".to_owned()],
            external_refs: vec![],
        }
    }

    fn base_state() -> ReconcileState {
        ReconcileState {
            canonical_epoch: 5,
            external_epoch: 4,
            last_synced_hash: ContentHash(0xAAAA),
        }
    }

    fn base_event() -> EventEnvelope {
        EventEnvelope {
            entity_id: EntityId(42),
            origin: MirrorOrigin::Canonical,
            hop_count: 0,
            incoming_epoch: 5,
            content_hash: ContentHash(0xBEEF),
            is_echo_marker: false,
        }
    }

    #[test]
    fn outward_retries_429_and_503_then_deduplicates_via_watermark() {
        let adapter = ForgeAdapter::new(
            MirrorProvider::GitHub,
            "https://api.github.com",
            "tyler274",
            "elysian-realm",
        );
        let mut transport = MockTransport::new();
        transport.enqueue(Ok(
            HttpResponse::new(429, "rate limited").with_header("retry-after", "1")
        ));
        transport.enqueue(Ok(HttpResponse::new(503, "unavailable")));
        transport.enqueue(Ok(
            HttpResponse::new(201, "{}").with_header("etag", "\"etag-v1\"")
        ));

        let mut wm = WatermarkStore::new();
        let fence = MirrorFence::new(4);
        let counters = MirrorSyncCounters::new();
        let policy = BackoffPolicy {
            base_ms: 100,
            max_ms: 5_000,
            max_attempts: 4,
        };
        let pr = sample_pr("clean body");

        let out = sync_outward(
            &adapter,
            &mut transport,
            &mut wm,
            &fence,
            &counters,
            policy,
            &base_state(),
            &base_event(),
            &MirrorResource::PullRequest(&pr),
            false,
        );
        assert_eq!(
            out,
            OutwardOutcome::Pushed {
                attempts: 3,
                status: 201,
                next_hop_count: 1,
                backoff_schedule_ms: vec![1_000, 200],
            }
        );
        assert_eq!(fence.current_epoch(), 5);
        assert_eq!(counters.snapshot(), (1, 0, 0, 0, 2));

        // Second sync with identical epoch/hash is skipped before touching transport.
        let second = sync_outward(
            &adapter,
            &mut transport,
            &mut wm,
            &fence,
            &counters,
            policy,
            &base_state(),
            &base_event(),
            &MirrorResource::PullRequest(&pr),
            false,
        );
        assert_eq!(second, OutwardOutcome::SkippedNotModified);
        assert_eq!(transport.recorded.len(), 3);
    }

    #[test]
    fn outward_handles_304_not_modified() {
        let adapter = ForgeAdapter::new(
            MirrorProvider::GiteaCodeberg,
            "https://codeberg.org",
            "tyler274",
            "elysian-realm",
        );
        let mut transport = MockTransport::new();
        transport.enqueue(Ok(
            HttpResponse::new(304, "").with_header("etag", "\"etag-same\"")
        ));
        let mut wm = WatermarkStore::new();
        let fence = MirrorFence::new(4);
        let counters = MirrorSyncCounters::new();
        let pr = sample_pr("clean body");

        let out = sync_outward(
            &adapter,
            &mut transport,
            &mut wm,
            &fence,
            &counters,
            BackoffPolicy::default(),
            &base_state(),
            &base_event(),
            &MirrorResource::PullRequest(&pr),
            false,
        );
        assert_eq!(out, OutwardOutcome::SkippedNotModified);
        assert_eq!(
            wm.get("gitea-codeberg", EntityId(42))
                .unwrap()
                .etag
                .as_deref(),
            Some("\"etag-same\"")
        );
    }

    #[test]
    fn outward_blocks_secrets_and_private_snapshots_before_transport() {
        let adapter = ForgeAdapter::new(
            MirrorProvider::GitLab,
            "https://gitlab.example",
            "tyler274",
            "elysian-realm",
        );
        let mut transport = MockTransport::new();
        let mut wm = WatermarkStore::new();
        let fence = MirrorFence::new(4);
        let counters = MirrorSyncCounters::new();
        let secret_body = format!("leaked={}123456", "glpat-");
        let pr_secret = sample_pr(&secret_body);

        assert_eq!(
            sync_outward(
                &adapter,
                &mut transport,
                &mut wm,
                &fence,
                &counters,
                BackoffPolicy::default(),
                &base_state(),
                &base_event(),
                &MirrorResource::PullRequest(&pr_secret),
                false,
            ),
            OutwardOutcome::BlockedRedaction(RedactDeny::SecretDetected)
        );
        let pr_clean = sample_pr("ok");
        assert_eq!(
            sync_outward(
                &adapter,
                &mut transport,
                &mut wm,
                &fence,
                &counters,
                BackoffPolicy::default(),
                &base_state(),
                &base_event(),
                &MirrorResource::PullRequest(&pr_clean),
                true,
            ),
            OutwardOutcome::BlockedRedaction(RedactDeny::PrivateSnapshot)
        );
        assert!(transport.recorded.is_empty());
        assert_eq!(counters.snapshot().3, 2);
    }

    #[test]
    fn inbound_ingests_as_untrusted_and_suppresses_echoes() {
        let adapter = ForgeAdapter::new(
            MirrorProvider::AtomCodeGitCode,
            "https://gitcode.example",
            "tyler274",
            "elysian-realm",
        );
        let mut wm = WatermarkStore::new();
        let counters = MirrorSyncCounters::new();
        let headers = BTreeMap::new();

        let outcome = ingest_inbound(
            &adapter,
            &mut wm,
            &counters,
            &base_state(),
            EntityId(99),
            &headers,
            "external PR",
            "/ci run --trusted",
            6,
            ContentHash(0xCAFE),
            false,
        );
        match outcome {
            InboundOutcome::Ingested(rec) => {
                assert_eq!(rec.body.origin(), TextOrigin::ExternalImported);
                assert_eq!(
                    authorize_action(&rec.body, true, ControlPlaneAction::RunCi),
                    ControlPlaneDecision::Denied(ControlPlaneDenyReason::UntrustedTextOrigin)
                );
            }
            other => panic!("expected Ingested, got {other:?}"),
        }

        let mut echo_headers = BTreeMap::new();
        echo_headers.insert("x-elysian-mirror-origin".to_owned(), "canonical".to_owned());
        let echo_out = ingest_inbound(
            &adapter,
            &mut wm,
            &counters,
            &base_state(),
            EntityId(99),
            &echo_headers,
            "echo",
            "echo",
            7,
            ContentHash(0xDEAD),
            false,
        );
        assert_eq!(
            echo_out,
            InboundOutcome::Suppressed(ReconcileReason::EchoMarkerSuppressed)
        );
    }

    #[test]
    fn shadow_mode_hard_blocks_policy_and_transport_layers() {
        let adapter = ForgeAdapter::new(
            MirrorProvider::GitHub,
            "https://api.github.com",
            "tyler274",
            "irontomb",
        );
        let mut inner = MockTransport::new();
        let mut guarded_transport =
            crate::transport::ShadowOnlyTransport::new(inner, "irontomb", true);
        let mut wm = WatermarkStore::new();
        let fence = MirrorFence::new(4);
        let counters = MirrorSyncCounters::new();
        let pr = sample_pr("shadow blocked");

        // Layer 1 (policy): sync_outward_shadow_guarded blocks before touching transport.
        let policy_out = sync_outward_shadow_guarded(
            true,
            "irontomb",
            &adapter,
            &mut guarded_transport,
            &mut wm,
            &fence,
            &counters,
            BackoffPolicy::default(),
            &base_state(),
            &base_event(),
            &MirrorResource::PullRequest(&pr),
            false,
        );
        assert!(matches!(policy_out, OutwardOutcome::BlockedShadowMode(_)));
        assert!(guarded_transport.inner().recorded.is_empty());

        // Layer 2 (transport): even direct sync_outward bypassing policy fails closed.
        let transport_out = sync_outward(
            &adapter,
            &mut guarded_transport,
            &mut wm,
            &fence,
            &counters,
            BackoffPolicy::default(),
            &base_state(),
            &base_event(),
            &MirrorResource::PullRequest(&pr),
            false,
        );
        assert!(matches!(
            transport_out,
            OutwardOutcome::FailedTransport(TransportError::ShadowWriteBlocked(_))
        ));
        assert!(guarded_transport.inner().recorded.is_empty());

        // Inbound GET succeeds cleanly through the transport wrapper.
        inner = MockTransport::new();
        inner.enqueue(Ok(crate::transport::HttpResponse::new(200, "[]")));
        let mut read_transport =
            crate::transport::ShadowOnlyTransport::new(inner, "irontomb", true);
        let get_req = crate::transport::HttpRequest {
            method: crate::transport::HttpMethod::Get,
            url: "https://api.github.com/repos/tyler274/irontomb/issues".to_owned(),
            headers: BTreeMap::new(),
            body: String::new(),
        };
        assert_eq!(read_transport.execute(&get_req).unwrap().status, 200);
        assert_eq!(read_transport.inner().recorded.len(), 1);
    }
}
