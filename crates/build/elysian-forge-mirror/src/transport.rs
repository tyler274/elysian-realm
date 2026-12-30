//! Clean-room HTTP transport contract, ETag/watermark store, bounded
//! exponential backoff, and deterministic mock transport (`DAB-1017`).

use std::collections::{BTreeMap, VecDeque};

use elysian_forge_schema::entities::{ContentHash, EntityId};

/// HTTP verb used by forge REST/GraphQL adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    /// Read resource or poll updates.
    Get,
    /// Create a resource or execute a GraphQL query.
    Post,
    /// Idempotent replace.
    Put,
    /// Partial update.
    Patch,
}

/// Outbound HTTP request emitted by a forge adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// HTTP verb.
    pub method: HttpMethod,
    /// Full HTTPS URL.
    pub url: String,
    /// HTTP request headers (canonical lowercase keys).
    pub headers: BTreeMap<String, String>,
    /// UTF-8 request body (JSON for REST/GraphQL).
    pub body: String,
}

/// HTTP response returned by a [`MirrorTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Numeric HTTP status code (for example `200`, `201`, `304`, `429`).
    pub status: u16,
    /// HTTP response headers (canonical lowercase keys).
    pub headers: BTreeMap<String, String>,
    /// UTF-8 response body.
    pub body: String,
}

impl HttpResponse {
    /// Convenience constructor for tests and mock responses.
    #[must_use]
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: BTreeMap::new(),
            body: body.into(),
        }
    }

    /// Inserts a lowercase header key/value pair and returns `self`.
    #[must_use]
    pub fn with_header(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.headers
            .insert(key.into().to_ascii_lowercase(), val.into());
        self
    }

    /// True for `2xx` success responses.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.status >= 200 && self.status < 300
    }

    /// True for `429` or `5xx` transient errors eligible for backoff retry.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        self.status == 429 || (self.status >= 500 && self.status < 600)
    }
}

/// Transport error returned when executing an [`HttpRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// Transient network or timeout failure eligible for retry.
    Transient(String),
    /// Non-retryable HTTP status error.
    HttpStatus {
        /// Returned HTTP status code.
        status: u16,
        /// Redacted diagnostic body snippet.
        message: String,
    },
    /// Exhausted retry budget after repeated transient failures.
    RetriesExhausted {
        /// Number of attempts executed.
        attempts: u8,
        /// Final HTTP status, if received.
        last_status: Option<u16>,
    },
    /// Blocked unconditionally at the transport layer while `shadow_mode = true`.
    ShadowWriteBlocked(String),
}

/// Abstract synchronous HTTP transport implemented by daemons and test mocks.
pub trait MirrorTransport {
    /// Executes one HTTP request against a remote forge endpoint.
    fn execute(&mut self, req: &HttpRequest) -> Result<HttpResponse, TransportError>;
}

/// Overflow-free bounded exponential backoff configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffPolicy {
    /// Initial retry delay in milliseconds.
    pub base_ms: u64,
    /// Upper bound for any single retry delay in milliseconds.
    pub max_ms: u64,
    /// Maximum total attempts including the initial try (clamped to `>= 1`).
    pub max_attempts: u8,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base_ms: 250,
            max_ms: 30_000,
            max_attempts: 4,
        }
    }
}

/// Pure scalar exponential backoff kernel matching the Verus model.
///
/// Computes `min(base_ms * 2^attempt, max_ms)` using saturating arithmetic so
/// large `attempt` counts never overflow or panic.
#[must_use]
pub const fn compute_backoff_ms(attempt: u8, base_ms: u64, max_ms: u64) -> u64 {
    if max_ms == 0 || base_ms == 0 {
        return 0;
    }
    let shift = if attempt >= 63 { 63 } else { attempt };
    let factor = 1u64 << shift;
    let raw = base_ms.saturating_mul(factor);
    if raw > max_ms { max_ms } else { raw }
}

impl BackoffPolicy {
    /// Computes delay for zero-based retry `attempt`, respecting `Retry-After`
    /// seconds when present and capped at `max_ms`.
    #[must_use]
    pub fn delay_ms(&self, attempt: u8, retry_after_secs: Option<u64>) -> u64 {
        if let Some(secs) = retry_after_secs {
            let requested = secs.saturating_mul(1_000);
            return requested.min(self.max_ms);
        }
        compute_backoff_ms(attempt, self.base_ms, self.max_ms)
    }
}

/// Cached ETag and epoch/hash watermark for one mirrored entity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatermarkEntry {
    /// Remote HTTP `ETag` header recorded on last successful sync.
    pub etag: Option<String>,
    /// Last epoch acknowledged by the remote forge.
    pub last_epoch: u64,
    /// Last content digest acknowledged by the remote forge.
    pub last_hash: ContentHash,
}

/// Keyed watermark table preventing redundant outward or inbound polls.
#[derive(Debug, Default, Clone)]
pub struct WatermarkStore {
    entries: BTreeMap<(String, EntityId), WatermarkEntry>,
}

impl WatermarkStore {
    /// Creates an empty watermark store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads the stored watermark for `(provider_key, entity_id)`.
    #[must_use]
    pub fn get(&self, provider_key: &str, entity_id: EntityId) -> Option<&WatermarkEntry> {
        self.entries.get(&(provider_key.to_owned(), entity_id))
    }

    /// Returns `true` when `(epoch, hash)` is already covered by the stored watermark.
    #[must_use]
    pub fn is_up_to_date(
        &self,
        provider_key: &str,
        entity_id: EntityId,
        epoch: u64,
        hash: ContentHash,
    ) -> bool {
        match self.get(provider_key, entity_id) {
            Some(entry) => entry.last_hash == hash && entry.last_epoch >= epoch,
            None => false,
        }
    }

    /// Records a successful synchronization watermark.
    pub fn record(
        &mut self,
        provider_key: impl Into<String>,
        entity_id: EntityId,
        etag: Option<String>,
        epoch: u64,
        hash: ContentHash,
    ) {
        self.entries.insert(
            (provider_key.into(), entity_id),
            WatermarkEntry {
                etag,
                last_epoch: epoch,
                last_hash: hash,
            },
        );
    }
}

/// Deterministic mock HTTP transport for offline unit and integration tests.
#[derive(Debug, Default)]
pub struct MockTransport {
    responses: VecDeque<Result<HttpResponse, TransportError>>,
    /// All executed requests in chronological order.
    pub recorded: Vec<HttpRequest>,
}

impl MockTransport {
    /// Creates an empty mock transport.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues a scripted HTTP response or transport error.
    pub fn enqueue(&mut self, resp: Result<HttpResponse, TransportError>) {
        self.responses.push_back(resp);
    }
}

impl MirrorTransport for MockTransport {
    fn execute(&mut self, req: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.recorded.push(req.clone());
        self.responses
            .pop_front()
            .unwrap_or_else(|| Err(TransportError::Transient("mock queue exhausted".to_owned())))
    }
}

/// Transport-layer inbound-only enforcement wrapper (`DAB-1483`).
///
/// Even if a caller bypasses the policy layer, [`ShadowOnlyTransport`] refuses
/// to forward any outbound mutating HTTP verb, mutating GraphQL payload,
/// non-HTTPS request, unregistered scope, or authoritative-ref write while
/// `shadow_mode` is enforced.
pub struct ShadowOnlyTransport<T> {
    inner: T,
    scope_id: String,
    shadow_mode: bool,
}

impl<T> ShadowOnlyTransport<T> {
    /// Wraps `inner` in an inbound-only transport bound to `scope_id`.
    #[must_use]
    pub fn new(inner: T, scope_id: impl Into<String>, shadow_mode: bool) -> Self {
        Self {
            inner,
            scope_id: scope_id.into(),
            shadow_mode,
        }
    }

    /// Returns a shared reference to the wrapped transport (for test inspection).
    #[must_use]
    pub const fn inner(&self) -> &T {
        &self.inner
    }

    /// Returns `true` when this transport enforces inbound-only shadow mode.
    #[must_use]
    pub const fn is_shadow_mode(&self) -> bool {
        self.shadow_mode
    }
}

impl<T: MirrorTransport> MirrorTransport for ShadowOnlyTransport<T> {
    fn execute(&mut self, req: &HttpRequest) -> Result<HttpResponse, TransportError> {
        crate::shadow::authorize_shadow_request(self.shadow_mode, &self.scope_id, req).map_err(
            |deny| {
                TransportError::ShadowWriteBlocked(format!(
                    "scope={} denied code={}",
                    self.scope_id,
                    deny.code()
                ))
            },
        )?;
        self.inner.execute(req)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_bounded_and_never_overflows() {
        assert_eq!(compute_backoff_ms(0, 100, 1_000), 100);
        assert_eq!(compute_backoff_ms(1, 100, 1_000), 200);
        assert_eq!(compute_backoff_ms(4, 100, 1_000), 1_000);
        assert_eq!(compute_backoff_ms(255, u64::MAX, 5_000), 5_000);
        assert_eq!(compute_backoff_ms(10, 0, 5_000), 0);
        assert_eq!(compute_backoff_ms(10, 100, 0), 0);

        let policy = BackoffPolicy {
            base_ms: 100,
            max_ms: 2_000,
            max_attempts: 3,
        };
        assert_eq!(policy.delay_ms(0, Some(10)), 2_000);
        assert_eq!(policy.delay_ms(0, Some(1)), 1_000);
    }

    #[test]
    fn watermark_store_deduplicates_epoch_and_hash() {
        let mut store = WatermarkStore::new();
        assert!(!store.is_up_to_date("github", EntityId(7), 2, ContentHash(0xAA)));
        store.record(
            "github",
            EntityId(7),
            Some("\"etag-1\"".to_owned()),
            2,
            ContentHash(0xAA),
        );
        assert!(store.is_up_to_date("github", EntityId(7), 2, ContentHash(0xAA)));
        assert!(store.is_up_to_date("github", EntityId(7), 1, ContentHash(0xAA)));
        assert!(!store.is_up_to_date("github", EntityId(7), 3, ContentHash(0xAA)));
        assert!(!store.is_up_to_date("github", EntityId(7), 2, ContentHash(0xBB)));
    }
}
