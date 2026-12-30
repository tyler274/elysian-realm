//! Inbound-only multi-repo shadow sync policy, lock-free kill-switch gate,
//! and parity summary reporting (`DAB-1483`, `[M29.3]`).
//!
//! Enforces the Wave 81 Authoritative Safety Guardrail: Linear, GitHub, and
//! upstream C git remain 100% authoritative. When `shadow_mode = true`, ALL
//! outbound writes (mutating HTTP verbs, mutating GraphQL operations, and
//! authoritative ref/state updates) are hard-blocked at both this policy layer
//! and the transport layer ([`crate::transport::ShadowOnlyTransport`]).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU8, Ordering};

use crate::transport::{HttpMethod, HttpRequest};

/// Decision code: read-only inbound poll allowed.
pub const SHADOW_ALLOW_READ: u8 = 0;
/// Decision code: outbound mutating verb denied while `shadow_mode = true`.
pub const SHADOW_DENY_OUTBOUND_WRITE: u8 = 1;
/// Decision code: repository or project scope is not in the shadow registry.
pub const SHADOW_DENY_UNKNOWN_SCOPE: u8 = 2;
/// Decision code: non-HTTPS URL rejected fail-closed.
pub const SHADOW_DENY_NON_HTTPS: u8 = 3;
/// Decision code: mutating or ambiguous GraphQL POST rejected fail-closed.
pub const SHADOW_DENY_MUTATING_GRAPHQL: u8 = 4;
/// Decision code: authoritative ref or tracker write denied unconditionally.
pub const SHADOW_DENY_AUTHORITATIVE_REF_WRITE: u8 = 5;

/// Raw HTTP method code: `GET`.
pub const METHOD_CODE_GET: u8 = 0;
/// Raw HTTP method code: `POST`.
pub const METHOD_CODE_POST: u8 = 1;
/// Raw HTTP method code: `PUT`.
pub const METHOD_CODE_PUT: u8 = 2;
/// Raw HTTP method code: `PATCH`.
pub const METHOD_CODE_PATCH: u8 = 3;

/// Atomic gate bit indicating `shadow_mode` is active (outbound writes denied).
pub const SHADOW_MODE_BIT: u8 = 0x01;
/// Absorbing atomic gate bit permanently locking outbound writes closed.
pub const SHADOW_KILL_SWITCH_BIT: u8 = 0x02;

/// Number of canonical Wave 81 shadow-sync scopes.
pub const SHADOW_SCOPE_COUNT: usize = 9;

/// Maximum consecutive live clean days required before manual cutover review.
pub const REQUIRED_LIVE_CLEAN_DAYS: u32 = 7;

/// Kind of upstream authoritative system shadowed inbound-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShadowScopeKind {
    /// GitHub repository shadowed for code/PR/issue metadata reads.
    GitRepo,
    /// Linear project shadowed for issue/milestone/relation reads.
    LinearProject,
}

impl ShadowScopeKind {
    /// Stable lowercase identifier for reports and JSON manifests.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitRepo => "git_repo",
            Self::LinearProject => "linear_project",
        }
    }
}

/// One registered inbound-only shadow-sync scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShadowScope {
    /// Canonical scope identifier (repository name or Linear project key).
    pub id: &'static str,
    /// Upstream system category.
    pub kind: ShadowScopeKind,
    /// Authoritative upstream owner that remains 100% source of truth.
    pub authoritative_source: &'static str,
    /// Always `true` in Wave 81 shadow dogfooding.
    pub inbound_only: bool,
}

/// Canonical 9-scope Wave 81 inbound-only shadow-sync registry (`DAB-1483`).
pub const SHADOW_SYNC_SCOPES: [ShadowScope; SHADOW_SCOPE_COUNT] = [
    ShadowScope {
        id: "P-DAB-15",
        kind: ShadowScopeKind::LinearProject,
        authoritative_source: "linear",
        inbound_only: true,
    },
    ShadowScope {
        id: "irontomb",
        kind: ShadowScopeKind::GitRepo,
        authoritative_source: "github",
        inbound_only: true,
    },
    ShadowScope {
        id: "nixos",
        kind: ShadowScopeKind::GitRepo,
        authoritative_source: "github",
        inbound_only: true,
    },
    ShadowScope {
        id: "agent-skills",
        kind: ShadowScopeKind::GitRepo,
        authoritative_source: "github",
        inbound_only: true,
    },
    ShadowScope {
        id: "DabneyMoeWebsite",
        kind: ShadowScopeKind::GitRepo,
        authoritative_source: "github",
        inbound_only: true,
    },
    ShadowScope {
        id: "calibre-voicebox",
        kind: ShadowScopeKind::GitRepo,
        authoritative_source: "github",
        inbound_only: true,
    },
    ShadowScope {
        id: "elysian-studio",
        kind: ShadowScopeKind::GitRepo,
        authoritative_source: "github",
        inbound_only: true,
    },
    ShadowScope {
        id: "P-TYL-10",
        kind: ShadowScopeKind::LinearProject,
        authoritative_source: "linear",
        inbound_only: true,
    },
    ShadowScope {
        id: "P-DAB-27",
        kind: ShadowScopeKind::LinearProject,
        authoritative_source: "linear",
        inbound_only: true,
    },
];

/// Returns the canonical [`ShadowScope`] matching `id`, if registered.
#[must_use]
pub fn lookup_shadow_scope(id: &str) -> Option<&'static ShadowScope> {
    SHADOW_SYNC_SCOPES.iter().find(|scope| scope.id == id)
}

/// Structured fail-closed denial reason from the shadow-mode write gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShadowWriteDeny {
    /// Outbound mutating request blocked because `shadow_mode = true`.
    OutboundWriteBlocked,
    /// Scope identifier is absent from [`SHADOW_SYNC_SCOPES`].
    UnknownScope,
    /// Target URL does not use `https://`.
    NonHttpsUrl,
    /// GraphQL `POST` payload is missing a pure read-only `query` or contains
    /// mutating/subscription tokens.
    MutatingGraphQl,
    /// Attempted mutation of an authoritative ref or upstream tracker object.
    AuthoritativeRefWrite,
}

impl ShadowWriteDeny {
    /// Returns the compact decision code matching the Verus/Kani specification.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::OutboundWriteBlocked => SHADOW_DENY_OUTBOUND_WRITE,
            Self::UnknownScope => SHADOW_DENY_UNKNOWN_SCOPE,
            Self::NonHttpsUrl => SHADOW_DENY_NON_HTTPS,
            Self::MutatingGraphQl => SHADOW_DENY_MUTATING_GRAPHQL,
            Self::AuthoritativeRefWrite => SHADOW_DENY_AUTHORITATIVE_REF_WRITE,
        }
    }
}

/// Maps an [`HttpMethod`] to its compact formal-model code.
#[must_use]
pub const fn http_method_code(method: HttpMethod) -> u8 {
    match method {
        HttpMethod::Get => METHOD_CODE_GET,
        HttpMethod::Post => METHOD_CODE_POST,
        HttpMethod::Put => METHOD_CODE_PUT,
        HttpMethod::Patch => METHOD_CODE_PATCH,
    }
}

/// Pure scalar shadow-write isolation kernel matching the Verus and Kani models.
///
/// Returns [`SHADOW_ALLOW_READ`] if and only if:
/// - `scope_registered` is `true`,
/// - `is_https` is `true`,
/// - `writes_authoritative_ref` is `false`, AND
/// - either `shadow_mode` is `false`, or the request is a pure read (`GET` or
///   strictly verified read-only GraphQL `POST` query).
///
/// Note: when `shadow_mode` is `true`, **zero** outbound mutating verbs or
/// authoritative-ref writes can ever return [`SHADOW_ALLOW_READ`].
#[must_use]
pub const fn evaluate_shadow_write_gate(
    shadow_mode: bool,
    scope_registered: bool,
    is_https: bool,
    method_code: u8,
    is_readonly_graphql: bool,
    writes_authoritative_ref: bool,
) -> u8 {
    if !scope_registered {
        return SHADOW_DENY_UNKNOWN_SCOPE;
    }
    if !is_https {
        return SHADOW_DENY_NON_HTTPS;
    }
    if writes_authoritative_ref {
        return SHADOW_DENY_AUTHORITATIVE_REF_WRITE;
    }
    if shadow_mode {
        if method_code == METHOD_CODE_GET {
            return SHADOW_ALLOW_READ;
        }
        if method_code == METHOD_CODE_POST {
            if is_readonly_graphql {
                return SHADOW_ALLOW_READ;
            }
            return SHADOW_DENY_MUTATING_GRAPHQL;
        }
        return SHADOW_DENY_OUTBOUND_WRITE;
    }
    if method_code <= METHOD_CODE_PATCH {
        SHADOW_ALLOW_READ
    } else {
        SHADOW_DENY_OUTBOUND_WRITE
    }
}

/// Lock-free shadow-mode state with an absorbing kill-switch latch.
///
/// Initialized with [`SHADOW_MODE_BIT`] set (`shadow_mode = true`). Once
/// [`Self::latch_shadow_only`] fires, [`SHADOW_KILL_SWITCH_BIT`] is permanently
/// set and concurrent calls to [`Self::try_disable_shadow_mode`] fail closed.
pub struct AtomicShadowGate {
    state: AtomicU8,
}

impl Default for AtomicShadowGate {
    fn default() -> Self {
        Self::new_shadow_only()
    }
}

impl AtomicShadowGate {
    /// Creates a gate locked into `shadow_mode = true` (non-Loom `const`).
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new_shadow_only() -> Self {
        Self {
            state: AtomicU8::new(SHADOW_MODE_BIT),
        }
    }

    /// Creates a gate locked into `shadow_mode = true` (Loom constructor).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new_shadow_only() -> Self {
        Self {
            state: AtomicU8::new(SHADOW_MODE_BIT),
        }
    }

    /// Returns `true` when outbound writes are blocked (either `shadow_mode`
    /// or the absorbing kill-switch is active).
    #[must_use]
    pub fn is_shadow_enforced(&self) -> bool {
        self.state.load(Ordering::Acquire) != 0
    }

    /// Returns `true` once the permanent kill-switch latch has fired.
    #[must_use]
    pub fn is_kill_switch_latched(&self) -> bool {
        (self.state.load(Ordering::Acquire) & SHADOW_KILL_SWITCH_BIT) != 0
    }

    /// Permanently latches the gate into inbound-only shadow mode.
    ///
    /// Returns the previous raw state byte.
    pub fn latch_shadow_only(&self) -> u8 {
        self.state
            .fetch_or(SHADOW_MODE_BIT | SHADOW_KILL_SWITCH_BIT, Ordering::AcqRel)
    }

    /// Attempts to clear `shadow_mode` for a future operator-approved cutover.
    ///
    /// Always fails closed (returns `false`) while [`SHADOW_KILL_SWITCH_BIT`]
    /// is latched.
    #[must_use]
    pub fn try_disable_shadow_mode(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & SHADOW_KILL_SWITCH_BIT) != 0 {
                return false;
            }
            match self
                .state
                .compare_exchange_weak(cur, 0, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Returns `true` if the URL targets a known mutating git-ref or write endpoint.
#[must_use]
pub fn is_authoritative_write_path(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let no_query = lower.split_once('?').map_or(lower.as_str(), |(p, _)| p);
    let path_only = no_query.split_once('#').map_or(no_query, |(p, _)| p);
    path_only.contains("/git/refs")
        || path_only.contains("/repository/branches")
        || path_only.contains("/merges")
        || path_only.contains("/merge")
        || path_only.contains("/git/commits")
        || path_only.contains("/git/trees")
        || path_only.contains("/git/blobs")
        || path_only.contains("/git-receive-pack")
        || path_only.contains("/archive")
}

/// Returns `true` if `req` targets a GraphQL endpoint and its JSON body is a
/// strictly read-only `query` operation containing zero `mutation` or
/// `subscription` keywords after case-insensitive inspection.
///
/// Fails closed on control characters, backslashes other than `\"`, escaped
/// unicode (`\u`), multiple top-level fields, or missing `query` prefix.
#[must_use]
pub fn is_readonly_graphql_request(req: &HttpRequest) -> bool {
    if req.method != HttpMethod::Post {
        return false;
    }
    let lower_url = req.url.to_ascii_lowercase();
    let path_only = lower_url
        .split_once('?')
        .map_or(lower_url.as_str(), |(p, _)| p);
    if !(path_only.ends_with("/graphql")
        || path_only.ends_with("/api/graphql")
        || path_only.ends_with("/api/v1/graphql")
        || path_only.ends_with("/api/v5/graphql"))
    {
        return false;
    }
    is_readonly_graphql_body(&req.body)
}

/// Strict parser for canonical `{"query":"query { ... }"}` read-only bodies.
#[must_use]
pub fn is_readonly_graphql_body(body: &str) -> bool {
    let trimmed = body.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    // Reject unicode/hex escapes so keywords like \u006dutation cannot smuggle past checks.
    if trimmed.contains("\\u") || trimmed.contains("\\U") {
        return false;
    }
    let Some(rest) = trimmed.strip_prefix('{') else {
        return false;
    };
    let Some(rest) = rest.strip_suffix('}') else {
        return false;
    };
    let rest = rest.trim();
    let Some(rest) = rest.strip_prefix("\"query\"") else {
        return false;
    };
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix(':') else {
        return false;
    };
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix('"') else {
        return false;
    };
    let Some(query_str) = rest.strip_suffix('"') else {
        return false;
    };
    // Ensure there are no trailing unescaped quotes (which would indicate extra JSON fields).
    let bytes = query_str.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() {
                return false;
            }
            if bytes[i + 1] != b'"' && bytes[i + 1] != b'\\' {
                return false;
            }
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return false;
        }
        i += 1;
    }
    let q_lower = query_str.trim().to_ascii_lowercase();
    if !(q_lower.starts_with("query ") || q_lower.starts_with("query{")) {
        return false;
    }
    if q_lower.contains("mutation") || q_lower.contains("subscription") {
        return false;
    }
    true
}

/// Validates a single [`HttpRequest`] against the shadow-mode policy layer.
pub fn authorize_shadow_request(
    shadow_mode: bool,
    scope_id: &str,
    req: &HttpRequest,
) -> Result<(), ShadowWriteDeny> {
    let scope_registered = lookup_shadow_scope(scope_id).is_some();
    let url = req.url.trim();
    let is_https = url.starts_with("https://");
    let method_code = http_method_code(req.method);
    let is_readonly_graphql = is_readonly_graphql_request(req);
    let writes_authoritative_ref =
        req.method != HttpMethod::Get && is_authoritative_write_path(url);

    match evaluate_shadow_write_gate(
        shadow_mode,
        scope_registered,
        is_https,
        method_code,
        is_readonly_graphql,
        writes_authoritative_ref,
    ) {
        SHADOW_ALLOW_READ => Ok(()),
        SHADOW_DENY_UNKNOWN_SCOPE => Err(ShadowWriteDeny::UnknownScope),
        SHADOW_DENY_NON_HTTPS => Err(ShadowWriteDeny::NonHttpsUrl),
        SHADOW_DENY_MUTATING_GRAPHQL => Err(ShadowWriteDeny::MutatingGraphQl),
        SHADOW_DENY_AUTHORITATIVE_REF_WRITE => Err(ShadowWriteDeny::AuthoritativeRefWrite),
        _ => Err(ShadowWriteDeny::OutboundWriteBlocked),
    }
}

/// Bounded basis-point parity score (`0..=10_000`).
#[must_use]
pub const fn shadow_parity_bps(matched: u64, total: u64) -> u16 {
    if total == 0 {
        return 0;
    }
    let capped = if matched > total { total } else { matched };
    ((capped as u128 * 10_000u128) / total as u128) as u16
}

/// Aggregated parity status for one registered shadow scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeParityRecord {
    /// Registered scope identifier.
    pub scope_id: &'static str,
    /// Upstream source category.
    pub kind: ShadowScopeKind,
    /// Authoritative upstream owner.
    pub authoritative_source: &'static str,
    /// Total records inspected from upstream read-only poll.
    pub total_checked: u64,
    /// Total records matching local shadow state.
    pub total_matched: u64,
    /// Outbound writes blocked while `shadow_mode = true`.
    pub outbound_writes_blocked: u64,
    /// Parity score in basis points (`0..=10_000`).
    pub parity_bps: u16,
}

impl ScopeParityRecord {
    /// Builds a validated parity record for a registered scope.
    #[must_use]
    pub const fn new(
        scope: &ShadowScope,
        total_checked: u64,
        total_matched: u64,
        outbound_writes_blocked: u64,
    ) -> Self {
        Self {
            scope_id: scope.id,
            kind: scope.kind,
            authoritative_source: scope.authoritative_source,
            total_checked,
            total_matched: if total_matched > total_checked {
                total_checked
            } else {
                total_matched
            },
            outbound_writes_blocked,
            parity_bps: shadow_parity_bps(total_matched, total_checked),
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn req(method: HttpMethod, url: &str, body: &str) -> HttpRequest {
        HttpRequest {
            method,
            url: url.to_owned(),
            headers: BTreeMap::new(),
            body: body.to_owned(),
        }
    }

    #[test]
    fn registry_contains_all_nine_required_scopes() {
        let required = [
            "P-DAB-15",
            "irontomb",
            "nixos",
            "agent-skills",
            "DabneyMoeWebsite",
            "calibre-voicebox",
            "elysian-studio",
            "P-TYL-10",
            "P-DAB-27",
        ];
        assert_eq!(SHADOW_SYNC_SCOPES.len(), 9);
        for id in required {
            let scope = lookup_shadow_scope(id).expect("required scope missing");
            assert!(scope.inbound_only);
        }
        assert!(lookup_shadow_scope("unknown-repo").is_none());
    }

    #[test]
    fn shadow_mode_blocks_all_outbound_writes_and_graphql_mutations() {
        let get_ok = req(
            HttpMethod::Get,
            "https://api.github.com/repos/tyler274/irontomb/issues",
            "",
        );
        assert_eq!(authorize_shadow_request(true, "irontomb", &get_ok), Ok(()));

        let gql_ok = req(
            HttpMethod::Post,
            "https://api.github.com/graphql",
            r#"{"query":"query { repository(owner:\"tyler274\", name:\"nixos\") { pullRequest(number:1) { title } } }"}"#,
        );
        assert_eq!(authorize_shadow_request(true, "nixos", &gql_ok), Ok(()));

        let post_write = req(
            HttpMethod::Post,
            "https://api.github.com/repos/tyler274/irontomb/issues",
            r#"{"title":"nope"}"#,
        );
        assert_eq!(
            authorize_shadow_request(true, "irontomb", &post_write),
            Err(ShadowWriteDeny::MutatingGraphQl)
        );

        let put_write = req(
            HttpMethod::Put,
            "https://api.github.com/repos/tyler274/nixos/pulls/1/merge",
            "{}",
        );
        assert_eq!(
            authorize_shadow_request(true, "nixos", &put_write),
            Err(ShadowWriteDeny::AuthoritativeRefWrite)
        );

        let patch_write = req(
            HttpMethod::Patch,
            "https://api.github.com/repos/tyler274/agent-skills/issues/1",
            r#"{"state":"closed"}"#,
        );
        assert_eq!(
            authorize_shadow_request(true, "agent-skills", &patch_write),
            Err(ShadowWriteDeny::OutboundWriteBlocked)
        );

        let ref_post = req(
            HttpMethod::Post,
            "https://api.github.com/repos/tyler274/irontomb/git/refs",
            r#"{"ref":"refs/heads/main"}"#,
        );
        assert_eq!(
            authorize_shadow_request(true, "irontomb", &ref_post),
            Err(ShadowWriteDeny::AuthoritativeRefWrite)
        );

        // GraphQL mutation and unicode-escape smuggling must fail closed.
        for bad_body in [
            r#"{"query":"mutation { createIssue(input:{}) { clientMutationId } }"}"#,
            r#"{"query":"QUERY { x } ","variables":{"a":1}}"#,
            r#"{"query":"\u006dutation { bad }"}"#,
            r#"{"query":"subscription { issueUpdated { id } }"}"#,
            "{\"query\":\"query { a }\\nmutation { b }\"}",
        ] {
            let bad = req(HttpMethod::Post, "https://api.github.com/graphql", bad_body);
            assert!(
                authorize_shadow_request(true, "P-DAB-15", &bad).is_err(),
                "expected block for {bad_body}"
            );
        }

        // Non-HTTPS and unregistered scopes fail closed even for GET.
        let http_get = req(HttpMethod::Get, "http://api.github.com/repos/x/y", "");
        assert_eq!(
            authorize_shadow_request(true, "irontomb", &http_get),
            Err(ShadowWriteDeny::NonHttpsUrl)
        );
        assert_eq!(
            authorize_shadow_request(true, "unregistered", &get_ok),
            Err(ShadowWriteDeny::UnknownScope)
        );
    }

    #[test]
    fn kill_switch_gate_is_absorbing_and_bps_bounded() {
        let gate = AtomicShadowGate::new_shadow_only();
        assert!(gate.is_shadow_enforced());
        assert!(!gate.is_kill_switch_latched());
        gate.latch_shadow_only();
        assert!(gate.is_kill_switch_latched());
        assert!(!gate.try_disable_shadow_mode());
        assert!(gate.is_shadow_enforced());
        assert_eq!(shadow_parity_bps(0, 0), 0);
        assert_eq!(shadow_parity_bps(10, 10), 10_000);
        assert_eq!(shadow_parity_bps(12, 10), 10_000);
    }
}
