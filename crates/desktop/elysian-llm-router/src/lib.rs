// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pure-safe local-first LLM provider router for the Elysian Realm stack
//! (`DAB-1057`, `DAB-1055`).
//!
//! Provides:
//! - [`credential`]: opaque [`CredentialHandle`] with redacted formatting,
//!   expiry/scope/revocation enforcement, and zeroized secret storage.
//! - [`endpoint`]: strict loopback / Unix-socket / HTTPS endpoint validation
//!   and fail-closed [`PrivacyTier`] egress firewall.
//! - [`registry`]: local-first provider registry (Ollama, Candle, vLLM,
//!   OpenRouter, multi-account pool, custom OpenAI-compat) with saturating
//!   429/quota cooldown backoff and failover routing.
//! - [`hotswap`]: lock-free packed `(provider_id, generation)` active-route
//!   slot for tear-free mid-thread hot-swapping (verified under Loom DPOR).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod credential;
pub mod endpoint;
pub mod hotswap;
pub mod registry;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use credential::{
    CredentialHandle, CredentialScope, CredentialVault, MAX_CREDENTIAL_LEN, SecretSlot,
};
pub use endpoint::{
    EndpointKind, MAX_ENDPOINT_LEN, PrivacyTier, ProviderKind, ValidatedEndpoint,
    check_egress_firewall, parse_and_validate_endpoint,
};
pub use hotswap::{ActiveRouteSlot, pack_route_slot, unpack_route_slot};
pub use registry::{
    AccountSlot, MAX_ACCOUNTS, MAX_PROVIDERS, ProviderEntry, ProviderRegistry, RouteDecision,
    compute_cooldown_secs,
};

/// Fail-closed error returned by `elysian-llm-router`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouterError {
    /// Endpoint string is empty, oversized, or contains forbidden bytes.
    InvalidEndpoint,
    /// Endpoint contains embedded userinfo/credentials (`user:pass@host`).
    EmbeddedCredentials,
    /// Non-loopback plaintext `http://` endpoint rejected.
    InsecureRemoteHttp,
    /// Local provider (`Ollama`/`Candle`/`vLLM`) configured with non-local URL.
    LocalProviderRequiresLoopback,
    /// Remote HTTPS endpoint resolved to a loopback/private/SSRF literal.
    SsrfBlocked,
    /// Unix socket path contains traversal (`..`), NUL, or is relative.
    InvalidSocketPath,
    /// Egress blocked by the active [`PrivacyTier`] policy.
    PrivacyPolicyDenied,
    /// Missing credential where the privacy tier or provider requires one.
    CredentialRequired,
    /// Credential has been revoked.
    CredentialRevoked,
    /// Credential has expired.
    CredentialExpired,
    /// Credential scope or provider binding does not match target.
    CredentialScopeMismatch,
    /// Secret byte length is empty or exceeds [`MAX_CREDENTIAL_LEN`].
    InvalidCredentialLength,
    /// Provider or account registry is at capacity.
    RegistryFull,
    /// Duplicate provider or account identifier.
    DuplicateId,
    /// Referenced provider or account was not found.
    NotFound,
    /// No enabled, policy-compliant, non-cooldown provider is available.
    NoEligibleProvider,
}

impl core::fmt::Display for RouterError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::InvalidEndpoint => "invalid endpoint",
            Self::EmbeddedCredentials => "embedded credentials forbidden",
            Self::InsecureRemoteHttp => "insecure non-loopback http forbidden",
            Self::LocalProviderRequiresLoopback => {
                "local provider requires loopback or unix socket"
            }
            Self::SsrfBlocked => "remote endpoint blocked by ssrf policy",
            Self::InvalidSocketPath => "invalid unix socket path",
            Self::PrivacyPolicyDenied => "egress blocked by privacy tier",
            Self::CredentialRequired => "credential required",
            Self::CredentialRevoked => "credential revoked",
            Self::CredentialExpired => "credential expired",
            Self::CredentialScopeMismatch => "credential scope mismatch",
            Self::InvalidCredentialLength => "invalid credential length",
            Self::RegistryFull => "registry full",
            Self::DuplicateId => "duplicate id",
            Self::NotFound => "entry not found",
            Self::NoEligibleProvider => "no eligible provider available",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for RouterError {}
