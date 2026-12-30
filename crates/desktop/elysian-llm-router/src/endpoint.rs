// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict endpoint validation and fail-closed privacy-tier egress firewall.

use crate::RouterError;
use crate::credential::{CredentialHandle, CredentialScope};

/// Maximum accepted endpoint URL length in bytes.
pub const MAX_ENDPOINT_LEN: usize = 256;

/// Supported LLM provider backend categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderKind {
    /// Local Ollama daemon (loopback HTTP or Unix socket only).
    Ollama,
    /// Local Candle inference server (loopback HTTP or Unix socket only).
    Candle,
    /// Local vLLM server (loopback HTTP or Unix socket only).
    Vllm,
    /// OpenRouter remote HTTPS gateway.
    OpenRouter,
    /// Multi-account provider pool.
    AccountPool,
    /// Custom OpenAI-compatible endpoint.
    CustomCompat,
}

impl ProviderKind {
    /// Returns `true` for strictly local inference backends.
    #[must_use]
    pub const fn is_local_backend(self) -> bool {
        matches!(self, Self::Ollama | Self::Candle | Self::Vllm)
    }

    /// Compares enum variants in `const fn`.
    #[must_use]
    pub const fn same_variant(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::Ollama, Self::Ollama)
                | (Self::Candle, Self::Candle)
                | (Self::Vllm, Self::Vllm)
                | (Self::OpenRouter, Self::OpenRouter)
                | (Self::AccountPool, Self::AccountPool)
                | (Self::CustomCompat, Self::CustomCompat)
        )
    }
}

/// Classification of a validated transport endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointKind {
    /// Absolute local Unix-domain socket (`unix:///<path>`).
    UnixSocket,
    /// Plaintext HTTP strictly bound to loopback (`127.0.0.1`, `localhost`, `[::1]`).
    LoopbackHttp,
    /// Remote HTTPS endpoint (non-loopback, non-private).
    RemoteHttps,
}

impl EndpointKind {
    /// Returns `true` if the endpoint never leaves the local host.
    #[must_use]
    pub const fn is_local(self) -> bool {
        matches!(self, Self::UnixSocket | Self::LoopbackHttp)
    }
}

/// Validated, normalized transport endpoint descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedEndpoint {
    /// Classified endpoint kind.
    pub kind: EndpointKind,
    /// Validated URI string.
    pub uri: String,
}

/// Privacy tier governing which providers may receive a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivacyTier {
    /// Strictly local host only (Unix socket or loopback HTTP).
    LocalOnly,
    /// Local host OR explicitly marked zero-retention remote with `PRIVATE_REPO` scope.
    PrivateRepo,
    /// Local host OR any remote endpoint backed by a valid scoped credential handle.
    CredentialScoped,
}

fn has_bad_bytes(bytes: &[u8]) -> bool {
    let mut prev = 0u8;
    for &b in bytes {
        if !(0x21..=0x7e).contains(&b) {
            return true;
        }
        if prev == b'.' && b == b'.' {
            return true;
        }
        prev = b;
    }
    false
}

fn split_authority(rest: &str) -> &str {
    rest.split('/').next().unwrap_or(rest)
}

fn is_loopback_host(authority: &str) -> bool {
    if let Some(after) = authority.strip_prefix('[') {
        let Some((ip, tail)) = after.split_once(']') else {
            return false;
        };
        if !(tail.is_empty()
            || (tail.starts_with(':') && tail[1..].bytes().all(|c| c.is_ascii_digit())))
        {
            return false;
        }
        return ip == "::1";
    }
    let host = authority.split(':').next().unwrap_or(authority);
    host == "127.0.0.1" || host == "localhost"
}

fn is_blocked_remote_host(authority: &str) -> bool {
    if is_loopback_host(authority) {
        return true;
    }
    let host = if let Some(after) = authority.strip_prefix('[') {
        after.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    if host.is_empty() {
        return true;
    }
    if host == "0.0.0.0" || host == "::" {
        return true;
    }
    // Block RFC 1918 / link-local IPv4 literals on RemoteHttps (SSRF protection).
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() == 4
        && let (Ok(a), Ok(b), Ok(_c), Ok(_d)) = (
            parts[0].parse::<u8>(),
            parts[1].parse::<u8>(),
            parts[2].parse::<u8>(),
            parts[3].parse::<u8>(),
        )
    {
        return a == 0
            || a == 10
            || a == 127
            || (a == 169 && b == 254)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && b == 168);
    }
    false
}

/// Parses and validates an endpoint URI for `provider_kind`.
pub fn parse_and_validate_endpoint(
    raw: &str,
    provider_kind: ProviderKind,
) -> Result<ValidatedEndpoint, RouterError> {
    if raw.is_empty() || raw.len() > MAX_ENDPOINT_LEN {
        return Err(RouterError::InvalidEndpoint);
    }
    if has_bad_bytes(raw.as_bytes()) {
        return Err(RouterError::InvalidEndpoint);
    }

    let kind = if let Some(sock_path) = raw.strip_prefix("unix://") {
        if !sock_path.starts_with('/') || sock_path.len() < 2 || sock_path.contains('?') {
            return Err(RouterError::InvalidSocketPath);
        }
        EndpointKind::UnixSocket
    } else if let Some(rest) = raw.strip_prefix("http://") {
        let authority = split_authority(rest);
        if authority.contains('@') {
            return Err(RouterError::EmbeddedCredentials);
        }
        if !is_loopback_host(authority) {
            return Err(RouterError::InsecureRemoteHttp);
        }
        EndpointKind::LoopbackHttp
    } else if let Some(rest) = raw.strip_prefix("https://") {
        let authority = split_authority(rest);
        if authority.contains('@') {
            return Err(RouterError::EmbeddedCredentials);
        }
        if provider_kind.is_local_backend() {
            return Err(RouterError::LocalProviderRequiresLoopback);
        }
        if is_blocked_remote_host(authority) {
            return Err(RouterError::SsrfBlocked);
        }
        EndpointKind::RemoteHttps
    } else {
        return Err(RouterError::InvalidEndpoint);
    };

    Ok(ValidatedEndpoint {
        kind,
        uri: raw.to_string(),
    })
}

/// Evaluates the fail-closed privacy-tier egress firewall for a candidate call.
pub const fn check_egress_firewall(
    tier: PrivacyTier,
    endpoint_kind: EndpointKind,
    provider_kind: ProviderKind,
    zero_retention: bool,
    cred: Option<&CredentialHandle>,
    now_s: u64,
) -> Result<(), RouterError> {
    if endpoint_kind.is_local() {
        return Ok(());
    }
    // Non-local endpoint: must never be plaintext HTTP.
    if !matches!(endpoint_kind, EndpointKind::RemoteHttps) {
        return Err(RouterError::InsecureRemoteHttp);
    }
    match tier {
        PrivacyTier::LocalOnly => Err(RouterError::PrivacyPolicyDenied),
        PrivacyTier::PrivateRepo => {
            if !zero_retention {
                return Err(RouterError::PrivacyPolicyDenied);
            }
            let Some(handle) = cred else {
                return Err(RouterError::CredentialRequired);
            };
            let req = CredentialScope::for_provider(provider_kind) | CredentialScope::PRIVATE_REPO;
            handle.authorize(now_s, req, provider_kind)
        }
        PrivacyTier::CredentialScoped => {
            let Some(handle) = cred else {
                return Err(RouterError::CredentialRequired);
            };
            let req = CredentialScope::for_provider(provider_kind);
            handle.authorize(now_s, req, provider_kind)
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn endpoint_validation_enforces_local_first_and_ssrf_guards() {
        assert_eq!(
            parse_and_validate_endpoint("http://127.0.0.1:11434", ProviderKind::Ollama)
                .unwrap()
                .kind,
            EndpointKind::LoopbackHttp
        );
        assert_eq!(
            parse_and_validate_endpoint("http://[::1]:8000/v1", ProviderKind::Vllm)
                .unwrap()
                .kind,
            EndpointKind::LoopbackHttp
        );
        assert_eq!(
            parse_and_validate_endpoint("unix:///run/candle.sock", ProviderKind::Candle)
                .unwrap()
                .kind,
            EndpointKind::UnixSocket
        );
        assert_eq!(
            parse_and_validate_endpoint("https://openrouter.ai/api/v1", ProviderKind::OpenRouter)
                .unwrap()
                .kind,
            EndpointKind::RemoteHttps
        );
        // Rejections:
        assert_eq!(
            parse_and_validate_endpoint("http://example.com/v1", ProviderKind::CustomCompat),
            Err(RouterError::InsecureRemoteHttp)
        );
        assert_eq!(
            parse_and_validate_endpoint("https://openrouter.ai/api/v1", ProviderKind::Ollama),
            Err(RouterError::LocalProviderRequiresLoopback)
        );
        assert_eq!(
            parse_and_validate_endpoint("https://user:pass@example.com", ProviderKind::OpenRouter),
            Err(RouterError::EmbeddedCredentials)
        );
        assert_eq!(
            parse_and_validate_endpoint(
                "https://169.254.169.254/latest",
                ProviderKind::CustomCompat
            ),
            Err(RouterError::SsrfBlocked)
        );
        assert_eq!(
            parse_and_validate_endpoint("https://10.0.0.5/v1", ProviderKind::CustomCompat),
            Err(RouterError::SsrfBlocked)
        );
        assert_eq!(
            parse_and_validate_endpoint("unix:///run/../etc/passwd", ProviderKind::Candle),
            Err(RouterError::InvalidEndpoint)
        );
    }

    #[test]
    fn egress_firewall_fails_closed_by_privacy_tier() {
        let cred = CredentialHandle::new(
            1,
            CredentialScope::OPENROUTER,
            ProviderKind::OpenRouter,
            1_000,
        );
        let priv_cred = CredentialHandle::new(
            2,
            CredentialScope::OPENROUTER | CredentialScope::PRIVATE_REPO,
            ProviderKind::OpenRouter,
            1_000,
        );

        assert!(
            check_egress_firewall(
                PrivacyTier::LocalOnly,
                EndpointKind::LoopbackHttp,
                ProviderKind::Ollama,
                false,
                None,
                10
            )
            .is_ok()
        );
        assert_eq!(
            check_egress_firewall(
                PrivacyTier::LocalOnly,
                EndpointKind::RemoteHttps,
                ProviderKind::OpenRouter,
                true,
                Some(&priv_cred),
                10
            ),
            Err(RouterError::PrivacyPolicyDenied)
        );
        assert_eq!(
            check_egress_firewall(
                PrivacyTier::PrivateRepo,
                EndpointKind::RemoteHttps,
                ProviderKind::OpenRouter,
                false,
                Some(&priv_cred),
                10
            ),
            Err(RouterError::PrivacyPolicyDenied)
        );
        assert_eq!(
            check_egress_firewall(
                PrivacyTier::PrivateRepo,
                EndpointKind::RemoteHttps,
                ProviderKind::OpenRouter,
                true,
                Some(&cred),
                10
            ),
            Err(RouterError::CredentialScopeMismatch)
        );
        assert!(
            check_egress_firewall(
                PrivacyTier::PrivateRepo,
                EndpointKind::RemoteHttps,
                ProviderKind::OpenRouter,
                true,
                Some(&priv_cred),
                10
            )
            .is_ok()
        );
    }
}
