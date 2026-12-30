// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Transport URL parsing, Smart HTTP/2 & SSH exec command formatters matching
//! `elysian-forge-git`, and fail-closed TLS (`rustls`) and ED25519 SSH
//! host-key (`russh`) pinning policies.

use crate::TransportError;

/// Git wire transport service name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitService {
    /// Read-only clone/fetch (`git-upload-pack`).
    UploadPack,
    /// Authenticated push (`git-receive-pack`).
    ReceivePack,
}

impl GitService {
    /// Canonical wire service token matching `elysian-forge-git`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UploadPack => "git-upload-pack",
            Self::ReceivePack => "git-receive-pack",
        }
    }
}

/// Supported encrypted Git transport schemes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportScheme {
    /// Smart HTTPS / HTTP/2 (`rustls` contract).
    Https,
    /// Smart SSH (`russh` contract).
    Ssh,
}

/// Parsed and validated remote repository URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRemoteUrl {
    /// Encrypted transport scheme.
    pub scheme: TransportScheme,
    /// Remote hostname (no credentials or control bytes).
    pub host: String,
    /// TCP port (`443` default for HTTPS, `22` default for SSH).
    pub port: u16,
    /// Normalized repository slug/path (no leading `/`, no `..`).
    pub repo_path: String,
}

/// Validates a repository path segment against traversal, shell injection,
/// and control bytes.
#[must_use]
pub fn is_safe_repo_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes[0] == b'/' || bytes[0] == b'-' {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 || b == 0x7f {
            return false;
        }
        if matches!(b, b';' | b'|' | b'&' | b'`' | b'$' | b'\\' | b'\'' | b'"') {
            return false;
        }
        if b == b'.' && i + 1 < bytes.len() && bytes[i + 1] == b'.' {
            return false;
        }
        i += 1;
    }
    true
}

/// Returns `true` if `host` is non-empty, does not start with `'-'`, and
/// contains no whitespace, control bytes, or shell/URI metacharacters.
#[must_use]
pub fn is_safe_host(host: &str) -> bool {
    let bytes = host.as_bytes();
    if bytes.is_empty() || bytes[0] == b'-' {
        return false;
    }
    bytes.iter().all(|&b| {
        b > 0x20
            && b != 0x7f
            && !matches!(
                b,
                b';' | b'|'
                    | b'&'
                    | b'`'
                    | b'$'
                    | b'\\'
                    | b'\''
                    | b'"'
                    | b'('
                    | b')'
                    | b'<'
                    | b'>'
                    | b'@'
                    | b'/'
                    | b'?'
                    | b'#'
            )
    })
}

fn is_safe_ssh_user(user: &str) -> bool {
    let bytes = user.as_bytes();
    if bytes.is_empty() || bytes[0] == b'-' {
        return false;
    }
    bytes.iter().all(|&b| {
        b > 0x20
            && b != 0x7f
            && !matches!(
                b,
                b';' | b'|'
                    | b'&'
                    | b'`'
                    | b'$'
                    | b'\\'
                    | b'\''
                    | b'"'
                    | b'('
                    | b')'
                    | b'<'
                    | b'>'
                    | b'/'
                    | b':'
            )
    })
}

/// Parses and validates an `https://` or `ssh://` (or SCP-style `user@host:path`)
/// Git remote URL, failing closed on `http://`, `file://`, `ext::`, embedded
/// HTTPS credentials, shell metacharacters, or `..` traversal.
pub fn parse_remote_url(raw: &str) -> Result<ParsedRemoteUrl, TransportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.len() >= 5 && trimmed.as_bytes()[..5].eq_ignore_ascii_case(b"ext::")
        || trimmed.len() >= 7 && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"file://")
        || trimmed.len() >= 7 && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"http://")
    {
        return Err(TransportError::InvalidUrl(format!(
            "rejected unsafe or plaintext remote URL: {trimmed}"
        )));
    }
    if trimmed.as_bytes().iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(TransportError::InvalidUrl(
            "control character in remote URL".into(),
        ));
    }

    if let Some((scheme_s, rest)) = trimmed.split_once("://") {
        let (scheme, default_port) = if scheme_s.eq_ignore_ascii_case("https") {
            (TransportScheme::Https, 443u16)
        } else if scheme_s.eq_ignore_ascii_case("ssh") {
            (TransportScheme::Ssh, 22u16)
        } else {
            return Err(TransportError::InvalidUrl(format!(
                "unsupported transport scheme '{scheme_s}'"
            )));
        };

        let (authority, path_raw) = rest
            .split_once('/')
            .ok_or_else(|| TransportError::InvalidUrl("remote URL missing repo path".into()))?;
        let host_port = if scheme == TransportScheme::Ssh {
            if let Some((user, hp)) = authority.split_once('@') {
                if !is_safe_ssh_user(user) {
                    return Err(TransportError::InvalidUrl(
                        "unsafe SSH username in remote URL".into(),
                    ));
                }
                hp
            } else {
                authority
            }
        } else {
            if authority.contains('@') {
                return Err(TransportError::InvalidUrl(
                    "embedded credentials forbidden in HTTPS URL".into(),
                ));
            }
            authority
        };
        let (host, port) = parse_host_port(host_port, default_port)?;
        let repo_path = path_raw.trim_end_matches('/');
        if !is_safe_repo_path(repo_path) {
            return Err(TransportError::InvalidUrl(format!(
                "unsafe repository path '{repo_path}'"
            )));
        }
        return Ok(ParsedRemoteUrl {
            scheme,
            host,
            port,
            repo_path: repo_path.to_owned(),
        });
    }

    // SCP-like SSH syntax: [user@]host:path
    let after_user = if let Some((user, rest)) = trimmed.split_once('@') {
        if !is_safe_ssh_user(user) {
            return Err(TransportError::InvalidUrl(format!(
                "unsafe SCP-style SSH username: {trimmed}"
            )));
        }
        rest
    } else {
        trimmed
    };
    let (host, repo_raw) = after_user
        .split_once(':')
        .ok_or_else(|| TransportError::InvalidUrl(format!("unrecognized remote URL: {trimmed}")))?;
    let repo_path = repo_raw.trim_start_matches('/').trim_end_matches('/');
    if !is_safe_host(host) || !is_safe_repo_path(repo_path) {
        return Err(TransportError::InvalidUrl(format!(
            "unsafe SCP-style SSH remote URL: {trimmed}"
        )));
    }
    Ok(ParsedRemoteUrl {
        scheme: TransportScheme::Ssh,
        host: host.to_owned(),
        port: 22,
        repo_path: repo_path.to_owned(),
    })
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16), TransportError> {
    if authority.is_empty() {
        return Err(TransportError::InvalidUrl("empty host".into()));
    }
    if let Some((h, p)) = authority.rsplit_once(':')
        && !authority.ends_with(']')
    {
        if !is_safe_host(h) {
            return Err(TransportError::InvalidUrl(format!("unsafe host '{h}'")));
        }
        let port = p
            .parse::<u16>()
            .map_err(|_| TransportError::InvalidUrl(format!("invalid port '{p}'")))?;
        if port == 0 {
            return Err(TransportError::InvalidUrl("port 0 is invalid".into()));
        }
        return Ok((h.to_owned(), port));
    }
    if !is_safe_host(authority) {
        return Err(TransportError::InvalidUrl(format!(
            "unsafe host '{authority}'"
        )));
    }
    Ok((authority.to_owned(), default_port))
}

/// Formats the Smart HTTP/2 discovery path matching `elysian-forge-git`.
pub fn format_smart_http_info_refs_path(
    repo_path: &str,
    service: GitService,
) -> Result<String, TransportError> {
    if !is_safe_repo_path(repo_path) {
        return Err(TransportError::InvalidUrl("unsafe repo path".into()));
    }
    Ok(format!(
        "/{repo_path}/info/refs?service={}",
        service.as_str()
    ))
}

/// Formats the Smart HTTP/2 RPC POST path matching `elysian-forge-git`.
pub fn format_smart_http_service_path(
    repo_path: &str,
    service: GitService,
) -> Result<String, TransportError> {
    if !is_safe_repo_path(repo_path) {
        return Err(TransportError::InvalidUrl("unsafe repo path".into()));
    }
    Ok(format!("/{repo_path}/{}", service.as_str()))
}

/// Formats the SSH exec command matching `elysian-forge-git::ssh_contract::parse_git_ssh_command`.
pub fn format_ssh_exec_command(
    service: GitService,
    repo_path: &str,
) -> Result<String, TransportError> {
    if !is_safe_repo_path(repo_path) {
        return Err(TransportError::InvalidUrl("unsafe repo path".into()));
    }
    Ok(format!("{} '{repo_path}'", service.as_str()))
}

/// Fail-closed TLS / HTTP/2 transport policy (`rustls` contract).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsPolicy {
    /// Require TLS 1.3 minimum (true by default).
    pub require_tls13: bool,
    /// Advertise HTTP/2 ALPN token (`h2`).
    pub alpn_h2: bool,
    /// Verify certificate hostname/SNI (cannot be disabled).
    pub verify_hostname: bool,
    /// Optional pinned leaf/SPKI SHA-256 digest (32 bytes).
    pub pinned_sha256: Option<[u8; 32]>,
}

impl Default for TlsPolicy {
    fn default() -> Self {
        Self {
            require_tls13: true,
            alpn_h2: true,
            verify_hostname: true,
            pinned_sha256: None,
        }
    }
}

/// Validates a simulated or real TLS handshake summary against `policy`.
pub fn verify_tls_handshake(
    policy: &TlsPolicy,
    tls_version_major: u8,
    tls_version_minor: u8,
    hostname_matched: bool,
    cert_sha256: &[u8; 32],
) -> Result<(), TransportError> {
    if !policy.verify_hostname || !hostname_matched {
        return Err(TransportError::TlsRejected(
            "hostname verification failed or disabled".into(),
        ));
    }
    let is_tls13 = tls_version_major == 3 && tls_version_minor >= 4;
    let is_tls12 = tls_version_major == 3 && tls_version_minor == 3;
    if policy.require_tls13 && !is_tls13 {
        return Err(TransportError::TlsRejected(
            "TLS 1.3 required by policy".into(),
        ));
    }
    if !policy.require_tls13 && !is_tls13 && !is_tls12 {
        return Err(TransportError::TlsRejected(
            "TLS version below 1.2 rejected".into(),
        ));
    }
    if let Some(expected) = &policy.pinned_sha256
        && !constant_time_eq_32(expected, cert_sha256)
    {
        return Err(TransportError::TlsRejected(
            "server certificate SHA-256 pin mismatch".into(),
        ));
    }
    Ok(())
}

/// Fail-closed ED25519 SSH host-key pinning policy (`russh` contract).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshHostKeyPolicy {
    /// Allowlisted server ED25519 host-key SHA-256 digests.
    pub pinned_ed25519_sha256: Vec<[u8; 32]>,
}

impl SshHostKeyPolicy {
    /// Verifies that the presented host key is ED25519 and matches a pin.
    pub fn verify(&self, is_ed25519: bool, key_sha256: &[u8; 32]) -> Result<(), TransportError> {
        if !is_ed25519 {
            return Err(TransportError::HostKeyRejected(
                "non-ED25519 SSH host key rejected".into(),
            ));
        }
        if self.pinned_ed25519_sha256.is_empty() {
            return Err(TransportError::HostKeyRejected(
                "empty SSH host-key pinset (TOFU disabled)".into(),
            ));
        }
        if self
            .pinned_ed25519_sha256
            .iter()
            .any(|pin| constant_time_eq_32(pin, key_sha256))
        {
            Ok(())
        } else {
            Err(TransportError::HostKeyRejected(
                "SSH host-key SHA-256 pin mismatch".into(),
            ))
        }
    }
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_tls_rejects_unverified_hostname_and_old_tls() {
        let policy = TlsPolicy::default();
        let maj: u8 = kani::any();
        let min: u8 = kani::any();
        let matched: bool = kani::any();
        let cert: [u8; 32] = kani::any();
        match verify_tls_handshake(&policy, maj, min, matched, &cert) {
            Ok(()) => {
                assert!(matched);
                assert_eq!(maj, 3);
                assert!(min >= 4);
            }
            Err(_) => {
                assert!(!matched || maj != 3 || min < 4);
            }
        }
    }

    #[kani::proof]
    fn kani_ssh_host_key_requires_ed25519_and_pin_match() {
        let pin: [u8; 32] = kani::any();
        let presented: [u8; 32] = kani::any();
        let is_ed25519: bool = kani::any();
        let policy = SshHostKeyPolicy {
            pinned_ed25519_sha256: vec![pin],
        };
        match policy.verify(is_ed25519, &presented) {
            Ok(()) => {
                assert!(is_ed25519);
                assert_eq!(pin, presented);
            }
            Err(_) => {
                assert!(!is_ed25519 || pin != presented);
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn url_parsing_and_security_rejections() {
        let https = parse_remote_url("https://forge.example.org/owner/demo.git").unwrap();
        assert_eq!(https.scheme, TransportScheme::Https);
        assert_eq!(https.port, 443);
        assert_eq!(https.repo_path, "owner/demo.git");
        assert_eq!(
            format_smart_http_info_refs_path(&https.repo_path, GitService::UploadPack).unwrap(),
            "/owner/demo.git/info/refs?service=git-upload-pack"
        );
        assert_eq!(
            format_ssh_exec_command(GitService::ReceivePack, "demo.git").unwrap(),
            "git-receive-pack 'demo.git'"
        );

        let ssh = parse_remote_url("git@forge.example.org:owner/demo.git").unwrap();
        assert_eq!(ssh.scheme, TransportScheme::Ssh);
        assert_eq!(ssh.port, 22);

        for bad in [
            "http://forge.example.org/repo.git",
            "file:///etc/passwd",
            "ext::sh -c id",
            "https://user:pass@forge.example.org/repo.git",
            "https://forge.example.org/../secret.git",
            "ssh://forge.example.org/repo;id.git",
            "git@-oProxyCommand=true:owner/demo.git",
            "-oProxyCommand=true:owner/demo.git",
            "ssh://git@-oProxyCommand=true/owner/demo.git",
            "ssh://host;bad:22/owner/demo.git",
            "git@host;bad:owner/demo.git",
            "https://host bad/owner/demo.git",
            "https://host$(sub)/owner/demo.git",
            "git@bad user@host:owner/demo.git",
        ] {
            assert!(parse_remote_url(bad).is_err(), "must reject {bad}");
        }
    }
}
