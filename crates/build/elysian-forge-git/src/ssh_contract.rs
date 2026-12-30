//! ED25519 SSH (`russh`) transport contract and safe command parser
//! (`DAB-1014`).

use russh::server::{Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use ssh_key::PublicKey;

use crate::policy::is_valid_repo_slug;

/// Git service requested over an SSH exec channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshGitService {
    /// Read-only `git-upload-pack`.
    UploadPack,
    /// Authenticated `git-receive-pack`.
    ReceivePack,
}

/// Decision returned by ED25519 public-key authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshAuthDecision {
    /// Client presented a matching allowlisted ED25519 key.
    Accepted {
        /// SHA-256 OpenSSH fingerprint of the matched key.
        fingerprint: String,
    },
    /// Rejected because the key algorithm is not ED25519 or not allowlisted.
    Rejected,
}

/// Configuration for the ED25519 SSH forge transport contract.
#[derive(Debug, Clone)]
pub struct SshForgeConfig {
    /// Allowlisted client ED25519 public keys.
    pub allowed_client_keys: Vec<PublicKey>,
    /// True when authenticated clients are authorized to execute receive-pack.
    pub allow_push: bool,
}

/// Verifies that a client public key is ED25519 and matches an allowlisted key.
#[must_use]
pub fn authorize_ed25519_client(
    candidate: &PublicKey,
    allowed_keys: &[PublicKey],
) -> SshAuthDecision {
    if !candidate.algorithm().is_ed25519() {
        return SshAuthDecision::Rejected;
    }
    let cand_data = candidate.key_data();
    for allowed in allowed_keys {
        if allowed.algorithm().is_ed25519() && allowed.key_data() == cand_data {
            return SshAuthDecision::Accepted {
                fingerprint: candidate.fingerprint(ssh_key::HashAlg::Sha256).to_string(),
            };
        }
    }
    SshAuthDecision::Rejected
}

/// Strictly parses a Git SSH exec command such as `git-receive-pack 'demo.git'`.
///
/// Rejects shell metacharacters, traversal sequences, and unrecognized verbs.
#[must_use]
pub fn parse_git_ssh_command(command: &str) -> Option<(SshGitService, String)> {
    let trimmed = command.trim();
    if trimmed.contains([';', '|', '&', '`', '$', '\n', '\r', '\\']) {
        return None;
    }
    let (service, rest) = if let Some(r) = trimmed.strip_prefix("git-upload-pack ") {
        (SshGitService::UploadPack, r)
    } else {
        let r = trimmed.strip_prefix("git-receive-pack ")?;
        (SshGitService::ReceivePack, r)
    };
    let arg = rest
        .trim()
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .unwrap_or(rest.trim());
    let repo = arg.strip_prefix('/').unwrap_or(arg);
    if !is_valid_repo_slug(repo) {
        return None;
    }
    Some((service, repo.to_owned()))
}

/// Minimal fail-closed `russh::server::Handler` adapter enforcing ED25519
/// authentication and strict Git command parsing.
pub struct ForgeSshHandler {
    config: SshForgeConfig,
    authenticated_fingerprint: Option<String>,
}

impl ForgeSshHandler {
    /// Creates a new handler bound to `config`.
    #[must_use]
    pub fn new(config: SshForgeConfig) -> Self {
        Self {
            config,
            authenticated_fingerprint: None,
        }
    }

    /// Returns the authenticated ED25519 fingerprint once authorized.
    #[must_use]
    pub fn authenticated_fingerprint(&self) -> Option<&str> {
        self.authenticated_fingerprint.as_deref()
    }
}

impl russh::server::Handler for ForgeSshHandler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        match authorize_ed25519_client(key.public_key, &self.config.allowed_client_keys) {
            SshAuthDecision::Accepted { fingerprint } => {
                self.authenticated_fingerprint = Some(fingerprint);
                Ok(Auth::Accept)
            }
            SshAuthDecision::Rejected => Ok(Auth::reject()),
        }
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(_fp) = self.authenticated_fingerprint.as_ref() else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let Ok(cmd_str) = std::str::from_utf8(data) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let Some((service, _repo)) = parse_git_ssh_command(cmd_str) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if service == SshGitService::ReceivePack && !self.config.allow_push {
            session.channel_failure(channel)?;
            return Ok(());
        }
        session.channel_success(channel)?;
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.authenticated_fingerprint.is_some() {
            reply.accept().await;
        }
        // Dropping `reply` without accepting automatically rejects the channel.
        Ok(())
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn parse_git_ssh_command_allows_valid_and_rejects_injection() {
        assert_eq!(
            parse_git_ssh_command("git-upload-pack '/demo.git'"),
            Some((SshGitService::UploadPack, "demo.git".to_owned()))
        );
        assert_eq!(
            parse_git_ssh_command("git-receive-pack 'elysian-realm.git'"),
            Some((SshGitService::ReceivePack, "elysian-realm.git".to_owned()))
        );
        assert!(parse_git_ssh_command("git-receive-pack 'demo.git; rm -rf /'").is_none());
        assert!(parse_git_ssh_command("git-upload-pack '../etc/passwd'").is_none());
        assert!(parse_git_ssh_command("sh -c id").is_none());
    }
}
