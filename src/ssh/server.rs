//! Live async hardened SSH + SFTP server built on `russh` and `russh-sftp`.
//!
//! Security invariants:
//! - Enforces [`SshPolicy`] via [`build_russh_server_config`] (post-quantum KEX
//!   `mlkem768x25519-sha256` by default, AEAD ciphers, EtM MACs, no compression).
//! - Key-only authentication: passwords, keyboard-interactive, hostbased, and
//!   GSSAPI are unconditionally rejected; passwords are never logged.
//! - Ed25519 host key and non-empty authorized_keys list are required.
//! - `russh` 0.66.2 does not expose OpenSSH FIDO2 SK assertion flags (`UP`/`UV`)
//!   in `VerifiedPublicKey`; therefore `SkEd25519` auth evaluates with empty
//!   [`Fido2Flags`] and fails closed whenever `require_fido2_up` or
//!   `require_fido2_uv` is enabled.
//! - Interactive shells, `exec`, PTYs, X11, agent forwarding, and TCP/Unix
//!   forwarding are disabled fail-closed; only the sandboxed `"sftp"` subsystem
//!   is exposed.

use crate::ssh::policy::{
    AllowedKeyKind, AuthDecision, AuthMethod, AuthRateLimiter, Fido2Flags, SshPolicy,
};
use crate::ssh::sftp::SandboxedSftpHandler;
use crate::ssh::{build_russh_server_config, classify_ssh_public_key};
use russh::server::{Auth, ChannelOpenHandle, Handler, RunningServer, Server, Session};
use russh::{Channel, ChannelId, ChannelOpenFailure, MethodKind, MethodSet};
use ssh_key::{Algorithm as SshKeyAlgorithm, PrivateKey, PublicKey};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::net::TcpListener;

/// Maximum concurrent open SSH channels per client session.
pub const MAX_CHANNELS_PER_SESSION: usize = 16;

/// Default upper bound on distinct peer IPs tracked in the rate limiter table.
pub const DEFAULT_MAX_TRACKED_PEERS: usize = 4096;

/// Runtime configuration for the hardened `elysian-realm sshd` service.
#[derive(Clone)]
pub struct SshServerConfig {
    pub policy: SshPolicy,
    pub host_key: PrivateKey,
    pub authorized_keys: Vec<PublicKey>,
    pub sftp_root: PathBuf,
    pub allow_sftp_write: bool,
    pub bind_addr: SocketAddr,
    pub max_tracked_peers: usize,
}

impl SshServerConfig {
    /// Validate invariants before binding any socket or accepting traffic.
    pub fn validate(&self) -> Result<(), String> {
        self.policy.validate().map_err(|e| e.as_str().to_string())?;
        if self.policy.allow_password_auth
            || self.policy.allow_keyboard_interactive
            || self.policy.allow_hostbased_auth
            || self.policy.allow_gssapi_auth
        {
            return Err("live sshd enforces key-only authentication; password/interactive/hostbased/gssapi cannot be enabled".to_string());
        }
        if self.host_key.algorithm() != SshKeyAlgorithm::Ed25519 {
            return Err(format!(
                "unsupported host key algorithm {}: Ed25519 is required",
                self.host_key.algorithm()
            ));
        }
        if self.authorized_keys.is_empty() {
            return Err("refusing to start sshd with an empty authorized_keys list".to_string());
        }
        for (idx, key) in self.authorized_keys.iter().enumerate() {
            if classify_ssh_public_key(key) == AllowedKeyKind::Rejected {
                return Err(format!(
                    "authorized_keys entry {} uses rejected key algorithm {}",
                    idx + 1,
                    key.algorithm()
                ));
            }
        }
        // Validate that the SFTP root directory exists and is readable.
        SandboxedSftpHandler::new(&self.sftp_root, self.allow_sftp_write)?;
        Ok(())
    }

    /// Build the hardened `russh::server::Config` carrying the configured host key.
    pub fn to_russh_config(&self) -> Result<Arc<russh::server::Config>, String> {
        self.validate()?;
        let mut cfg =
            build_russh_server_config(&self.policy).map_err(|e| e.as_str().to_string())?;
        cfg.keys = vec![self.host_key.clone()];
        Ok(Arc::new(cfg))
    }
}

struct PeerRateLimiters {
    epoch: Instant,
    max_peers: usize,
    policy: SshPolicy,
    entries: HashMap<IpAddr, AuthRateLimiter>,
}

impl PeerRateLimiters {
    fn new(policy: SshPolicy, max_peers: usize) -> Self {
        Self {
            epoch: Instant::now(),
            max_peers: max_peers.max(1),
            policy,
            entries: HashMap::new(),
        }
    }

    fn now_secs(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }

    fn snapshot(&mut self, peer: IpAddr) -> Option<(AuthRateLimiter, u64)> {
        let now = self.now_secs();
        if let Some(rl) = self.entries.get(&peer) {
            return Some((*rl, now));
        }
        if self.entries.len() >= self.max_peers {
            // Reclaim only unlocked entries with zero recorded failures.
            self.entries
                .retain(|_, rl| rl.is_locked(now) || rl.failures > 0);
            if self.entries.len() >= self.max_peers {
                return None;
            }
        }
        let rl = self.policy.new_rate_limiter();
        self.entries.insert(peer, rl);
        Some((rl, now))
    }

    fn record_failure(&mut self, peer: IpAddr) {
        let now = self.now_secs();
        if let Some(rl) = self.entries.get_mut(&peer) {
            rl.record_failure(now);
            return;
        }
        if self.entries.len() < self.max_peers {
            let mut rl = self.policy.new_rate_limiter();
            rl.record_failure(now);
            self.entries.insert(peer, rl);
        }
    }

    fn record_success(&mut self, peer: IpAddr) -> bool {
        let now = self.now_secs();
        match self.entries.get_mut(&peer) {
            Some(rl) => rl.record_success(now).is_ok(),
            None => true,
        }
    }
}

/// Server factory implementing [`russh::server::Server`].
pub struct ElysianSshServer {
    policy: SshPolicy,
    authorized_keys: Arc<Vec<PublicKey>>,
    sftp_root: PathBuf,
    allow_sftp_write: bool,
    limiters: Arc<Mutex<PeerRateLimiters>>,
}

impl ElysianSshServer {
    /// Construct a validated SSH server factory.
    pub fn new(cfg: &SshServerConfig) -> Result<Self, String> {
        cfg.validate()?;
        let canonical_root = std::fs::canonicalize(&cfg.sftp_root)
            .map_err(|e| format!("failed to canonicalize SFTP root: {e}"))?;
        Ok(Self {
            policy: cfg.policy,
            authorized_keys: Arc::new(cfg.authorized_keys.clone()),
            sftp_root: canonical_root,
            allow_sftp_write: cfg.allow_sftp_write,
            limiters: Arc::new(Mutex::new(PeerRateLimiters::new(
                cfg.policy,
                cfg.max_tracked_peers,
            ))),
        })
    }
}

impl Server for ElysianSshServer {
    type Handler = ElysianSshSession;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        let peer_ip = peer_addr
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        ElysianSshSession {
            peer_ip,
            policy: self.policy,
            authorized_keys: Arc::clone(&self.authorized_keys),
            sftp_root: self.sftp_root.clone(),
            allow_sftp_write: self.allow_sftp_write,
            limiters: Arc::clone(&self.limiters),
            channels: HashMap::new(),
        }
    }
}

/// Per-connection handler enforcing strict key-only auth and sandboxed SFTP.
pub struct ElysianSshSession {
    peer_ip: IpAddr,
    policy: SshPolicy,
    authorized_keys: Arc<Vec<PublicKey>>,
    sftp_root: PathBuf,
    allow_sftp_write: bool,
    limiters: Arc<Mutex<PeerRateLimiters>>,
    channels: HashMap<ChannelId, Channel<russh::server::Msg>>,
}

impl ElysianSshSession {
    fn reject_publickey_only() -> Auth {
        Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(&[MethodKind::PublicKey][..])),
            partial_success: false,
        }
    }

    fn key_is_authorized(&self, key: &PublicKey) -> bool {
        self.authorized_keys
            .iter()
            .any(|allowed| allowed.key_data() == key.key_data())
    }

    fn record_failure(&self) {
        if let Ok(mut guard) = self.limiters.lock() {
            guard.record_failure(self.peer_ip);
        }
    }

    fn check_rate_limit(&self) -> Option<(AuthRateLimiter, u64)> {
        let mut guard = self.limiters.lock().ok()?;
        guard.snapshot(self.peer_ip)
    }

    fn record_success(&self) -> bool {
        match self.limiters.lock() {
            Ok(mut guard) => guard.record_success(self.peer_ip),
            Err(_) => false,
        }
    }
}

impl Handler for ElysianSshSession {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        // RFC 4252 §5.2: OpenSSH clients send `none` to discover allowed methods.
        // Always reject without incrementing the brute-force counter.
        let decision =
            self.policy
                .evaluate_auth(AuthMethod::None, &self.policy.new_rate_limiter(), 0);
        debug_assert_ne!(decision, AuthDecision::Allow);
        Ok(Self::reject_publickey_only())
    }

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        // Password bytes are intentionally ignored and never logged.
        self.record_failure();
        Ok(Self::reject_publickey_only())
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        _response: Option<russh::server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        self.record_failure();
        Ok(Self::reject_publickey_only())
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        let Some((rl, now)) = self.check_rate_limit() else {
            return Ok(Self::reject_publickey_only());
        };
        if rl.is_locked(now) {
            return Ok(Self::reject_publickey_only());
        }
        let kind = classify_ssh_public_key(offer.public_key);
        if kind == AllowedKeyKind::Rejected || !self.key_is_authorized(offer.public_key) {
            return Ok(Self::reject_publickey_only());
        }
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let Some((rl, now)) = self.check_rate_limit() else {
            return Ok(Self::reject_publickey_only());
        };

        let kind = classify_ssh_public_key(key.public_key);
        // russh 0.66.2 VerifiedPublicKey does not expose FIDO2 SK UP/UV wire flags.
        // Pass empty Fido2Flags so SkEd25519 fails closed whenever UP or UV is required.
        let decision = self.policy.evaluate_auth(
            AuthMethod::PublicKey {
                kind,
                fido2: Fido2Flags::default(),
            },
            &rl,
            now,
        );
        if decision != AuthDecision::Allow || !self.key_is_authorized(key.public_key) {
            self.record_failure();
            return Ok(Self::reject_publickey_only());
        }

        if !self.record_success() {
            return Ok(Self::reject_publickey_only());
        }
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<russh::server::Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.channels.len() >= MAX_CHANNELS_PER_SESSION {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        let id = channel.id();
        self.channels.insert(id, channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            let _ = session.channel_failure(channel);
            return Ok(());
        }
        let Some(chan) = self.channels.remove(&channel) else {
            let _ = session.channel_failure(channel);
            return Ok(());
        };
        let Ok(sftp_handler) = SandboxedSftpHandler::new(&self.sftp_root, self.allow_sftp_write)
        else {
            let _ = session.channel_failure(channel);
            return Ok(());
        };
        let _ = session.channel_success(channel);
        russh_sftp::server::run(chan.into_stream(), sftp_handler).await;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single_connection: bool,
        _x11_auth_protocol: &str,
        _x11_auth_cookie: &str,
        _x11_screen_number: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _variable_name: &str,
        _variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_failure(channel);
        Ok(())
    }
}

/// Convenience helper returning a `RunningServer` bound to an existing listener.
pub fn spawn_sshd_on_listener<'a>(
    server: &'a mut ElysianSshServer,
    russh_cfg: Arc<russh::server::Config>,
    listener: &'a TcpListener,
) -> RunningServer<impl Future<Output = std::io::Result<()>> + Unpin + Send + 'a> {
    server.run_on_socket(russh_cfg, listener)
}

/// Bind `cfg.bind_addr` and run the hardened SSH + SFTP daemon until SIGINT/SIGTERM.
pub fn run_sshd_blocking(cfg: SshServerConfig) -> Result<(), String> {
    let russh_cfg = cfg.to_russh_config()?;
    let mut server = ElysianSshServer::new(&cfg)?;
    let bind_addr = cfg.bind_addr;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to start tokio runtime: {e}"))?;

    rt.block_on(async move {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("failed to bind {bind_addr}: {e}"))?;
        let running = server.run_on_socket(russh_cfg, &listener);
        let handle = running.handle();

        tokio::spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let mut sigterm = signal(SignalKind::terminate()).ok();
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = async {
                        if let Some(ref mut s) = sigterm {
                            let _ = s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {}
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
            handle.shutdown("server shutting down".to_string());
        });

        running
            .await
            .map_err(|e| format!("SSH server terminated with I/O error: {e}"))
    })
}
