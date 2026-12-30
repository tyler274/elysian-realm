//! RFC 4253 / RFC 4252 / RFC 4254 sovereign SSH-2.0 session state machine,
//! Ed25519 userauth handler, window-checked channel table, and lock-free
//! absorbing session latch (`DAB-522`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::policy::{
    ALLOWED_CIPHERS, ALLOWED_HOST_KEYS, ALLOWED_KEX, ALLOWED_MACS, ED25519_KEY_LEN,
    Ed25519Verifier, ct_eq_bytes, negotiate_first_match, validate_ed25519_auth_method,
    validate_ed25519_pubkey_blob, validate_ed25519_signature_blob, validate_username,
};
use crate::wire::{
    SSH_MAX_CHANNELS, SSH_MAX_PAYLOAD_LEN, SSH_MAX_WINDOW_SIZE, SshError, WireReader, WireWriter,
    parse_ident_banner,
};

/// RFC 4253 message ID: `SSH_MSG_KEXINIT`.
pub const MSG_KEXINIT: u8 = 20;
/// RFC 4253 message ID: `SSH_MSG_NEWKEYS`.
pub const MSG_NEWKEYS: u8 = 21;
/// RFC 4253 message ID: `SSH_MSG_SERVICE_REQUEST`.
pub const MSG_SERVICE_REQUEST: u8 = 5;
/// RFC 4253 message ID: `SSH_MSG_SERVICE_ACCEPT`.
pub const MSG_SERVICE_ACCEPT: u8 = 6;
/// RFC 4252 message ID: `SSH_MSG_USERAUTH_REQUEST`.
pub const MSG_USERAUTH_REQUEST: u8 = 50;
/// RFC 4252 message ID: `SSH_MSG_USERAUTH_FAILURE`.
pub const MSG_USERAUTH_FAILURE: u8 = 51;
/// RFC 4252 message ID: `SSH_MSG_USERAUTH_SUCCESS`.
pub const MSG_USERAUTH_SUCCESS: u8 = 52;
/// RFC 4252 message ID: `SSH_MSG_USERAUTH_PK_OK`.
pub const MSG_USERAUTH_PK_OK: u8 = 60;
/// RFC 4254 message ID: `SSH_MSG_CHANNEL_OPEN`.
pub const MSG_CHANNEL_OPEN: u8 = 90;
/// RFC 4254 message ID: `SSH_MSG_CHANNEL_OPEN_CONFIRMATION`.
pub const MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
/// RFC 4254 message ID: `SSH_MSG_CHANNEL_WINDOW_ADJUST`.
pub const MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
/// RFC 4254 message ID: `SSH_MSG_CHANNEL_DATA`.
pub const MSG_CHANNEL_DATA: u8 = 94;
/// RFC 4254 message ID: `SSH_MSG_CHANNEL_EOF`.
pub const MSG_CHANNEL_EOF: u8 = 96;
/// RFC 4254 message ID: `SSH_MSG_CHANNEL_CLOSE`.
pub const MSG_CHANNEL_CLOSE: u8 = 97;
/// RFC 4254 message ID: `SSH_MSG_CHANNEL_REQUEST`.
pub const MSG_CHANNEL_REQUEST: u8 = 98;

/// Maximum failed authentication attempts before permanent revocation.
pub const MAX_AUTH_ATTEMPTS: u8 = 4;

/// Absorbing revocation bit stored in bit 63 of [`AtomicSshSessionLatch`].
pub const REVOKED_BIT: u64 = 1u64 << 63;
/// Authenticated state bit stored in bit 62 of [`AtomicSshSessionLatch`].
pub const AUTHENTICATED_BIT: u64 = 1u64 << 62;
const ACTIVE_MASK: u64 = 0xFFFF_FFFF;

/// Sovereign SSH-2.0 session lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Waiting for peer `SSH-2.0-...` identification banner.
    AwaitBanner,
    /// Waiting for `SSH_MSG_KEXINIT` algorithm negotiation.
    AwaitKexInit,
    /// Waiting for `SSH_MSG_NEWKEYS` activation.
    AwaitNewKeys,
    /// Waiting for `SSH_MSG_SERVICE_REQUEST("ssh-userauth")`.
    AwaitServiceRequest,
    /// Waiting for Ed25519 `SSH_MSG_USERAUTH_REQUEST`.
    AwaitUserAuth,
    /// Authenticated; `"session"` channels permitted.
    Authenticated,
    /// Permanently revoked (auth lockout, fatal policy error, or explicit abort).
    Revoked,
}

/// RFC 4254 channel lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelState {
    /// Channel open for data/requests.
    Open,
    /// Peer signaled EOF; no further incoming data accepted.
    Eof,
    /// Channel closed.
    Closed,
}

/// Tracked RFC 4254 `"session"` channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Channel {
    /// Server-assigned local channel ID.
    pub local_id: u32,
    /// Client-assigned remote channel ID.
    pub remote_id: u32,
    /// Remaining receive window granted to the peer.
    pub local_window: u32,
    /// Remaining send window granted by the peer.
    pub remote_window: u32,
    /// Negotiated maximum channel data payload.
    pub max_packet: u32,
    /// Current channel lifecycle state.
    pub state: ChannelState,
}

/// Builds the exact RFC 4252 section 7 signed byte buffer for `"publickey"`
/// Ed25519 authentication.
pub fn build_userauth_signed_data(
    session_id: &[u8],
    username: &str,
    pubkey_wire: &[u8],
) -> Result<Vec<u8>, SshError> {
    if session_id.is_empty() {
        return Err(SshError::KexFailed);
    }
    let mut w = WireWriter::new();
    w.write_string(session_id)?;
    w.write_u8(MSG_USERAUTH_REQUEST);
    w.write_string(username.as_bytes())?;
    w.write_string(b"ssh-connection")?;
    w.write_string(b"publickey")?;
    w.write_bool(true);
    w.write_string(b"ssh-ed25519")?;
    w.write_string(pubkey_wire)?;
    Ok(w.into_bytes())
}

/// Pure-safe sovereign SSH-2.0 server session state machine.
#[derive(Debug)]
pub struct SshSession {
    state: SessionState,
    session_id: Vec<u8>,
    authorized_keys: Vec<[u8; ED25519_KEY_LEN]>,
    authenticated_user: Option<String>,
    tx_seq: u32,
    rx_seq: u32,
    auth_attempts: u8,
    next_channel_id: u32,
    channels: BTreeMap<u32, Channel>,
}

impl SshSession {
    /// Creates a new session awaiting the peer `SSH-2.0-` banner.
    #[must_use]
    pub fn new(authorized_keys: Vec<[u8; ED25519_KEY_LEN]>) -> Self {
        Self {
            state: SessionState::AwaitBanner,
            session_id: Vec::new(),
            authorized_keys,
            authenticated_user: None,
            tx_seq: 0,
            rx_seq: 0,
            auth_attempts: 0,
            next_channel_id: 0,
            channels: BTreeMap::new(),
        }
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> SessionState {
        self.state
    }

    /// Returns the authenticated username once in [`SessionState::Authenticated`].
    #[must_use]
    pub fn authenticated_user(&self) -> Option<&str> {
        self.authenticated_user.as_deref()
    }

    /// Returns current open channel count.
    #[must_use]
    pub fn open_channel_count(&self) -> usize {
        self.channels.len()
    }

    /// Permanently revokes the session and clears all open channels.
    pub fn revoke(&mut self) {
        self.state = SessionState::Revoked;
        self.channels.clear();
    }

    /// Increments the receive sequence counter without wrap.
    pub fn advance_rx_seq(&mut self) -> Result<u32, SshError> {
        let cur = self.rx_seq;
        self.rx_seq = cur.checked_add(1).ok_or(SshError::SequenceOverflow)?;
        Ok(cur)
    }

    /// Increments the transmit sequence counter without wrap.
    pub fn advance_tx_seq(&mut self) -> Result<u32, SshError> {
        let cur = self.tx_seq;
        self.tx_seq = cur.checked_add(1).ok_or(SshError::SequenceOverflow)?;
        Ok(cur)
    }

    /// Processes the peer `SSH-2.0-...` identification banner.
    pub fn handle_banner<'a>(&mut self, raw: &'a [u8]) -> Result<&'a str, SshError> {
        if self.state != SessionState::AwaitBanner {
            return Err(SshError::InvalidStateTransition);
        }
        let banner = parse_ident_banner(raw)?;
        self.state = SessionState::AwaitKexInit;
        Ok(banner)
    }

    /// Negotiates sovereign algorithms from an RFC 4253 `SSH_MSG_KEXINIT` payload.
    pub fn handle_kexinit(
        &mut self,
        payload: &[u8],
    ) -> Result<(&'static str, &'static str), SshError> {
        if self.state != SessionState::AwaitKexInit {
            return Err(SshError::InvalidStateTransition);
        }
        let mut r = WireReader::new(payload);
        if r.read_u8()? != MSG_KEXINIT {
            return Err(SshError::InvalidStateTransition);
        }
        // Skip 16-byte KEX cookie.
        for _ in 0..16 {
            let _ = r.read_u8()?;
        }
        let kex_list = r.read_name_list()?;
        let host_key_list = r.read_name_list()?;
        let cipher_c2s = r.read_name_list()?;
        let cipher_s2c = r.read_name_list()?;
        let mac_c2s = r.read_name_list()?;
        let mac_s2c = r.read_name_list()?;
        let _comp_c2s = r.read_name_list()?;
        let _comp_s2c = r.read_name_list()?;
        let _lang_c2s = r.read_name_list()?;
        let _lang_s2c = r.read_name_list()?;
        let _first_kex_follows = r.read_bool()?;
        let _reserved = r.read_u32()?;
        r.finish()?;

        let kex = negotiate_first_match(&kex_list, ALLOWED_KEX)?;
        let _hk = negotiate_first_match(&host_key_list, ALLOWED_HOST_KEYS)?;
        let cipher = negotiate_first_match(&cipher_c2s, ALLOWED_CIPHERS)?;
        let _c_s2c = negotiate_first_match(&cipher_s2c, ALLOWED_CIPHERS)?;
        // AEAD ciphers use implicit authentication; if MAC lists are non-empty, enforce allowlist.
        if !mac_c2s.is_empty() && !cipher.contains("poly1305") && !cipher.contains("gcm") {
            let _ = negotiate_first_match(&mac_c2s, ALLOWED_MACS)?;
        }
        if !mac_s2c.is_empty() && !cipher.contains("poly1305") && !cipher.contains("gcm") {
            let _ = negotiate_first_match(&mac_s2c, ALLOWED_MACS)?;
        }

        self.state = SessionState::AwaitNewKeys;
        Ok((kex, cipher))
    }

    /// Completes key activation (`SSH_MSG_NEWKEYS`) with a non-empty session ID.
    pub fn handle_newkeys(&mut self, payload: &[u8], session_id: &[u8]) -> Result<(), SshError> {
        if self.state != SessionState::AwaitNewKeys {
            return Err(SshError::InvalidStateTransition);
        }
        if payload != [MSG_NEWKEYS] {
            return Err(SshError::InvalidStateTransition);
        }
        if session_id.is_empty() {
            return Err(SshError::KexFailed);
        }
        self.session_id = session_id.to_vec();
        self.state = SessionState::AwaitServiceRequest;
        Ok(())
    }

    /// Accepts only `ssh-userauth` service requests (RFC 4253 section 10).
    pub fn handle_service_request(&mut self, payload: &[u8]) -> Result<Vec<u8>, SshError> {
        if self.state != SessionState::AwaitServiceRequest {
            return Err(SshError::InvalidStateTransition);
        }
        let mut r = WireReader::new(payload);
        if r.read_u8()? != MSG_SERVICE_REQUEST {
            return Err(SshError::InvalidStateTransition);
        }
        let service = r.read_utf8()?;
        r.finish()?;
        if service != "ssh-userauth" {
            return Err(SshError::InvalidStateTransition);
        }
        self.state = SessionState::AwaitUserAuth;
        let mut w = WireWriter::new();
        w.write_u8(MSG_SERVICE_ACCEPT);
        w.write_string(b"ssh-userauth")?;
        Ok(w.into_bytes())
    }

    fn record_auth_failure(&mut self, err: SshError) -> SshError {
        self.auth_attempts = self.auth_attempts.saturating_add(1);
        if self.auth_attempts >= MAX_AUTH_ATTEMPTS {
            self.revoke();
            return SshError::TooManyAuthAttempts;
        }
        err
    }

    fn is_authorized_key(&self, candidate: &[u8; ED25519_KEY_LEN]) -> bool {
        let mut matched = false;
        for key in &self.authorized_keys {
            if ct_eq_bytes(key, candidate) {
                matched = true;
            }
        }
        matched
    }

    /// Handles an RFC 4252 `SSH_MSG_USERAUTH_REQUEST`, strictly enforcing
    /// Ed25519 key-only authentication and rejecting password/kbd-interactive.
    pub fn handle_userauth_request(
        &mut self,
        payload: &[u8],
        verifier: &dyn Ed25519Verifier,
    ) -> Result<Vec<u8>, SshError> {
        if self.state == SessionState::Revoked {
            return Err(SshError::SessionRevoked);
        }
        if self.state != SessionState::AwaitUserAuth {
            return Err(SshError::InvalidStateTransition);
        }

        let mut r = WireReader::new(payload);
        if r.read_u8()? != MSG_USERAUTH_REQUEST {
            return Err(self.record_auth_failure(SshError::InvalidStateTransition));
        }
        let username = r.read_utf8()?;
        if validate_username(username).is_err() {
            return Err(self.record_auth_failure(SshError::AuthDenied));
        }
        let service = r.read_utf8()?;
        if service != "ssh-connection" {
            return Err(self.record_auth_failure(SshError::AuthDenied));
        }
        let method = r.read_utf8()?;
        if let Err(err) = validate_ed25519_auth_method(method) {
            return Err(self.record_auth_failure(err));
        }

        let has_sig = r.read_bool()?;
        let key_alg = r.read_utf8()?;
        if key_alg != "ssh-ed25519" {
            return Err(self.record_auth_failure(SshError::WeakKeyAlgorithm));
        }
        let pubkey_wire = r.read_string()?;
        let pubkey = match validate_ed25519_pubkey_blob(pubkey_wire) {
            Ok(k) => k,
            Err(e) => return Err(self.record_auth_failure(e)),
        };

        if !self.is_authorized_key(&pubkey) {
            return Err(self.record_auth_failure(SshError::AuthDenied));
        }

        if !has_sig {
            r.finish()?;
            let mut w = WireWriter::new();
            w.write_u8(MSG_USERAUTH_PK_OK);
            w.write_string(b"ssh-ed25519")?;
            w.write_string(pubkey_wire)?;
            return Ok(w.into_bytes());
        }

        let sig_wire = r.read_string()?;
        r.finish()?;
        let sig = match validate_ed25519_signature_blob(sig_wire) {
            Ok(s) => s,
            Err(e) => return Err(self.record_auth_failure(e)),
        };
        let signed_data = build_userauth_signed_data(&self.session_id, username, pubkey_wire)?;
        if !verifier.verify(&pubkey, &signed_data, &sig) {
            return Err(self.record_auth_failure(SshError::AuthDenied));
        }

        self.authenticated_user = Some(String::from(username));
        self.state = SessionState::Authenticated;
        Ok(alloc::vec![MSG_USERAUTH_SUCCESS])
    }

    /// Opens an RFC 4254 `"session"` channel after authentication completes.
    pub fn handle_channel_open(&mut self, payload: &[u8]) -> Result<(u32, Vec<u8>), SshError> {
        if self.state != SessionState::Authenticated {
            return Err(if self.state == SessionState::Revoked {
                SshError::SessionRevoked
            } else {
                SshError::InvalidStateTransition
            });
        }
        if self.channels.len() >= SSH_MAX_CHANNELS {
            return Err(SshError::ChannelLimitReached);
        }
        let mut r = WireReader::new(payload);
        if r.read_u8()? != MSG_CHANNEL_OPEN {
            return Err(SshError::InvalidStateTransition);
        }
        let kind = r.read_utf8()?;
        let remote_id = r.read_u32()?;
        let remote_window = r.read_u32()?;
        let remote_max_pkt = r.read_u32()?;
        r.finish()?;
        if kind != "session" {
            return Err(SshError::UnsupportedChannelType);
        }
        let max_pkt = remote_max_pkt.clamp(1, SSH_MAX_PAYLOAD_LEN as u32);
        let local_id = self.next_channel_id;
        self.next_channel_id = local_id
            .checked_add(1)
            .ok_or(SshError::ArithmeticOverflow)?;
        let ch = Channel {
            local_id,
            remote_id,
            local_window: SSH_MAX_WINDOW_SIZE,
            remote_window: remote_window.min(SSH_MAX_WINDOW_SIZE),
            max_packet: max_pkt,
            state: ChannelState::Open,
        };
        self.channels.insert(local_id, ch);

        let mut w = WireWriter::new();
        w.write_u8(MSG_CHANNEL_OPEN_CONFIRMATION);
        w.write_u32(remote_id);
        w.write_u32(local_id);
        w.write_u32(ch.local_window);
        w.write_u32(ch.max_packet);
        Ok((local_id, w.into_bytes()))
    }

    /// Consumes remote window when transmitting channel data.
    pub fn debit_send_window(&mut self, local_id: u32, len: u32) -> Result<(), SshError> {
        let ch = self
            .channels
            .get_mut(&local_id)
            .ok_or(SshError::UnknownChannel)?;
        if ch.state != ChannelState::Open {
            return Err(SshError::InvalidStateTransition);
        }
        if len > ch.max_packet || len > ch.remote_window {
            return Err(SshError::ChannelWindowExceeded);
        }
        ch.remote_window -= len;
        Ok(())
    }

    /// Validates an RFC 4254 channel `"exec"` command string (non-empty,
    /// rejects NUL and control characters except `\t`).
    pub fn validate_exec_command(&self, local_id: u32, cmd: &str) -> Result<(), SshError> {
        if self.state != SessionState::Authenticated {
            return Err(SshError::InvalidStateTransition);
        }
        let ch = self
            .channels
            .get(&local_id)
            .ok_or(SshError::UnknownChannel)?;
        if ch.state != ChannelState::Open {
            return Err(SshError::InvalidStateTransition);
        }
        if cmd.is_empty()
            || cmd.len() > 4_096
            || cmd.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F)
        {
            return Err(SshError::InvalidCommand);
        }
        Ok(())
    }

    /// Closes an active channel and removes it from the channel table.
    pub fn close_channel(&mut self, local_id: u32) -> Result<(), SshError> {
        self.channels
            .remove(&local_id)
            .map(|_| ())
            .ok_or(SshError::UnknownChannel)
    }
}

/// Lock-free single-word absorbing session latch (`bit 63 = REVOKED_BIT`,
/// `bit 62 = AUTHENTICATED_BIT`, `bits 0..=31 = active channel count`).
pub struct AtomicSshSessionLatch {
    state: AtomicU64,
}

impl Default for AtomicSshSessionLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicSshSessionLatch {
    /// Creates an unauthenticated, unrevoked latch with zero active channels.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates an unauthenticated, unrevoked latch with zero active channels.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads the raw packed latch state.
    #[must_use]
    pub fn snapshot(&self) -> u64 {
        self.state.load(Ordering::Acquire)
    }

    /// Marks the session authenticated if not already revoked.
    pub fn mark_authenticated(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & REVOKED_BIT) != 0 {
                return false;
            }
            let next = cur | AUTHENTICATED_BIT;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Reserves one channel slot iff authenticated, not revoked, and below `SSH_MAX_CHANNELS`.
    pub fn try_open_channel(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & REVOKED_BIT) != 0 || (cur & AUTHENTICATED_BIT) == 0 {
                return false;
            }
            let active = cur & ACTIVE_MASK;
            if active >= SSH_MAX_CHANNELS as u64 {
                return false;
            }
            let next = (cur & !ACTIVE_MASK) | (active + 1);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Releases one previously opened channel slot.
    pub fn close_channel(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let active = cur & ACTIVE_MASK;
            if active == 0 {
                return;
            }
            let next = (cur & !ACTIVE_MASK) | (active - 1);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently revokes the session (absorbing latch; never clears).
    pub fn revoke(&self) {
        self.state.fetch_or(REVOKED_BIT, Ordering::AcqRel);
    }

    /// Returns `true` only once revoked AND all channels are closed.
    #[must_use]
    pub fn can_reclaim(&self) -> bool {
        let s = self.state.load(Ordering::Acquire);
        (s & REVOKED_BIT) != 0 && (s & ACTIVE_MASK) == 0
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::policy::{MockEd25519Verifier, encode_ed25519_pubkey_wire};
    use crate::wire::{SSH_MAX_PACKET_LEN, decode_binary_packet, encode_binary_packet};
    use alloc::vec;

    fn sample_kexinit(kex: &[&str], host: &[&str], cipher: &[&str]) -> Vec<u8> {
        let mut w = WireWriter::new();
        w.write_u8(MSG_KEXINIT);
        for i in 0..16u8 {
            w.write_u8(i);
        }
        w.write_name_list(kex).unwrap();
        w.write_name_list(host).unwrap();
        w.write_name_list(cipher).unwrap();
        w.write_name_list(cipher).unwrap();
        w.write_name_list(&[]).unwrap();
        w.write_name_list(&[]).unwrap();
        w.write_name_list(&["none"]).unwrap();
        w.write_name_list(&["none"]).unwrap();
        w.write_name_list(&[]).unwrap();
        w.write_name_list(&[]).unwrap();
        w.write_bool(false);
        w.write_u32(0);
        w.into_bytes()
    }

    fn sample_pubkey_request(
        user: &str,
        key_alg: &str,
        key_wire: &[u8],
        sig_wire: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut w = WireWriter::new();
        w.write_u8(MSG_USERAUTH_REQUEST);
        w.write_string(user.as_bytes()).unwrap();
        w.write_string(b"ssh-connection").unwrap();
        w.write_string(b"publickey").unwrap();
        w.write_bool(sig_wire.is_some());
        w.write_string(key_alg.as_bytes()).unwrap();
        w.write_string(key_wire).unwrap();
        if let Some(sig) = sig_wire {
            w.write_string(sig).unwrap();
        }
        w.into_bytes()
    }

    fn sample_sig_wire(sig_byte: u8) -> Vec<u8> {
        let mut w = WireWriter::new();
        w.write_string(b"ssh-ed25519").unwrap();
        w.write_string(&[sig_byte; 64]).unwrap();
        w.into_bytes()
    }

    #[test]
    fn framing_and_banner_reject_ssh1_and_bad_padding() {
        assert_eq!(
            parse_ident_banner(b"SSH-2.0-ElysianSSH_0.1\r\n"),
            Ok("SSH-2.0-ElysianSSH_0.1")
        );
        assert_eq!(
            parse_ident_banner(b"SSH-1.99-Legacy\r\n"),
            Err(SshError::InvalidIdent)
        );
        assert_eq!(
            parse_ident_banner(b"SSH-2.0-Bad\x00Name\r\n"),
            Err(SshError::InvalidIdent)
        );

        let pkt = encode_binary_packet(b"hello-ssh", 8, 0xAA).unwrap();
        let (payload, consumed) = decode_binary_packet(&pkt, 8, SSH_MAX_PACKET_LEN).unwrap();
        assert_eq!(payload, b"hello-ssh");
        assert_eq!(consumed, pkt.len());

        let mut bad_pad = pkt.clone();
        bad_pad[4] = 2; // < SSH_MIN_PADDING_LEN
        assert_eq!(
            decode_binary_packet(&bad_pad, 8, SSH_MAX_PACKET_LEN),
            Err(SshError::InvalidPadding)
        );
    }

    #[test]
    fn full_ed25519_key_only_handshake_and_channel_lifecycle() {
        let key = [0x42u8; 32];
        let key_wire = encode_ed25519_pubkey_wire(&key).unwrap();
        let mut sess = SshSession::new(vec![key]);
        assert_eq!(
            sess.handle_banner(b"SSH-2.0-OpenSSH_9.9\r\n"),
            Ok("SSH-2.0-OpenSSH_9.9")
        );

        let kex = sample_kexinit(
            &["curve25519-sha256"],
            &["ssh-ed25519"],
            &["chacha20-poly1305@openssh.com"],
        );
        assert_eq!(
            sess.handle_kexinit(&kex),
            Ok(("curve25519-sha256", "chacha20-poly1305@openssh.com"))
        );
        sess.handle_newkeys(&[MSG_NEWKEYS], &[0xAB; 32]).unwrap();

        let mut svc = WireWriter::new();
        svc.write_u8(MSG_SERVICE_REQUEST);
        svc.write_string(b"ssh-userauth").unwrap();
        assert_eq!(
            sess.handle_service_request(&svc.into_bytes()).unwrap()[0],
            MSG_SERVICE_ACCEPT
        );

        let verifier = MockEd25519Verifier { accept: true };
        // Probe returns PK_OK without authenticating.
        let probe = sample_pubkey_request("elysian", "ssh-ed25519", &key_wire, None);
        assert_eq!(
            sess.handle_userauth_request(&probe, &verifier).unwrap()[0],
            MSG_USERAUTH_PK_OK
        );
        assert_eq!(sess.state(), SessionState::AwaitUserAuth);

        // Signed request authenticates.
        let sig_wire = sample_sig_wire(0x77);
        let auth = sample_pubkey_request("elysian", "ssh-ed25519", &key_wire, Some(&sig_wire));
        assert_eq!(
            sess.handle_userauth_request(&auth, &verifier).unwrap(),
            vec![MSG_USERAUTH_SUCCESS]
        );
        assert_eq!(sess.state(), SessionState::Authenticated);
        assert_eq!(sess.authenticated_user(), Some("elysian"));

        // Open session channel & validate exec + window.
        let mut open = WireWriter::new();
        open.write_u8(MSG_CHANNEL_OPEN);
        open.write_string(b"session").unwrap();
        open.write_u32(7);
        open.write_u32(1024);
        open.write_u32(256);
        let (cid, resp) = sess.handle_channel_open(&open.into_bytes()).unwrap();
        assert_eq!(resp[0], MSG_CHANNEL_OPEN_CONFIRMATION);
        sess.validate_exec_command(cid, "uname -a").unwrap();
        assert_eq!(
            sess.validate_exec_command(cid, "bad\x00cmd"),
            Err(SshError::InvalidCommand)
        );
        sess.debit_send_window(cid, 256).unwrap();
        assert_eq!(
            sess.debit_send_window(cid, 257),
            Err(SshError::ChannelWindowExceeded)
        );
        sess.close_channel(cid).unwrap();
    }

    #[test]
    fn password_weak_keys_and_auth_lockout_fail_closed() {
        let key = [0x11u8; 32];
        let mut sess = SshSession::new(vec![key]);
        sess.handle_banner(b"SSH-2.0-Client\r\n").unwrap();
        let kex = sample_kexinit(
            &["sntrup761x25519-sha512@openssh.com"],
            &["ssh-ed25519"],
            &["aes256-gcm@openssh.com"],
        );
        sess.handle_kexinit(&kex).unwrap();
        sess.handle_newkeys(&[MSG_NEWKEYS], &[1u8; 32]).unwrap();
        let mut svc = WireWriter::new();
        svc.write_u8(MSG_SERVICE_REQUEST);
        svc.write_string(b"ssh-userauth").unwrap();
        sess.handle_service_request(&svc.into_bytes()).unwrap();

        let verifier = MockEd25519Verifier { accept: true };
        // Attempt 1: password rejected.
        let mut pw = WireWriter::new();
        pw.write_u8(MSG_USERAUTH_REQUEST);
        pw.write_string(b"elysian").unwrap();
        pw.write_string(b"ssh-connection").unwrap();
        pw.write_string(b"password").unwrap();
        pw.write_bool(false);
        pw.write_string(b"hunter2").unwrap();
        assert_eq!(
            sess.handle_userauth_request(&pw.into_bytes(), &verifier),
            Err(SshError::PasswordAuthForbidden)
        );

        // Attempt 2: keyboard-interactive rejected.
        let mut ki = WireWriter::new();
        ki.write_u8(MSG_USERAUTH_REQUEST);
        ki.write_string(b"elysian").unwrap();
        ki.write_string(b"ssh-connection").unwrap();
        ki.write_string(b"keyboard-interactive").unwrap();
        assert_eq!(
            sess.handle_userauth_request(&ki.into_bytes(), &verifier),
            Err(SshError::KeyboardInteractiveForbidden)
        );

        // Attempt 3: weak key algorithm rejected.
        let weak = sample_pubkey_request("elysian", "ssh-rsa", b"fake", None);
        assert_eq!(
            sess.handle_userauth_request(&weak, &verifier),
            Err(SshError::WeakKeyAlgorithm)
        );

        // Attempt 4: unknown key locks out & revokes session.
        let other_wire = encode_ed25519_pubkey_wire(&[0x99u8; 32]).unwrap();
        let bad = sample_pubkey_request("elysian", "ssh-ed25519", &other_wire, None);
        assert_eq!(
            sess.handle_userauth_request(&bad, &verifier),
            Err(SshError::TooManyAuthAttempts)
        );
        assert_eq!(sess.state(), SessionState::Revoked);
        assert_eq!(
            sess.handle_userauth_request(&bad, &verifier),
            Err(SshError::SessionRevoked)
        );
    }

    #[test]
    fn sequence_overflow_and_degenerate_keys_rejected() {
        let mut sess = SshSession::new(vec![]);
        sess.rx_seq = u32::MAX - 1;
        assert_eq!(sess.advance_rx_seq(), Ok(u32::MAX - 1));
        assert_eq!(sess.advance_rx_seq(), Err(SshError::SequenceOverflow));

        assert_eq!(
            encode_ed25519_pubkey_wire(&[0u8; 32]),
            Err(SshError::InvalidPublicKey)
        );
        assert_eq!(
            validate_ed25519_signature_blob(&{
                let mut w = WireWriter::new();
                w.write_string(b"ssh-ed25519").unwrap();
                w.write_string(&[0u8; 64]).unwrap();
                w.into_bytes()
            }),
            Err(SshError::InvalidSignature)
        );
    }
}
