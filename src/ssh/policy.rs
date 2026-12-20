//! Pure-safe, zero-I/O SSH security policy and auth state machine.
//!
//! Intentionally imports neither `russh`, `ssh-key`, nor `tokio` so that all
//! invariants can be verified directly under Miri (Tree Borrows) and Kani.

/// Default SSH listening port for Cyrene.
pub const CYRENE_SSH_PORT: u16 = 42069;

/// Default maximum consecutive authentication failures before lockout.
pub const DEFAULT_MAX_AUTH_FAILURES: u8 = 5;

/// Default lockout duration (seconds) after hitting `max_auth_failures`.
pub const DEFAULT_LOCKOUT_SECS: u64 = 300;

/// Maximum accepted length of a single OpenSSH `authorized_keys` line.
pub const MAX_AUTH_KEY_LINE_LEN: usize = 4096;

/// Canonical post-quantum hybrid KEX algorithm name.
pub const PQ_KEX_MLKEM768_X25519: &str = "mlkem768x25519-sha256";

/// Classical modern KEX fallback name (only allowed when `require_pq_kex == false`).
pub const CLASSICAL_KEX_CURVE25519: &str = "curve25519-sha256";

/// Allowed OpenSSH public key algorithm identifiers (key-only policy).
pub const KEY_TYPE_ED25519: &str = "ssh-ed25519";
pub const KEY_TYPE_SK_ED25519: &str = "sk-ssh-ed25519@openssh.com";

/// Allowed symmetric ciphers in preference order.
pub const ALLOWED_CIPHERS: &[&str] = &["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"];

/// Allowed EtM MAC algorithms in preference order.
pub const ALLOWED_MACS: &[&str] = &[
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
];

/// Errors returned by SSH policy validation and KEX checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    ZeroPort,
    ZeroMaxAuthFailures,
    ZeroLockoutDuration,
    LegacyKexRejected,
    PostQuantumKexRequired,
}

impl PolicyError {
    /// Human-readable error message.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ZeroPort => "SSH port must be non-zero",
            Self::ZeroMaxAuthFailures => "max_auth_failures must be >= 1",
            Self::ZeroLockoutDuration => "lockout_secs must be >= 1",
            Self::LegacyKexRejected => "legacy or unknown KEX algorithm rejected",
            Self::PostQuantumKexRequired => {
                "classical KEX rejected because require_pq_kex is enabled"
            }
        }
    }
}

/// Key algorithm classification for strict Ed25519 + FIDO2 key-only auth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedKeyKind {
    Ed25519,
    SkEd25519,
    Rejected,
}

impl AllowedKeyKind {
    /// Canonical OpenSSH wire name for allowed key kinds.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => KEY_TYPE_ED25519,
            Self::SkEd25519 => KEY_TYPE_SK_ED25519,
            Self::Rejected => "rejected",
        }
    }

    /// Whether this key kind requires FIDO2 `UP`/`UV` flags.
    pub const fn is_fido2(self) -> bool {
        matches!(self, Self::SkEd25519)
    }
}

/// FIDO2 authenticator assertion flags (`sk-ssh-ed25519@openssh.com`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Fido2Flags {
    /// User Presence (`UP`, wire bit `0x01`).
    pub user_presence: bool,
    /// User Verification (`UV`, wire bit `0x04`).
    pub user_verification: bool,
}

impl Fido2Flags {
    /// Decode `UP` and `UV` flags from the OpenSSH SK signature flag byte.
    pub const fn from_wire_byte(flags: u8) -> Self {
        Self {
            user_presence: (flags & 0x01) != 0,
            user_verification: (flags & 0x04) != 0,
        }
    }
}

/// Key exchange algorithm classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KexAlgorithm {
    MlKem768X25519Sha256,
    Curve25519Sha256,
    LegacyOrUnknown,
}

impl KexAlgorithm {
    /// Whether this KEX algorithm provides post-quantum hybrid protection.
    pub const fn is_pq(self) -> bool {
        matches!(self, Self::MlKem768X25519Sha256)
    }

    /// Whether this KEX algorithm is legacy or unknown (always rejected).
    pub const fn is_legacy(self) -> bool {
        matches!(self, Self::LegacyOrUnknown)
    }
}

/// Byte-exact equality helper without `memcmp` unwinding blowup under Kani.
pub const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Classify a KEX algorithm identifier string.
pub const fn classify_kex(name: &str) -> KexAlgorithm {
    let b = name.as_bytes();
    if bytes_eq(b, PQ_KEX_MLKEM768_X25519.as_bytes()) {
        KexAlgorithm::MlKem768X25519Sha256
    } else if bytes_eq(b, CLASSICAL_KEX_CURVE25519.as_bytes()) {
        KexAlgorithm::Curve25519Sha256
    } else {
        KexAlgorithm::LegacyOrUnknown
    }
}

/// Classify a public key type identifier string.
pub const fn classify_key_type(name: &[u8]) -> AllowedKeyKind {
    if bytes_eq(name, KEY_TYPE_ED25519.as_bytes()) {
        AllowedKeyKind::Ed25519
    } else if bytes_eq(name, KEY_TYPE_SK_ED25519.as_bytes()) {
        AllowedKeyKind::SkEd25519
    } else {
        AllowedKeyKind::Rejected
    }
}

/// Authentication method presented by an SSH client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    None,
    PublicKey {
        kind: AllowedKeyKind,
        fido2: Fido2Flags,
    },
    Password,
    KeyboardInteractive,
    HostBased,
    GssapiWithMic,
}

/// Fail-closed reason an authentication attempt was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDenyReason {
    RateLimited,
    PasswordDisabled,
    MethodNotAllowed,
    UnsupportedKeyType,
    MissingFido2UserPresence,
    MissingFido2UserVerification,
}

/// Result of evaluating an authentication attempt against [`SshPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDecision {
    Allow,
    Deny(AuthDenyReason),
}

/// Fixed-memory, fail-closed authentication rate limiter with monotonic lockout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthRateLimiter {
    pub failures: u8,
    pub max_failures: u8,
    pub lockout_secs: u64,
    pub locked_until_secs: Option<u64>,
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_AUTH_FAILURES, DEFAULT_LOCKOUT_SECS)
    }
}

impl AuthRateLimiter {
    /// Construct a new limiter (zero thresholds fail closed on first failure).
    pub const fn new(max_failures: u8, lockout_secs: u64) -> Self {
        Self {
            failures: 0,
            max_failures,
            lockout_secs,
            locked_until_secs: None,
        }
    }

    /// Whether the client is currently locked out at timestamp `now_secs`.
    pub const fn is_locked(&self, now_secs: u64) -> bool {
        match self.locked_until_secs {
            Some(until) => now_secs < until,
            None => false,
        }
    }

    /// Record a failed auth attempt; triggers or extends lockout monotonically.
    pub fn record_failure(&mut self, now_secs: u64) {
        self.failures = self.failures.saturating_add(1);
        if self.max_failures == 0 || self.failures >= self.max_failures {
            let duration = if self.lockout_secs == 0 {
                1
            } else {
                self.lockout_secs
            };
            let until = now_secs.saturating_add(duration);
            self.locked_until_secs = match self.locked_until_secs {
                Some(prev) if prev > until => Some(prev),
                _ => Some(until),
            };
        }
    }

    /// Clear failure state on success, refusing to bypass an active lockout.
    pub fn record_success(&mut self, now_secs: u64) -> Result<(), AuthDenyReason> {
        if self.is_locked(now_secs) {
            return Err(AuthDenyReason::RateLimited);
        }
        self.failures = 0;
        self.locked_until_secs = None;
        Ok(())
    }
}

/// Hardened SSH daemon policy with fail-closed defaults for Cyrene.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshPolicy {
    pub port: u16,
    pub allow_password_auth: bool,
    pub allow_keyboard_interactive: bool,
    pub allow_hostbased_auth: bool,
    pub allow_gssapi_auth: bool,
    pub require_fido2_up: bool,
    pub require_fido2_uv: bool,
    pub require_pq_kex: bool,
    pub allow_authorized_key_commands: bool,
    pub max_auth_failures: u8,
    pub lockout_secs: u64,
}

impl Default for SshPolicy {
    fn default() -> Self {
        Self {
            port: CYRENE_SSH_PORT,
            allow_password_auth: false,
            allow_keyboard_interactive: false,
            allow_hostbased_auth: false,
            allow_gssapi_auth: false,
            require_fido2_up: true,
            require_fido2_uv: true,
            require_pq_kex: true,
            allow_authorized_key_commands: false,
            max_auth_failures: DEFAULT_MAX_AUTH_FAILURES,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
        }
    }
}

impl SshPolicy {
    /// Validate policy bounds before constructing server config.
    pub const fn validate(&self) -> Result<(), PolicyError> {
        if self.port == 0 {
            return Err(PolicyError::ZeroPort);
        }
        if self.max_auth_failures == 0 {
            return Err(PolicyError::ZeroMaxAuthFailures);
        }
        if self.lockout_secs == 0 {
            return Err(PolicyError::ZeroLockoutDuration);
        }
        Ok(())
    }

    /// Check whether `kex` is permitted under this policy.
    pub const fn check_kex(&self, kex: KexAlgorithm) -> Result<(), PolicyError> {
        if kex.is_legacy() {
            return Err(PolicyError::LegacyKexRejected);
        }
        if self.require_pq_kex && !kex.is_pq() {
            return Err(PolicyError::PostQuantumKexRequired);
        }
        Ok(())
    }

    /// Evaluate an authentication attempt with rate-limit lockout taking precedence.
    pub const fn evaluate_auth(
        &self,
        method: AuthMethod,
        limiter: &AuthRateLimiter,
        now_secs: u64,
    ) -> AuthDecision {
        if limiter.is_locked(now_secs) {
            return AuthDecision::Deny(AuthDenyReason::RateLimited);
        }
        match method {
            AuthMethod::None => AuthDecision::Deny(AuthDenyReason::MethodNotAllowed),
            AuthMethod::Password => {
                if self.allow_password_auth {
                    AuthDecision::Allow
                } else {
                    AuthDecision::Deny(AuthDenyReason::PasswordDisabled)
                }
            }
            AuthMethod::KeyboardInteractive => {
                if self.allow_keyboard_interactive {
                    AuthDecision::Allow
                } else {
                    AuthDecision::Deny(AuthDenyReason::MethodNotAllowed)
                }
            }
            AuthMethod::HostBased => {
                if self.allow_hostbased_auth {
                    AuthDecision::Allow
                } else {
                    AuthDecision::Deny(AuthDenyReason::MethodNotAllowed)
                }
            }
            AuthMethod::GssapiWithMic => {
                if self.allow_gssapi_auth {
                    AuthDecision::Allow
                } else {
                    AuthDecision::Deny(AuthDenyReason::MethodNotAllowed)
                }
            }
            AuthMethod::PublicKey { kind, fido2 } => match kind {
                AllowedKeyKind::Ed25519 => AuthDecision::Allow,
                AllowedKeyKind::SkEd25519 => {
                    if self.require_fido2_up && !fido2.user_presence {
                        AuthDecision::Deny(AuthDenyReason::MissingFido2UserPresence)
                    } else if self.require_fido2_uv && !fido2.user_verification {
                        AuthDecision::Deny(AuthDenyReason::MissingFido2UserVerification)
                    } else {
                        AuthDecision::Allow
                    }
                }
                AllowedKeyKind::Rejected => AuthDecision::Deny(AuthDenyReason::UnsupportedKeyType),
            },
        }
    }

    /// Construct a fresh [`AuthRateLimiter`] matching this policy's thresholds.
    pub const fn new_rate_limiter(&self) -> AuthRateLimiter {
        AuthRateLimiter::new(self.max_auth_failures, self.lockout_secs)
    }
}

/// Errors reported by [`validate_authorized_key_line`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizedKeyLineError {
    EmptyOrComment,
    TooLong,
    ControlCharacter,
    MissingKeyBlob,
    UnsupportedKeyType,
    DisallowedOption,
    MissingFido2VerifyOption,
    NoTouchOptionRejected,
}

/// Check whether `haystack` contains `needle` as a bounded ASCII substring.
const fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let limit = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= limit {
        let mut j = 0usize;
        let mut matched = true;
        while j < needle.len() {
            if haystack[i + j] != needle[j] {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return true;
        }
        i += 1;
    }
    false
}

/// Validate a single OpenSSH `authorized_keys` line against [`SshPolicy`].
///
/// Written with bounded byte indexing (zero heap allocations, zero `memchr`)
/// so it is directly analyzable by Miri and Kani.
pub fn validate_authorized_key_line(
    line: &str,
    policy: &SshPolicy,
) -> Result<AllowedKeyKind, AuthorizedKeyLineError> {
    validate_authorized_key_line_bytes(line.as_bytes(), policy)
}

/// Byte-slice core of [`validate_authorized_key_line`] (avoids UTF-8 validation
/// overhead when proving panic-freedom and policy invariants under Kani).
pub fn validate_authorized_key_line_bytes(
    bytes: &[u8],
    policy: &SshPolicy,
) -> Result<AllowedKeyKind, AuthorizedKeyLineError> {
    if bytes.len() > MAX_AUTH_KEY_LINE_LEN {
        return Err(AuthorizedKeyLineError::TooLong);
    }

    // Reject control characters (allow space and tab only).
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if (b < 0x20 && b != b'\t') || b == 0x7f {
            return Err(AuthorizedKeyLineError::ControlCharacter);
        }
        i += 1;
    }

    // Skip leading ASCII whitespace.
    let mut pos = 0usize;
    while pos < bytes.len() && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
        pos += 1;
    }
    if pos == bytes.len() || bytes[pos] == b'#' {
        return Err(AuthorizedKeyLineError::EmptyOrComment);
    }

    // Read first whitespace-delimited token (either key type or options field).
    let tok1_start = pos;
    while pos < bytes.len() && bytes[pos] != b' ' && bytes[pos] != b'\t' {
        pos += 1;
    }
    let tok1 = &bytes[tok1_start..pos];

    let (options, key_type, blob_search_start) = match classify_key_type(tok1) {
        AllowedKeyKind::Ed25519 | AllowedKeyKind::SkEd25519 => (&[][..], tok1, pos),
        AllowedKeyKind::Rejected => {
            // Skip whitespace to check whether tok1 was an OpenSSH options prefix.
            while pos < bytes.len() && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
                pos += 1;
            }
            if pos >= bytes.len() {
                return Err(AuthorizedKeyLineError::UnsupportedKeyType);
            }
            let tok2_start = pos;
            while pos < bytes.len() && bytes[pos] != b' ' && bytes[pos] != b'\t' {
                pos += 1;
            }
            let tok2 = &bytes[tok2_start..pos];
            match classify_key_type(tok2) {
                AllowedKeyKind::Ed25519 | AllowedKeyKind::SkEd25519 => (tok1, tok2, pos),
                AllowedKeyKind::Rejected => return Err(AuthorizedKeyLineError::UnsupportedKeyType),
            }
        }
    };

    let kind = classify_key_type(key_type);
    if !options.is_empty() {
        if contains_bytes(options, b"no-touch-required") && policy.require_fido2_up {
            return Err(AuthorizedKeyLineError::NoTouchOptionRejected);
        }
        if !policy.allow_authorized_key_commands
            && (contains_bytes(options, b"command=")
                || contains_bytes(options, b"permitopen=")
                || contains_bytes(options, b"environment="))
        {
            return Err(AuthorizedKeyLineError::DisallowedOption);
        }
    }

    if kind.is_fido2() && policy.require_fido2_uv && !contains_bytes(options, b"verify-required") {
        return Err(AuthorizedKeyLineError::MissingFido2VerifyOption);
    }

    // Confirm a non-empty base64 key blob token follows the key type.
    let mut bpos = blob_search_start;
    while bpos < bytes.len() && (bytes[bpos] == b' ' || bytes[bpos] == b'\t') {
        bpos += 1;
    }
    let blob_start = bpos;
    while bpos < bytes.len() && bytes[bpos] != b' ' && bytes[bpos] != b'\t' {
        bpos += 1;
    }
    if bpos == blob_start {
        return Err(AuthorizedKeyLineError::MissingKeyBlob);
    }

    Ok(kind)
}

/// Maximum accepted length of a virtual SFTP path sent by a client.
pub const MAX_SFTP_PATH_LEN: usize = 4096;

/// Pure-safe validation for virtual SFTP paths (zero I/O, zero allocations).
///
/// Rejects:
/// - paths longer than [`MAX_SFTP_PATH_LEN`]
/// - NUL, control characters (`< 0x20` or `0x7f`), and backslashes (`\`)
/// - any `..` path segment (traversal outside the sandbox root)
///
/// Leading `/` is permitted (virtual root relative to the configured sandbox).
pub fn is_safe_sftp_virtual_path(path: &str) -> bool {
    is_safe_sftp_virtual_path_bytes(path.as_bytes())
}

/// Byte-slice core of [`is_safe_sftp_virtual_path`].
pub fn is_safe_sftp_virtual_path_bytes(bytes: &[u8]) -> bool {
    if bytes.len() > MAX_SFTP_PATH_LEN {
        return false;
    }

    let mut i = 0usize;
    let mut seg_start = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 || b == 0x7f || b == b'\\' {
            return false;
        }
        if b == b'/' {
            let seg = &bytes[seg_start..i];
            if seg.len() == 2 && seg[0] == b'.' && seg[1] == b'.' {
                return false;
            }
            seg_start = i + 1;
        }
        i += 1;
    }

    let tail = &bytes[seg_start..];
    !(tail.len() == 2 && tail[0] == b'.' && tail[1] == b'.')
}

/// Maximum accepted length of an SSH username in a remote-installer profile.
pub const MAX_SSH_USER_LEN: usize = 32;

/// Maximum accepted length of a hostname or IP literal in a remote-installer profile.
pub const MAX_SSH_HOST_LEN: usize = 253;

/// Errors returned by [`RemoteInstallSshProfile::validate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteProfileError {
    ZeroPort,
    PasswordFallbackDisallowed,
    StrictHostKeyRequired,
    AgentForwardingDisallowed,
    InvalidUser,
    InvalidHost,
}

impl RemoteProfileError {
    /// Human-readable error message.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ZeroPort => "remote SSH port must be non-zero",
            Self::PasswordFallbackDisallowed => {
                "remote-installer SSH profile forbids password fallback"
            }
            Self::StrictHostKeyRequired => {
                "remote-installer SSH profile requires StrictHostKeyChecking=yes"
            }
            Self::AgentForwardingDisallowed => {
                "remote-installer SSH profile forbids SSH agent forwarding"
            }
            Self::InvalidUser => "remote SSH username is invalid",
            Self::InvalidHost => "remote SSH hostname or IP literal is invalid",
        }
    }
}

/// Pure-safe validation for SSH usernames (no leading `-`, safe ASCII subset).
pub const fn is_safe_ssh_user_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_SSH_USER_LEN {
        return false;
    }
    if bytes[0] == b'-' {
        return false;
    }
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let ok = b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.';
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

/// Pure-safe validation for SSH hostnames or IPv4/IPv6 literals (no leading `-`,
/// no whitespace/control chars/shell delimiters, no `/` or `@`).
pub const fn is_safe_ssh_host_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_SSH_HOST_LEN {
        return false;
    }
    if bytes[0] == b'-' {
        return false;
    }
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let ok = b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':' || b == b'%';
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

/// Pure-safe remote-installer SSH client profile (fail-closed defaults).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteInstallSshProfile {
    pub port: u16,
    pub require_pq_kex: bool,
    pub strict_host_key_checking: bool,
    pub batch_mode: bool,
    pub allow_password_fallback: bool,
    pub enable_agent_forwarding: bool,
}

impl Default for RemoteInstallSshProfile {
    fn default() -> Self {
        Self {
            port: CYRENE_SSH_PORT,
            require_pq_kex: true,
            strict_host_key_checking: true,
            batch_mode: true,
            allow_password_fallback: false,
            enable_agent_forwarding: false,
        }
    }
}

impl RemoteInstallSshProfile {
    /// Validate policy invariants without inspecting user/host strings.
    pub const fn validate(&self) -> Result<(), RemoteProfileError> {
        if self.port == 0 {
            return Err(RemoteProfileError::ZeroPort);
        }
        if self.allow_password_fallback {
            return Err(RemoteProfileError::PasswordFallbackDisallowed);
        }
        if !self.strict_host_key_checking {
            return Err(RemoteProfileError::StrictHostKeyRequired);
        }
        if self.enable_agent_forwarding {
            return Err(RemoteProfileError::AgentForwardingDisallowed);
        }
        Ok(())
    }

    /// Validate both policy invariants and the target `user` and `host`.
    pub const fn validate_target(&self, user: &str, host: &str) -> Result<(), RemoteProfileError> {
        if let Err(e) = self.validate() {
            return Err(e);
        }
        if !is_safe_ssh_user_bytes(user.as_bytes()) {
            return Err(RemoteProfileError::InvalidUser);
        }
        if !is_safe_ssh_host_bytes(host.as_bytes()) {
            return Err(RemoteProfileError::InvalidHost);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_fail_closed_cyrene_hardened() {
        let p = SshPolicy::default();
        assert_eq!(p.port, 42069);
        assert!(!p.allow_password_auth);
        assert!(!p.allow_keyboard_interactive);
        assert!(!p.allow_hostbased_auth);
        assert!(!p.allow_gssapi_auth);
        assert!(p.require_fido2_up);
        assert!(p.require_fido2_uv);
        assert!(p.require_pq_kex);
        assert!(!p.allow_authorized_key_commands);
        assert_eq!(p.validate(), Ok(()));
    }

    #[test]
    fn pq_kex_and_legacy_rejection() {
        let strict = SshPolicy::default();
        assert_eq!(
            strict.check_kex(classify_kex("mlkem768x25519-sha256")),
            Ok(())
        );
        assert_eq!(
            strict.check_kex(classify_kex("curve25519-sha256")),
            Err(PolicyError::PostQuantumKexRequired)
        );
        assert_eq!(
            strict.check_kex(classify_kex("diffie-hellman-group1-sha1")),
            Err(PolicyError::LegacyKexRejected)
        );

        let fallback = SshPolicy {
            require_pq_kex: false,
            ..SshPolicy::default()
        };
        assert_eq!(
            fallback.check_kex(classify_kex("curve25519-sha256")),
            Ok(())
        );
        assert_eq!(
            fallback.check_kex(classify_kex("diffie-hellman-group14-sha1")),
            Err(PolicyError::LegacyKexRejected)
        );
    }

    #[test]
    fn auth_enforces_key_only_fido2_up_uv_and_rate_limit() {
        let p = SshPolicy::default();
        let mut rl = p.new_rate_limiter();

        assert_eq!(
            p.evaluate_auth(AuthMethod::Password, &rl, 100),
            AuthDecision::Deny(AuthDenyReason::PasswordDisabled)
        );
        assert_eq!(
            p.evaluate_auth(AuthMethod::None, &rl, 100),
            AuthDecision::Deny(AuthDenyReason::MethodNotAllowed)
        );
        assert_eq!(
            p.evaluate_auth(
                AuthMethod::PublicKey {
                    kind: AllowedKeyKind::Rejected,
                    fido2: Fido2Flags::default()
                },
                &rl,
                100
            ),
            AuthDecision::Deny(AuthDenyReason::UnsupportedKeyType)
        );
        assert_eq!(
            p.evaluate_auth(
                AuthMethod::PublicKey {
                    kind: AllowedKeyKind::SkEd25519,
                    fido2: Fido2Flags::from_wire_byte(0x00)
                },
                &rl,
                100
            ),
            AuthDecision::Deny(AuthDenyReason::MissingFido2UserPresence)
        );
        assert_eq!(
            p.evaluate_auth(
                AuthMethod::PublicKey {
                    kind: AllowedKeyKind::SkEd25519,
                    fido2: Fido2Flags::from_wire_byte(0x01)
                },
                &rl,
                100
            ),
            AuthDecision::Deny(AuthDenyReason::MissingFido2UserVerification)
        );
        assert_eq!(
            p.evaluate_auth(
                AuthMethod::PublicKey {
                    kind: AllowedKeyKind::SkEd25519,
                    fido2: Fido2Flags::from_wire_byte(0x05)
                },
                &rl,
                100
            ),
            AuthDecision::Allow
        );

        // Lock out after max_auth_failures.
        for _ in 0..DEFAULT_MAX_AUTH_FAILURES {
            rl.record_failure(100);
        }
        assert!(rl.is_locked(100));
        assert!(rl.is_locked(399));
        assert!(!rl.is_locked(400));
        assert_eq!(
            p.evaluate_auth(
                AuthMethod::PublicKey {
                    kind: AllowedKeyKind::Ed25519,
                    fido2: Fido2Flags::default()
                },
                &rl,
                200
            ),
            AuthDecision::Deny(AuthDenyReason::RateLimited)
        );
        assert_eq!(rl.record_success(200), Err(AuthDenyReason::RateLimited));
        assert_eq!(rl.record_success(400), Ok(()));
        assert_eq!(rl.failures, 0);
    }

    #[test]
    fn authorized_keys_line_validation() {
        let p = SshPolicy::default();
        assert_eq!(
            validate_authorized_key_line(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest user@cyrene",
                &p
            ),
            Ok(AllowedKeyKind::Ed25519)
        );
        assert_eq!(
            validate_authorized_key_line(
                "verify-required sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5AAAAItest ssh:",
                &p
            ),
            Ok(AllowedKeyKind::SkEd25519)
        );
        assert_eq!(
            validate_authorized_key_line(
                "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5AAAAItest ssh:",
                &p
            ),
            Err(AuthorizedKeyLineError::MissingFido2VerifyOption)
        );
        assert_eq!(
            validate_authorized_key_line(
                "no-touch-required,verify-required sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5AAAAItest ssh:",
                &p
            ),
            Err(AuthorizedKeyLineError::NoTouchOptionRejected)
        );
        assert_eq!(
            validate_authorized_key_line(
                "command=\"/bin/sh\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest user@cyrene",
                &p
            ),
            Err(AuthorizedKeyLineError::DisallowedOption)
        );
        assert_eq!(
            validate_authorized_key_line("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQtest rsa", &p),
            Err(AuthorizedKeyLineError::UnsupportedKeyType)
        );
        assert_eq!(
            validate_authorized_key_line("ssh-ed25519\nAAAAC3NzaC1lZDI1NTE5AAAAItest", &p),
            Err(AuthorizedKeyLineError::ControlCharacter)
        );
    }

    #[test]
    fn sftp_virtual_path_validation() {
        assert!(is_safe_sftp_virtual_path(""));
        assert!(is_safe_sftp_virtual_path("/"));
        assert!(is_safe_sftp_virtual_path("/hello.txt"));
        assert!(is_safe_sftp_virtual_path("dir/sub/file..name"));
        assert!(is_safe_sftp_virtual_path("dir/..."));
        assert!(!is_safe_sftp_virtual_path(".."));
        assert!(!is_safe_sftp_virtual_path("../etc/passwd"));
        assert!(!is_safe_sftp_virtual_path("/a/../b"));
        assert!(!is_safe_sftp_virtual_path("a/b/.."));
        assert!(!is_safe_sftp_virtual_path("a\\b"));
        assert!(!is_safe_sftp_virtual_path("bad\0name"));
        assert!(!is_safe_sftp_virtual_path("bad\nname"));
    }

    #[test]
    fn remote_install_ssh_profile_defaults_and_guards() {
        let p = RemoteInstallSshProfile::default();
        assert_eq!(p.port, CYRENE_SSH_PORT);
        assert!(p.require_pq_kex);
        assert!(p.strict_host_key_checking);
        assert!(p.batch_mode);
        assert!(!p.allow_password_fallback);
        assert!(!p.enable_agent_forwarding);
        assert_eq!(p.validate_target("cyrene", "192.0.2.10"), Ok(()));
        assert_eq!(p.validate_target("root", "fe80::1"), Ok(()));
        assert_eq!(
            p.validate_target("-oProxyCommand=x", "192.0.2.10"),
            Err(RemoteProfileError::InvalidUser)
        );
        assert_eq!(
            p.validate_target("cyrene", "host;id"),
            Err(RemoteProfileError::InvalidHost)
        );
        assert_eq!(
            p.validate_target("cyrene", "user@host"),
            Err(RemoteProfileError::InvalidHost)
        );
        assert_eq!(
            RemoteInstallSshProfile {
                allow_password_fallback: true,
                ..p
            }
            .validate(),
            Err(RemoteProfileError::PasswordFallbackDisallowed)
        );
        assert_eq!(
            RemoteInstallSshProfile {
                strict_host_key_checking: false,
                ..p
            }
            .validate(),
            Err(RemoteProfileError::StrictHostKeyRequired)
        );
        assert_eq!(
            RemoteInstallSshProfile {
                enable_agent_forwarding: true,
                ..p
            }
            .validate(),
            Err(RemoteProfileError::AgentForwardingDisallowed)
        );
    }
}
