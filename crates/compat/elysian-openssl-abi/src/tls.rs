//! Pure-Rust `SSL_CTX`/`SSL` TLS 1.2/1.3 cipher, ALPN, SNI, and lifecycle
//! configuration state machine (no cryptographic operations or wire I/O).

use crate::{MAX_ALPN_PROTOCOLS, MAX_CIPHER_SUITES};

/// Permitted modern TLS protocol versions (SSLv2, SSLv3, TLS 1.0, and TLS 1.1
/// are intentionally excluded).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TlsVersion {
    /// TLS 1.2 (`0x0303`).
    Tls12,
    /// TLS 1.3 (`0x0304`).
    Tls13,
}

impl TlsVersion {
    /// Returns the TLS wire-protocol version code.
    #[must_use]
    pub const fn wire_code(self) -> u16 {
        match self {
            Self::Tls12 => 0x0303,
            Self::Tls13 => 0x0304,
        }
    }
}

/// Allowlisted AEAD cipher suites (zero RC4, DES, 3DES, NULL, EXPORT, or MD5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CipherSuite {
    /// `TLS_AES_128_GCM_SHA256` (`0x1301`).
    TlsAes128GcmSha256,
    /// `TLS_AES_256_GCM_SHA384` (`0x1302`).
    TlsAes256GcmSha384,
    /// `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`).
    TlsChacha20Poly1305Sha256,
    /// `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (`0xC02B`).
    TlsEcdheEcdsaWithAes128GcmSha256,
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` (`0xC02C`).
    TlsEcdheEcdsaWithAes256GcmSha384,
    /// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (`0xC02F`).
    TlsEcdheRsaWithAes128GcmSha256,
    /// `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` (`0xC030`).
    TlsEcdheRsaWithAes256GcmSha384,
    /// `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` (`0xCCA9`).
    TlsEcdheEcdsaWithChacha20Poly1305Sha256,
    /// `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` (`0xCCA8`).
    TlsEcdheRsaWithChacha20Poly1305Sha256,
}

impl CipherSuite {
    /// Returns the IANA 16-bit cipher suite identifier.
    #[must_use]
    pub const fn iana_id(self) -> u16 {
        match self {
            Self::TlsAes128GcmSha256 => 0x1301,
            Self::TlsAes256GcmSha384 => 0x1302,
            Self::TlsChacha20Poly1305Sha256 => 0x1303,
            Self::TlsEcdheEcdsaWithAes128GcmSha256 => 0xC02B,
            Self::TlsEcdheEcdsaWithAes256GcmSha384 => 0xC02C,
            Self::TlsEcdheRsaWithAes128GcmSha256 => 0xC02F,
            Self::TlsEcdheRsaWithAes256GcmSha384 => 0xC030,
            Self::TlsEcdheEcdsaWithChacha20Poly1305Sha256 => 0xCCA9,
            Self::TlsEcdheRsaWithChacha20Poly1305Sha256 => 0xCCA8,
        }
    }

    /// Returns `true` for TLS 1.3 suites.
    #[must_use]
    pub const fn is_tls13(self) -> bool {
        matches!(
            self,
            Self::TlsAes128GcmSha256 | Self::TlsAes256GcmSha384 | Self::TlsChacha20Poly1305Sha256
        )
    }

    /// Returns the OpenSSL canonical name for this suite.
    #[must_use]
    pub const fn openssl_name(self) -> &'static str {
        match self {
            Self::TlsAes128GcmSha256 => "TLS_AES_128_GCM_SHA256",
            Self::TlsAes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
            Self::TlsChacha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256",
            Self::TlsEcdheEcdsaWithAes128GcmSha256 => "ECDHE-ECDSA-AES128-GCM-SHA256",
            Self::TlsEcdheEcdsaWithAes256GcmSha384 => "ECDHE-ECDSA-AES256-GCM-SHA384",
            Self::TlsEcdheRsaWithAes128GcmSha256 => "ECDHE-RSA-AES128-GCM-SHA256",
            Self::TlsEcdheRsaWithAes256GcmSha384 => "ECDHE-RSA-AES256-GCM-SHA384",
            Self::TlsEcdheEcdsaWithChacha20Poly1305Sha256 => "ECDHE-ECDSA-CHACHA20-POLY1305",
            Self::TlsEcdheRsaWithChacha20Poly1305Sha256 => "ECDHE-RSA-CHACHA20-POLY1305",
        }
    }
}

/// Errors produced by TLS configuration and session state transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsError {
    /// Minimum version exceeds maximum version.
    InvalidVersionRange,
    /// Cipher list exceeds [`MAX_CIPHER_SUITES`] or is empty.
    InvalidCipherList,
    /// ALPN protocol list exceeds [`MAX_ALPN_PROTOCOLS`] or has invalid length.
    InvalidAlpn,
    /// ALPN wire payload is truncated, empty-entry, or has trailing bytes.
    MalformedAlpnWire,
    /// SNI hostname failed length or DNS-label validation.
    InvalidSni,
    /// Negotiated parameters violate the configured context policy.
    PolicyMismatch,
    /// State transition is invalid for the current [`SslState`].
    InvalidState,
}

/// Lifecycle states of [`SslSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SslState {
    /// Newly created, not yet configured for handshake.
    Init,
    /// Validated context configuration applied.
    Configured,
    /// Handshake in progress inside the backing Rust TLS engine.
    Handshaking,
    /// Handshake succeeded; session parameters recorded.
    Established,
    /// `close_notify` shutdown initiated.
    ShutdownSent,
    /// Fatal alert latched; session cannot recover.
    AlertFatal,
    /// Session cleanly closed.
    Closed,
}

/// Validates an SNI hostname (`1..=253` ASCII bytes, labels `1..=63`, no
/// leading/trailing `-`, no whitespace or control bytes).
pub fn validate_sni_hostname(host: &str) -> Result<(), TlsError> {
    if host.is_empty() || host.len() > 253 {
        return Err(TlsError::InvalidSni);
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(TlsError::InvalidSni);
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(TlsError::InvalidSni);
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(TlsError::InvalidSni);
        }
    }
    Ok(())
}

/// Encodes ALPN protocol identifiers into TLS length-prefixed wire format.
pub fn encode_alpn_wire(protocols: &[&str]) -> Result<Vec<u8>, TlsError> {
    if protocols.len() > MAX_ALPN_PROTOCOLS {
        return Err(TlsError::InvalidAlpn);
    }
    let mut out = Vec::new();
    for proto in protocols {
        let raw = proto.as_bytes();
        if raw.is_empty() || raw.len() > 255 {
            return Err(TlsError::InvalidAlpn);
        }
        out.push(raw.len() as u8);
        out.extend_from_slice(raw);
    }
    Ok(out)
}

/// Parses TLS length-prefixed ALPN wire bytes back into protocol strings.
pub fn parse_alpn_wire(wire: &[u8]) -> Result<Vec<String>, TlsError> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < wire.len() {
        let len = wire[idx] as usize;
        idx += 1;
        if len == 0 || idx.saturating_add(len) > wire.len() {
            return Err(TlsError::MalformedAlpnWire);
        }
        if out.len() >= MAX_ALPN_PROTOCOLS {
            return Err(TlsError::InvalidAlpn);
        }
        let text =
            core::str::from_utf8(&wire[idx..idx + len]).map_err(|_| TlsError::MalformedAlpnWire)?;
        out.push(text.to_owned());
        idx += len;
    }
    Ok(out)
}

/// Configuration state modeled after OpenSSL `SSL_CTX`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SslContextConfig {
    min_version: TlsVersion,
    max_version: TlsVersion,
    ciphers: Vec<CipherSuite>,
    alpn_protocols: Vec<String>,
    verify_peer: bool,
}

impl Default for SslContextConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl SslContextConfig {
    /// Creates a fail-closed default config (`TLS 1.2..=1.3`, AEAD suites,
    /// `verify_peer = true`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            min_version: TlsVersion::Tls12,
            max_version: TlsVersion::Tls13,
            ciphers: vec![
                CipherSuite::TlsAes256GcmSha384,
                CipherSuite::TlsAes128GcmSha256,
                CipherSuite::TlsChacha20Poly1305Sha256,
                CipherSuite::TlsEcdheEcdsaWithAes256GcmSha384,
                CipherSuite::TlsEcdheRsaWithAes256GcmSha384,
                CipherSuite::TlsEcdheEcdsaWithAes128GcmSha256,
                CipherSuite::TlsEcdheRsaWithAes128GcmSha256,
            ],
            alpn_protocols: Vec::new(),
            verify_peer: true,
        }
    }

    /// Sets the allowed TLS version range.
    pub fn set_version_range(
        &mut self,
        min_version: TlsVersion,
        max_version: TlsVersion,
    ) -> Result<(), TlsError> {
        if min_version > max_version {
            return Err(TlsError::InvalidVersionRange);
        }
        self.min_version = min_version;
        self.max_version = max_version;
        Ok(())
    }

    /// Replaces the allowlisted cipher suite list.
    pub fn set_ciphers(&mut self, ciphers: &[CipherSuite]) -> Result<(), TlsError> {
        if ciphers.is_empty() || ciphers.len() > MAX_CIPHER_SUITES {
            return Err(TlsError::InvalidCipherList);
        }
        self.ciphers.clear();
        self.ciphers.extend_from_slice(ciphers);
        Ok(())
    }

    /// Sets the ALPN protocol preference list.
    pub fn set_alpn_protocols(&mut self, protocols: &[&str]) -> Result<(), TlsError> {
        let wire = encode_alpn_wire(protocols)?;
        self.alpn_protocols = parse_alpn_wire(&wire)?;
        Ok(())
    }

    /// Configures peer certificate verification (`true` by default).
    pub fn set_verify_peer(&mut self, verify_peer: bool) {
        self.verify_peer = verify_peer;
    }

    /// Returns `(min_version, max_version)`.
    #[must_use]
    pub const fn version_range(&self) -> (TlsVersion, TlsVersion) {
        (self.min_version, self.max_version)
    }

    /// Returns the configured cipher suites.
    #[must_use]
    pub fn ciphers(&self) -> &[CipherSuite] {
        &self.ciphers
    }

    /// Returns the configured ALPN protocols.
    #[must_use]
    pub fn alpn_protocols(&self) -> &[String] {
        &self.alpn_protocols
    }

    /// Returns whether peer certificate verification is enabled.
    #[must_use]
    pub const fn verify_peer(&self) -> bool {
        self.verify_peer
    }
}

/// Configuration and lifecycle state machine modeled after OpenSSL `SSL`.
#[derive(Clone, Debug)]
pub struct SslSession {
    config: SslContextConfig,
    state: SslState,
    sni_hostname: Option<String>,
    negotiated_version: Option<TlsVersion>,
    negotiated_cipher: Option<CipherSuite>,
    negotiated_alpn: Option<String>,
    fatal_alert_code: Option<u8>,
}

impl SslSession {
    /// Creates a new session bound to `config`.
    #[must_use]
    pub fn new(config: SslContextConfig) -> Self {
        Self {
            config,
            state: SslState::Configured,
            sni_hostname: None,
            negotiated_version: None,
            negotiated_cipher: None,
            negotiated_alpn: None,
            fatal_alert_code: None,
        }
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> SslState {
        self.state
    }

    /// Returns the configured SNI hostname, if any.
    #[must_use]
    pub fn sni_hostname(&self) -> Option<&str> {
        self.sni_hostname.as_deref()
    }

    /// Returns the negotiated TLS version once established.
    #[must_use]
    pub const fn negotiated_version(&self) -> Option<TlsVersion> {
        self.negotiated_version
    }

    /// Returns the negotiated cipher suite once established.
    #[must_use]
    pub const fn negotiated_cipher(&self) -> Option<CipherSuite> {
        self.negotiated_cipher
    }

    /// Returns the negotiated ALPN protocol once established.
    #[must_use]
    pub fn negotiated_alpn(&self) -> Option<&str> {
        self.negotiated_alpn.as_deref()
    }

    /// Sets and validates the SNI hostname before the handshake starts.
    pub fn set_sni(&mut self, host: &str) -> Result<(), TlsError> {
        if !matches!(self.state, SslState::Init | SslState::Configured) {
            return Err(TlsError::InvalidState);
        }
        validate_sni_hostname(host)?;
        self.sni_hostname = Some(host.to_owned());
        Ok(())
    }

    /// Transitions `Configured -> Handshaking`.
    pub fn begin_handshake(&mut self) -> Result<(), TlsError> {
        if self.state != SslState::Configured {
            return Err(TlsError::InvalidState);
        }
        self.state = SslState::Handshaking;
        Ok(())
    }

    /// Records verified handshake parameters and transitions
    /// `Handshaking -> Established`.
    pub fn complete_handshake(
        &mut self,
        version: TlsVersion,
        cipher: CipherSuite,
        alpn: Option<&str>,
    ) -> Result<(), TlsError> {
        if self.state != SslState::Handshaking {
            return Err(TlsError::InvalidState);
        }
        if !(self.config.min_version..=self.config.max_version).contains(&version) {
            return Err(TlsError::PolicyMismatch);
        }
        if (version == TlsVersion::Tls13) != cipher.is_tls13() {
            return Err(TlsError::PolicyMismatch);
        }
        if !self.config.ciphers.contains(&cipher) {
            return Err(TlsError::PolicyMismatch);
        }
        if let Some(proto) = alpn
            && !self.config.alpn_protocols.iter().any(|p| p == proto)
        {
            return Err(TlsError::PolicyMismatch);
        }
        self.negotiated_version = Some(version);
        self.negotiated_cipher = Some(cipher);
        self.negotiated_alpn = alpn.map(str::to_owned);
        self.state = SslState::Established;
        Ok(())
    }

    /// Initiates a clean shutdown from `Established -> ShutdownSent`.
    pub fn shutdown(&mut self) -> Result<(), TlsError> {
        if self.state != SslState::Established {
            return Err(TlsError::InvalidState);
        }
        self.state = SslState::ShutdownSent;
        Ok(())
    }

    /// Latches a fatal alert code into terminal [`SslState::AlertFatal`].
    pub fn fail_fatal(&mut self, alert_code: u8) {
        self.fatal_alert_code = Some(alert_code);
        self.state = SslState::AlertFatal;
    }

    /// Returns the latched fatal alert code, if any.
    #[must_use]
    pub const fn fatal_alert_code(&self) -> Option<u8> {
        self.fatal_alert_code
    }

    /// Transitions a non-fatal session to [`SslState::Closed`].
    pub fn close(&mut self) {
        if self.state != SslState::AlertFatal {
            self.state = SslState::Closed;
        }
    }
}
