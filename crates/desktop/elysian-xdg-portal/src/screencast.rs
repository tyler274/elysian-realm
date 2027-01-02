//! Consent-gated `org.freedesktop.portal.ScreenCast` PipeWire DMA-BUF token broker.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::PortalError;
use crate::consent::{ConsentScope, ConsentStore, validate_app_id};

/// Maximum simultaneous active screencast sessions.
pub const MAX_SCREENCAST_SESSIONS: usize = 16;

/// Requested capture source type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceType {
    /// Full physical or virtual monitor output.
    Monitor,
    /// Single top-level window.
    Window,
    /// Headless virtual stream.
    Virtual,
}

impl SourceType {
    /// Parse a lowercase source type name.
    pub fn parse(raw: &str) -> Result<Self, PortalError> {
        match raw.trim() {
            "monitor" => Ok(Self::Monitor),
            "window" => Ok(Self::Window),
            "virtual" => Ok(Self::Virtual),
            other => Err(PortalError::InvalidInput(format!(
                "invalid screencast source type: {other}"
            ))),
        }
    }

    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Monitor => "monitor",
            Self::Window => "window",
            Self::Virtual => "virtual",
        }
    }
}

/// Cursor embedding mode for screencast streams.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CursorMode {
    /// Do not render cursor into stream frames.
    Hidden,
    /// Composite cursor into stream frames.
    Embedded,
    /// Deliver cursor coordinates as metadata.
    Metadata,
}

/// Active screencast session record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScreenCastSession {
    /// Opaque session identifier.
    pub session_id: String,
    /// Requesting client `app_id`.
    pub app_id: String,
    /// Selected capture source type.
    pub source_type: SourceType,
    /// Cursor mode.
    pub cursor_mode: CursorMode,
    /// PipeWire DMA-BUF stream token minted after explicit consent.
    pub pipewire_token: Option<String>,
    /// Logical PipeWire node ID assigned on start.
    pub pipewire_node_id: Option<u32>,
    /// Whether PipeWire audio handoff is enabled for this session.
    pub audio_handoff: bool,
    /// Optional validated PipeWire Unix socket path advertised on start.
    pub pipewire_socket: Option<String>,
}

/// Bounded consent-gated broker minting opaque PipeWire DMA-BUF tokens.
#[derive(Clone, Debug, Default)]
pub struct ScreenCastBackend {
    sessions: BTreeMap<String, ScreenCastSession>,
    next_seq: u64,
    next_node_id: u32,
    screencast_enabled: bool,
    audio_handoff_enabled: bool,
    pipewire_socket: Option<String>,
}

impl ScreenCastBackend {
    /// Construct an empty screencast broker.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: BTreeMap::new(),
            next_seq: 1,
            next_node_id: 100,
            screencast_enabled: true,
            audio_handoff_enabled: true,
            pipewire_socket: None,
        }
    }

    /// Configure screencast enablement and PipeWire audio/socket handoff flags.
    pub fn configure_handoff(
        &mut self,
        screencast_enabled: bool,
        audio_handoff_enabled: bool,
        pipewire_socket: Option<String>,
    ) {
        self.screencast_enabled = screencast_enabled;
        self.audio_handoff_enabled = audio_handoff_enabled;
        self.pipewire_socket = pipewire_socket;
    }

    /// Return whether screencast session creation and start are enabled.
    #[must_use]
    pub const fn screencast_enabled(&self) -> bool {
        self.screencast_enabled
    }

    /// Return whether PipeWire audio handoff is enabled.
    #[must_use]
    pub const fn audio_handoff_enabled(&self) -> bool {
        self.audio_handoff_enabled
    }

    /// Optional configured PipeWire Unix socket path.
    #[must_use]
    pub fn pipewire_socket(&self) -> Option<&str> {
        self.pipewire_socket.as_deref()
    }

    /// Number of active sessions.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Create a new unstarted screencast session.
    pub fn create_session(
        &mut self,
        app_id: &str,
        source_type: SourceType,
        cursor_mode: CursorMode,
    ) -> Result<String, PortalError> {
        if !self.screencast_enabled {
            return Err(PortalError::DeniedFailClosed(
                "org.freedesktop.portal.ScreenCast",
            ));
        }
        validate_app_id(app_id)?;
        if self.sessions.len() >= MAX_SCREENCAST_SESSIONS {
            return Err(PortalError::CapacityExceeded("MAX_SCREENCAST_SESSIONS"));
        }
        let seq = self.next_seq;
        let next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or(PortalError::CapacityExceeded("screencast sequence space"))?;
        let session_id = format!("sc-{seq}");
        if self.sessions.contains_key(&session_id) {
            return Err(PortalError::CapacityExceeded("duplicate session id"));
        }
        self.next_seq = next_seq;
        self.sessions.insert(
            session_id.clone(),
            ScreenCastSession {
                session_id: session_id.clone(),
                app_id: app_id.to_string(),
                source_type,
                cursor_mode,
                pipewire_token: None,
                pipewire_node_id: None,
                audio_handoff: self.audio_handoff_enabled,
                pipewire_socket: self.pipewire_socket.clone(),
            },
        );
        Ok(session_id)
    }

    /// Start a session and mint a PipeWire DMA-BUF token only after verifying consent.
    pub fn start_session(
        &mut self,
        session_id: &str,
        consent: &mut ConsentStore,
    ) -> Result<ScreenCastSession, PortalError> {
        if !self.screencast_enabled {
            return Err(PortalError::DeniedFailClosed(
                "org.freedesktop.portal.ScreenCast",
            ));
        }
        let (app_id, resource, already_started) = self
            .sessions
            .get(session_id)
            .map(|s| {
                (
                    s.app_id.clone(),
                    s.source_type.as_str(),
                    s.pipewire_token.is_some(),
                )
            })
            .ok_or_else(|| PortalError::NotFound(session_id.to_string()))?;
        if already_started {
            return Err(PortalError::InvalidInput(
                "screencast session already started".into(),
            ));
        }
        consent.authorize(&app_id, ConsentScope::ScreenCast, resource)?;

        let node_id = self.next_node_id;
        let next_node_id = self
            .next_node_id
            .checked_add(1)
            .ok_or(PortalError::CapacityExceeded("pipewire node id space"))?;
        self.next_node_id = next_node_id;
        let token = mint_token(node_id, self.next_seq);
        let sess = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| PortalError::NotFound(session_id.to_string()))?;
        sess.pipewire_token = Some(token);
        sess.pipewire_node_id = Some(node_id);
        sess.audio_handoff = self.audio_handoff_enabled;
        sess.pipewire_socket = self.pipewire_socket.clone();
        Ok(sess.clone())
    }

    /// Close a session and revoke its issued stream token.
    pub fn close_session(&mut self, session_id: &str) -> Result<(), PortalError> {
        self.sessions
            .remove(session_id)
            .map(|_| ())
            .ok_or_else(|| PortalError::NotFound(session_id.to_string()))
    }
}

fn mint_token(node_id: u32, seq: u64) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let hi = (nanos as u64) ^ u64::from(node_id).rotate_left(13);
    let lo = ((nanos >> 64) as u64) ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    format!("pw-dmabuf-{hi:016x}{lo:016x}")
}
