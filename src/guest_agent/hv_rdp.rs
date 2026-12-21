//! Hyper-V Enhanced Session RDP negotiation codec & FSM over `vsock:3389`.

use super::policy::{PolicyError, VmClipboardPolicy};

/// Default `AF_VSOCK` port for Hyper-V Enhanced Session RDP.
pub const HYPERV_ENHANCED_RDP_PORT: u32 = 3389;
/// Wire magic prefix for Enhanced Session negotiation frames.
pub const ENHANCED_SESSION_MAGIC: [u8; 4] = *b"ELRD";
/// Current Enhanced Session negotiation wire version.
pub const ENHANCED_SESSION_VERSION: u8 = 1;
/// Exact encoded byte length of [`EnhancedSessionConfig`].
pub const ENHANCED_SESSION_FRAME_SIZE: usize = 20;

/// Errors returned by Enhanced Session negotiation and state transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnhancedSessionError {
    /// Input buffer is shorter than [`ENHANCED_SESSION_FRAME_SIZE`].
    Truncated,
    /// Unexpected wire magic.
    InvalidMagic,
    /// Unsupported wire version.
    UnsupportedVersion,
    /// Invalid CID, port, display geometry, or color depth.
    InvalidConfig,
    /// Illegal state transition for [`EnhancedSessionFsm`].
    InvalidStateTransition,
    /// Denied by per-VM policy.
    Policy(PolicyError),
}

/// Hyper-V Enhanced Session RDP display & transport parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnhancedSessionConfig {
    /// Target VM `AF_VSOCK` CID (`>= 3`, excluding reserved CIDs 0/1/2).
    pub vm_cid: u32,
    /// `AF_VSOCK` RDP port (typically [`HYPERV_ENHANCED_RDP_PORT`]).
    pub port: u32,
    /// Framebuffer width (`320..=7680`).
    pub width: u16,
    /// Framebuffer height (`200..=4320`).
    pub height: u16,
    /// Color depth in bits per pixel (`16`, `24`, or `32`).
    pub color_depth_bpp: u8,
    /// Whether clipboard redirection is requested inside the Enhanced Session.
    pub clipboard_enabled: bool,
}

impl EnhancedSessionConfig {
    /// Validate geometry, CID, port, and color depth.
    pub const fn validate(&self) -> Result<(), EnhancedSessionError> {
        if self.vm_cid < 3 || self.port == 0 {
            return Err(EnhancedSessionError::InvalidConfig);
        }
        if self.width < 320 || self.width > 7680 || self.height < 200 || self.height > 4320 {
            return Err(EnhancedSessionError::InvalidConfig);
        }
        if !matches!(self.color_depth_bpp, 16 | 24 | 32) {
            return Err(EnhancedSessionError::InvalidConfig);
        }
        Ok(())
    }

    /// Encode into 20 little-endian wire bytes.
    #[must_use]
    pub const fn encode(self) -> [u8; ENHANCED_SESSION_FRAME_SIZE] {
        let c = self.vm_cid.to_le_bytes();
        let p = self.port.to_le_bytes();
        let w = self.width.to_le_bytes();
        let h = self.height.to_le_bytes();
        [
            ENHANCED_SESSION_MAGIC[0],
            ENHANCED_SESSION_MAGIC[1],
            ENHANCED_SESSION_MAGIC[2],
            ENHANCED_SESSION_MAGIC[3],
            ENHANCED_SESSION_VERSION,
            self.color_depth_bpp,
            if self.clipboard_enabled { 1 } else { 0 },
            0,
            c[0],
            c[1],
            c[2],
            c[3],
            p[0],
            p[1],
            p[2],
            p[3],
            w[0],
            w[1],
            h[0],
            h[1],
        ]
    }

    /// Decode and strictly validate a negotiation frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, EnhancedSessionError> {
        if bytes.len() < ENHANCED_SESSION_FRAME_SIZE {
            return Err(EnhancedSessionError::Truncated);
        }
        if bytes[0..4] != ENHANCED_SESSION_MAGIC {
            return Err(EnhancedSessionError::InvalidMagic);
        }
        if bytes[4] != ENHANCED_SESSION_VERSION {
            return Err(EnhancedSessionError::UnsupportedVersion);
        }
        let color_depth_bpp = bytes[5];
        let clipboard_enabled = match bytes[6] {
            0 => false,
            1 => true,
            _ => return Err(EnhancedSessionError::InvalidConfig),
        };
        let vm_cid = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let port = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let width = u16::from_le_bytes([bytes[16], bytes[17]]);
        let height = u16::from_le_bytes([bytes[18], bytes[19]]);
        let cfg = Self {
            vm_cid,
            port,
            width,
            height,
            color_depth_bpp,
            clipboard_enabled,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

/// Lifecycle state of a Hyper-V Enhanced Session RDP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnhancedSessionState {
    /// No active Enhanced Session.
    Disconnected,
    /// Sent negotiation frame over `vsock:3389`, awaiting guest ack.
    Negotiating,
    /// Session established and active.
    Active,
    /// Graceful teardown in progress.
    Closing,
}

/// Strict state machine governing Enhanced Session RDP connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnhancedSessionFsm {
    /// Current state.
    pub state: EnhancedSessionState,
    /// Active negotiated session config (if any).
    pub config: Option<EnhancedSessionConfig>,
}

impl Default for EnhancedSessionFsm {
    fn default() -> Self {
        Self::new()
    }
}

impl EnhancedSessionFsm {
    /// Construct a new disconnected Enhanced Session FSM.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: EnhancedSessionState::Disconnected,
            config: None,
        }
    }

    /// Begin negotiating an Enhanced Session, enforcing per-VM policy.
    pub fn start_negotiation(
        &mut self,
        policy: &VmClipboardPolicy,
        cfg: EnhancedSessionConfig,
    ) -> Result<(), EnhancedSessionError> {
        if !matches!(self.state, EnhancedSessionState::Disconnected) {
            return Err(EnhancedSessionError::InvalidStateTransition);
        }
        if !policy.allow_rdp_enhanced_session {
            return Err(EnhancedSessionError::Policy(
                PolicyError::EnhancedSessionDenied,
            ));
        }
        if cfg.clipboard_enabled && !policy.allows_any_clipboard() {
            return Err(EnhancedSessionError::Policy(PolicyError::DirectionDenied));
        }
        cfg.validate()?;
        self.config = Some(cfg);
        self.state = EnhancedSessionState::Negotiating;
        Ok(())
    }

    /// Mark session active after guest acknowledgement (`Negotiating -> Active`).
    pub const fn accept(&mut self) -> Result<(), EnhancedSessionError> {
        if !matches!(self.state, EnhancedSessionState::Negotiating) {
            return Err(EnhancedSessionError::InvalidStateTransition);
        }
        self.state = EnhancedSessionState::Active;
        Ok(())
    }

    /// Begin teardown (`Negotiating | Active -> Closing`).
    pub const fn begin_close(&mut self) -> Result<(), EnhancedSessionError> {
        if !matches!(
            self.state,
            EnhancedSessionState::Negotiating | EnhancedSessionState::Active
        ) {
            return Err(EnhancedSessionError::InvalidStateTransition);
        }
        self.state = EnhancedSessionState::Closing;
        Ok(())
    }

    /// Complete teardown (`Closing -> Disconnected`).
    pub const fn finish_close(&mut self) -> Result<(), EnhancedSessionError> {
        if !matches!(self.state, EnhancedSessionState::Closing) {
            return Err(EnhancedSessionError::InvalidStateTransition);
        }
        self.state = EnhancedSessionState::Disconnected;
        self.config = None;
        Ok(())
    }
}
