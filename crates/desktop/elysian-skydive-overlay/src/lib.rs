//! Pure-safe LiveUSB-to-Desktop Skydive Wayland overlay state machine
//! (`DAB-1059`, `DAB-1055`).
//!
//! Integrates directly with `elysian-agent-guardrails` (capabilities, HITL
//! tokens, absorbing kill switch) and `elysian-llm-router` (lock-free
//! mid-thread provider hot-swapping) with `#![forbid(unsafe_code)]`:
//! - [`panel`]: Global `Ctrl+Space` / `Super+Space` overlay panel model.
//! - [`guide`]: Non-destructive Wayland layer-shell callouts with zero input injection.
//! - [`execute`]: AT-SPI2 / `uinput` agent cursor gated by capabilities and HITL tokens.
//! - [`stream`]: Screencopy/PipeWire + `voicebox-rs` TTS barge-in coordinator and
//!   zero-network LiveUSB-to-desktop session handoff.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod execute;
pub mod guide;
pub mod panel;
pub mod stream;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use elysian_agent_guardrails::GuardrailError;
pub use execute::{
    AtSpiAction, ExecuteAction, ExecuteController, ExecuteReceipt, ExecuteRequest, UinputEvent,
};
pub use guide::{
    GuideAnnotation, GuideSurface, LayerShellAnchor, MAX_GUIDE_ANNOTATIONS, OverlayRect,
    authorize_guide_input,
};
pub use panel::{
    AudioWaveformSample, GlobalPanelState, MAX_WAVEFORM_LEVEL, OverlayHotkey, OverlayMode,
    PanelVisibility, ProviderPill,
};
pub use stream::{
    AccessibilityPrefs, FrameSource, MAX_BARGE_IN_MS, SessionEnvironment, SessionHandoffBundle,
    StreamCoordinator, TtsChunk, VideoFrameMeta, handoff_liveusb_to_installed,
};

/// Shared fail-closed error returned by `elysian-skydive-overlay`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayError {
    /// Any input injection or mutating action attempted while in `Guide` mode.
    GuideModeForbidsInput,
    /// Guide overlay annotation table reached [`MAX_GUIDE_ANNOTATIONS`].
    AnnotationTableFull,
    /// Overlay rectangle has zero extent or overflows `u32` bounds.
    InvalidRect,
    /// Audio waveform sample exceeded [`MAX_WAVEFORM_LEVEL`].
    InvalidWaveformSample,
    /// Underlying guardrail check failed closed.
    Guardrail(GuardrailError),
    /// TTS chunk belongs to a stale/preempted voice-interrupt epoch.
    StaleStreamEpoch {
        /// Chunk epoch submitted by producer.
        chunk_epoch: u64,
        /// Current coordinator epoch.
        current_epoch: u64,
    },
    /// Barge-in cancellation latency exceeded [`MAX_BARGE_IN_MS`].
    BargeInDeadlineExceeded {
        /// Observed cancellation latency in milliseconds.
        latency_ms: u32,
    },
    /// LiveUSB-to-desktop handoff called from an invalid source/target pair.
    InvalidHandoffTransition,
    /// Handoff attempted to require network connectivity.
    HandoffRequiresNetwork,
    /// Handoff rejected zero session identifier.
    InvalidSessionId,
}

impl From<GuardrailError> for OverlayError {
    fn from(err: GuardrailError) -> Self {
        Self::Guardrail(err)
    }
}
