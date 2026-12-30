//! Real-time audio/visual stream coordinator (`voicebox-rs` TTS barge-in) and
//! zero-network LiveUSB-to-installed-desktop session handoff.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use elysian_agent_guardrails::KillSwitch;

use crate::OverlayError;
use crate::panel::OverlayMode;

/// Hard upper bound on voice barge-in preemption latency (milliseconds).
pub const MAX_BARGE_IN_MS: u32 = 100;

/// Desktop screen capture feed backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameSource {
    /// `zwlr_screencopy_manager_v1` compositor capture.
    WaylandScreencopy,
    /// PipeWire portal/video stream feed.
    PipeWire,
}

/// Metadata header describing one captured frame fed to the vision pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoFrameMeta {
    /// Frame backend origin.
    pub source: FrameSource,
    /// Monotonic frame sequence number.
    pub seq: u64,
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Capture timestamp in milliseconds.
    pub timestamp_ms: u64,
}

/// `voicebox-rs` TTS audio chunk contract bound to a barge-in epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TtsChunk {
    /// Logical conversation turn identifier.
    pub turn_id: u64,
    /// Chunk index within the turn.
    pub chunk_seq: u32,
    /// Chunk playback duration in milliseconds.
    pub duration_ms: u32,
    /// Coordinator epoch stamped when synthesis began.
    pub epoch: u64,
}

/// Lock-free coordinator for Wayland/PipeWire frames and `voicebox-rs` TTS chunks
/// with sub-100ms barge-in preemption.
pub struct StreamCoordinator {
    tts_epoch: AtomicU64,
    last_frame_seq: AtomicU64,
}

impl Default for StreamCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamCoordinator {
    /// Creates a new stream coordinator starting at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tts_epoch: AtomicU64::new(0),
            last_frame_seq: AtomicU64::new(0),
        }
    }

    /// Creates a new stream coordinator starting at epoch `0`.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            tts_epoch: AtomicU64::new(0),
            last_frame_seq: AtomicU64::new(0),
        }
    }

    /// Returns the active TTS stream epoch (`Acquire`).
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.tts_epoch.load(Ordering::Acquire)
    }

    /// Publishes the latest captured frame sequence number monotonically (`AcqRel`).
    ///
    /// Uses an `Acquire` read-before-RMW fast path so duplicate or stale frame
    /// sequences never issue a locked `fetch_max` bus transaction.
    pub fn submit_frame(&self, frame: VideoFrameMeta) -> u64 {
        let cur = self.last_frame_seq.load(Ordering::Acquire);
        if frame.seq <= cur {
            return cur;
        }
        self.last_frame_seq
            .fetch_max(frame.seq, Ordering::AcqRel)
            .max(frame.seq)
    }

    /// Preempts active TTS playback on user barge-in, advancing the epoch and
    /// verifying the cancellation completed within [`MAX_BARGE_IN_MS`].
    pub fn barge_in(&self, kill_switch: &KillSwitch, latency_ms: u32) -> Result<u64, OverlayError> {
        if latency_ms > MAX_BARGE_IN_MS {
            return Err(OverlayError::BargeInDeadlineExceeded { latency_ms });
        }
        let ks_epoch = kill_switch.voice_interrupt();
        let next = self
            .tts_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        Ok(next.max(ks_epoch))
    }

    /// Admits a `voicebox-rs` TTS chunk only if the kill switch is disarmed and
    /// the chunk belongs to the current non-preempted epoch.
    pub fn accept_tts_chunk(
        &self,
        chunk: TtsChunk,
        kill_switch: &KillSwitch,
    ) -> Result<(), OverlayError> {
        if kill_switch.snapshot().killed {
            return Err(OverlayError::Guardrail(
                elysian_agent_guardrails::GuardrailError::KillSwitchEngaged,
            ));
        }
        let current = self.tts_epoch.load(Ordering::Acquire);
        if chunk.epoch != current {
            return Err(OverlayError::StaleStreamEpoch {
                chunk_epoch: chunk.epoch,
                current_epoch: current,
            });
        }
        Ok(())
    }
}

/// Execution environment hosting the Skydive overlay session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionEnvironment {
    /// Ephemeral LiveUSB installer environment.
    LiveUsb,
    /// Persistent installed Elysian desktop.
    InstalledDesktop,
}

/// Accessibility settings preserved across LiveUSB-to-desktop handoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessibilityPrefs {
    /// High-contrast theme toggle.
    pub high_contrast: bool,
    /// UI font scaling percentage (e.g. `100`..=`200`).
    pub font_scale_pct: u16,
    /// Screen-reader integration toggle.
    pub screen_reader: bool,
    /// Reduced-motion animations toggle.
    pub reduced_motion: bool,
    /// Live captions enabled toggle.
    pub captions_enabled: bool,
}

/// Seamless zero-network session handoff payload from LiveUSB to installed desktop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionHandoffBundle {
    /// Environment producing this bundle.
    pub env: SessionEnvironment,
    /// Non-zero persistent session identifier.
    pub session_id: u64,
    /// Number of conversation turns preserved across handoff.
    pub thread_turn_count: u32,
    /// Last active provider ID from `elysian-llm-router`.
    pub provider_id: u32,
    /// Last active hot-swap generation.
    pub route_generation: u32,
    /// Accessibility settings carried across handoff.
    pub a11y: AccessibilityPrefs,
    /// Always `false`: handoff never requires network access.
    pub network_required: bool,
    /// Overlay mode after handoff (always resets to safe [`OverlayMode::Guide`]).
    pub mode: OverlayMode,
}

/// Transfers an active LiveUSB overlay session to the installed desktop without
/// network access, preserving thread history and accessibility preferences and
/// resetting the overlay mode to [`OverlayMode::Guide`].
pub const fn handoff_liveusb_to_installed(
    src: SessionHandoffBundle,
) -> Result<SessionHandoffBundle, OverlayError> {
    if !matches!(src.env, SessionEnvironment::LiveUsb) {
        return Err(OverlayError::InvalidHandoffTransition);
    }
    if src.network_required {
        return Err(OverlayError::HandoffRequiresNetwork);
    }
    if src.session_id == 0 {
        return Err(OverlayError::InvalidSessionId);
    }
    Ok(SessionHandoffBundle {
        env: SessionEnvironment::InstalledDesktop,
        session_id: src.session_id,
        thread_turn_count: src.thread_turn_count,
        provider_id: src.provider_id,
        route_generation: src.route_generation,
        a11y: src.a11y,
        network_required: false,
        mode: OverlayMode::Guide,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn stream_barge_in_and_zero_network_handoff() {
        let ks = KillSwitch::new();
        let coord = StreamCoordinator::new();
        let frame = VideoFrameMeta {
            source: FrameSource::WaylandScreencopy,
            seq: 5,
            width: 1920,
            height: 1080,
            timestamp_ms: 1000,
        };
        assert_eq!(coord.submit_frame(frame), 5);
        assert_eq!(
            coord.accept_tts_chunk(
                TtsChunk {
                    turn_id: 1,
                    chunk_seq: 0,
                    duration_ms: 40,
                    epoch: 0,
                },
                &ks
            ),
            Ok(())
        );
        assert_eq!(
            coord.barge_in(&ks, MAX_BARGE_IN_MS + 1),
            Err(OverlayError::BargeInDeadlineExceeded {
                latency_ms: MAX_BARGE_IN_MS + 1
            })
        );
        let e1 = coord.barge_in(&ks, 42).unwrap();
        assert_eq!(e1, 1);
        assert_eq!(
            coord.accept_tts_chunk(
                TtsChunk {
                    turn_id: 1,
                    chunk_seq: 1,
                    duration_ms: 40,
                    epoch: 0,
                },
                &ks
            ),
            Err(OverlayError::StaleStreamEpoch {
                chunk_epoch: 0,
                current_epoch: 1
            })
        );

        let a11y = AccessibilityPrefs {
            high_contrast: true,
            font_scale_pct: 125,
            screen_reader: true,
            reduced_motion: true,
            captions_enabled: true,
        };
        let live = SessionHandoffBundle {
            env: SessionEnvironment::LiveUsb,
            session_id: 99,
            thread_turn_count: 12,
            provider_id: 3,
            route_generation: 2,
            a11y,
            network_required: false,
            mode: OverlayMode::Execute,
        };
        let installed = handoff_liveusb_to_installed(live).unwrap();
        assert_eq!(installed.env, SessionEnvironment::InstalledDesktop);
        assert_eq!(installed.session_id, 99);
        assert_eq!(installed.thread_turn_count, 12);
        assert_eq!(installed.a11y, a11y);
        assert!(!installed.network_required);
        assert_eq!(installed.mode, OverlayMode::Guide);
        assert_eq!(
            handoff_liveusb_to_installed(installed),
            Err(OverlayError::InvalidHandoffTransition)
        );
    }
}
