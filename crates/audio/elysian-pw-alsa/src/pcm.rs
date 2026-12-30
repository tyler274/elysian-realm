//! Pure-safe ALSA PCM PipeWire module state, hw_params, and mmap ring core.

use elysian_rt_audio::{AlsaPcmMmapDesc, AudioError, validate_alsa_mmap_desc};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Maximum frames accepted in a single pointer advance call.
pub const ALSA_MAX_FRAMES_PER_CALL: u32 = 48_000;

/// Sticky xrun bit in [`AtomicAlsaLatch`].
pub const ALSA_XRUN_BIT: u64 = 1;

/// ALSA PCM stream direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlsaPcmDirection {
    /// Host-to-device playback stream.
    Playback,
    /// Device-to-host capture stream.
    Capture,
}

/// Standard ALSA PCM lifecycle state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlsaPcmState {
    /// Opened, no `hw_params` installed yet.
    Open,
    /// Valid `hw_params` installed via `elysian-rt-audio`.
    Setup,
    /// Ready to start streaming.
    Prepared,
    /// Actively transferring frames.
    Running,
    /// Underrun or overrun occurred; requires `prepare`.
    Xrun,
    /// Draining queued frames before stopping.
    Draining,
    /// Temporarily paused while preserving ring pointers.
    Paused,
    /// Closed; no further transitions permitted.
    Closed,
}

/// Errors returned by ALSA PCM and CTL plugin operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlsaPluginError {
    /// Requested state transition is illegal in the current [`AlsaPcmState`].
    InvalidState,
    /// Underlying `elysian-rt-audio` descriptor validation failed.
    InvalidDescriptor(AudioError),
    /// Frame advance exceeded [`ALSA_MAX_FRAMES_PER_CALL`] or ring capacity.
    InvalidFrameCount,
    /// Arithmetic overflow occurred while computing ring bytes or frames.
    Overflow,
    /// Control element table is full.
    CapacityExceeded,
    /// Referenced control element was not found.
    NotFound,
    /// Control volume exceeded [`crate::ALSA_CTL_MAX_VOLUME`].
    VolumeOutOfRange,
}

/// Lock-free atomic latch tracking completed periods and sticky xrun state.
pub struct AtomicAlsaLatch {
    state: AtomicU64,
}

impl AtomicAlsaLatch {
    /// Creates a healthy latch with zero completed periods.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates a healthy latch with zero completed periods (non-`const` under Loom).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads `(periods, xrun_sticky)`.
    #[must_use]
    pub fn snapshot(&self) -> (u64, bool) {
        let raw = self.state.load(Ordering::Acquire);
        (raw >> 1, (raw & ALSA_XRUN_BIT) != 0)
    }

    /// Records a completed period while preserving any sticky xrun bit.
    pub fn record_period(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let periods = cur >> 1;
            let xrun = cur & ALSA_XRUN_BIT;
            let next_periods = periods.saturating_add(1).min((1u64 << 63) - 1);
            let next = (next_periods << 1) | xrun;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Latches the sticky xrun bit.
    pub fn latch_xrun(&self) {
        self.state.fetch_or(ALSA_XRUN_BIT, Ordering::AcqRel);
    }

    /// Clears the sticky xrun bit on explicit `prepare`.
    pub fn clear_xrun(&self) {
        self.state.fetch_and(!ALSA_XRUN_BIT, Ordering::AcqRel);
    }
}

impl Default for AtomicAlsaLatch {
    fn default() -> Self {
        Self::new()
    }
}

/// Pure-safe `libasound_module_pcm_pipewire` core state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlsaPcmCore {
    direction: AlsaPcmDirection,
    state: AlsaPcmState,
    desc: Option<AlsaPcmMmapDesc>,
    ring_bytes: usize,
    ring_frames: u32,
    appl_ptr: u32,
    hw_ptr: u32,
}

impl AlsaPcmCore {
    /// Creates a newly opened PCM plugin instance.
    #[must_use]
    pub const fn new(direction: AlsaPcmDirection) -> Self {
        Self {
            direction,
            state: AlsaPcmState::Open,
            desc: None,
            ring_bytes: 0,
            ring_frames: 0,
            appl_ptr: 0,
            hw_ptr: 0,
        }
    }

    /// Returns the stream direction.
    #[must_use]
    pub const fn direction(&self) -> AlsaPcmDirection {
        self.direction
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> AlsaPcmState {
        self.state
    }

    /// Returns the validated mmap ring size in bytes (`0` before `hw_params`).
    #[must_use]
    pub const fn ring_bytes(&self) -> usize {
        self.ring_bytes
    }

    /// Returns total ring capacity in frames (`0` before `hw_params`).
    #[must_use]
    pub const fn ring_frames(&self) -> u32 {
        self.ring_frames
    }

    /// Installs and validates `hw_params` via [`validate_alsa_mmap_desc`].
    pub fn hw_params(&mut self, desc: AlsaPcmMmapDesc) -> Result<usize, AlsaPluginError> {
        if !matches!(self.state, AlsaPcmState::Open | AlsaPcmState::Setup) {
            return Err(AlsaPluginError::InvalidState);
        }
        let ring_bytes =
            validate_alsa_mmap_desc(&desc).map_err(AlsaPluginError::InvalidDescriptor)?;
        let ring_frames = desc
            .period_frames
            .checked_mul(desc.periods)
            .ok_or(AlsaPluginError::Overflow)?;
        self.desc = Some(desc);
        self.ring_bytes = ring_bytes;
        self.ring_frames = ring_frames;
        self.appl_ptr = 0;
        self.hw_ptr = 0;
        self.state = AlsaPcmState::Setup;
        Ok(ring_bytes)
    }

    /// Transitions `Setup | Xrun | Draining | Prepared` into `Prepared`.
    pub fn prepare(&mut self) -> Result<(), AlsaPluginError> {
        if !matches!(
            self.state,
            AlsaPcmState::Setup
                | AlsaPcmState::Xrun
                | AlsaPcmState::Draining
                | AlsaPcmState::Prepared
        ) {
            return Err(AlsaPluginError::InvalidState);
        }
        self.appl_ptr = 0;
        self.hw_ptr = 0;
        self.state = AlsaPcmState::Prepared;
        Ok(())
    }

    /// Transitions `Prepared -> Running`.
    pub fn start(&mut self) -> Result<(), AlsaPluginError> {
        if self.state != AlsaPcmState::Prepared {
            return Err(AlsaPluginError::InvalidState);
        }
        self.state = AlsaPcmState::Running;
        Ok(())
    }

    /// Advances `appl_ptr` inside the bounded mmap ring.
    pub fn advance_appl_ptr(&mut self, frames: u32) -> Result<u32, AlsaPluginError> {
        if !matches!(self.state, AlsaPcmState::Prepared | AlsaPcmState::Running) {
            return Err(AlsaPluginError::InvalidState);
        }
        if frames > ALSA_MAX_FRAMES_PER_CALL || self.ring_frames == 0 || frames > self.ring_frames {
            return Err(AlsaPluginError::InvalidFrameCount);
        }
        self.appl_ptr = self.appl_ptr.wrapping_add(frames) % self.ring_frames;
        Ok(self.appl_ptr)
    }

    /// Advances `hw_ptr` inside the bounded mmap ring.
    pub fn advance_hw_ptr(&mut self, frames: u32) -> Result<u32, AlsaPluginError> {
        if self.state != AlsaPcmState::Running {
            return Err(AlsaPluginError::InvalidState);
        }
        if frames > ALSA_MAX_FRAMES_PER_CALL || self.ring_frames == 0 || frames > self.ring_frames {
            return Err(AlsaPluginError::InvalidFrameCount);
        }
        self.hw_ptr = self.hw_ptr.wrapping_add(frames) % self.ring_frames;
        Ok(self.hw_ptr)
    }

    /// Returns queued frames strictly bounded by `ring_frames`.
    #[must_use]
    pub const fn queued_frames(&self) -> u32 {
        if self.ring_frames == 0 {
            return 0;
        }
        if self.appl_ptr >= self.hw_ptr {
            self.appl_ptr - self.hw_ptr
        } else {
            self.ring_frames - self.hw_ptr + self.appl_ptr
        }
    }

    /// Transitions `Running | Paused -> Xrun`.
    pub fn xrun(&mut self) -> Result<(), AlsaPluginError> {
        if !matches!(self.state, AlsaPcmState::Running | AlsaPcmState::Paused) {
            return Err(AlsaPluginError::InvalidState);
        }
        self.state = AlsaPcmState::Xrun;
        Ok(())
    }

    /// Toggles pause state between `Running` and `Paused`.
    pub fn pause(&mut self, enable: bool) -> Result<(), AlsaPluginError> {
        match (self.state, enable) {
            (AlsaPcmState::Running, true) => {
                self.state = AlsaPcmState::Paused;
                Ok(())
            }
            (AlsaPcmState::Paused, false) => {
                self.state = AlsaPcmState::Running;
                Ok(())
            }
            _ => Err(AlsaPluginError::InvalidState),
        }
    }

    /// Transitions `Running -> Draining`.
    pub fn drain(&mut self) -> Result<(), AlsaPluginError> {
        if self.state != AlsaPcmState::Running {
            return Err(AlsaPluginError::InvalidState);
        }
        self.state = AlsaPcmState::Draining;
        Ok(())
    }

    /// Transitions any state to terminal `Closed`.
    pub fn close(&mut self) {
        self.state = AlsaPcmState::Closed;
    }

    /// Returns `true` when transitioning `from -> to` is permitted by the PCM state machine.
    #[must_use]
    pub const fn is_transition_allowed(from: AlsaPcmState, to: AlsaPcmState) -> bool {
        if matches!(to, AlsaPcmState::Closed) {
            return true;
        }
        matches!(
            (from, to),
            (
                AlsaPcmState::Open | AlsaPcmState::Setup,
                AlsaPcmState::Setup
            ) | (
                AlsaPcmState::Setup
                    | AlsaPcmState::Xrun
                    | AlsaPcmState::Draining
                    | AlsaPcmState::Prepared,
                AlsaPcmState::Prepared
            ) | (AlsaPcmState::Prepared, AlsaPcmState::Running)
                | (
                    AlsaPcmState::Running,
                    AlsaPcmState::Paused | AlsaPcmState::Draining | AlsaPcmState::Xrun
                )
                | (
                    AlsaPcmState::Paused,
                    AlsaPcmState::Running | AlsaPcmState::Xrun
                )
        )
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn pcm_lifecycle_matches_rt_audio_desc() {
        let mut pcm = AlsaPcmCore::new(AlsaPcmDirection::Playback);
        assert_eq!(pcm.start(), Err(AlsaPluginError::InvalidState));
        let desc = AlsaPcmMmapDesc {
            channels: 2,
            sample_rate_hz: 48_000,
            period_frames: 64,
            periods: 3,
            bytes_per_sample: 4,
        };
        let bytes = pcm.hw_params(desc).expect("valid hw_params");
        assert_eq!(bytes, 2 * 4 * 64 * 3);
        assert_eq!(pcm.ring_frames(), 192);
        assert_eq!(pcm.prepare(), Ok(()));
        assert_eq!(pcm.start(), Ok(()));
        assert_eq!(pcm.advance_appl_ptr(64), Ok(64));
        assert_eq!(pcm.queued_frames(), 64);
        assert_eq!(pcm.advance_hw_ptr(32), Ok(32));
        assert_eq!(pcm.queued_frames(), 32);
        assert_eq!(pcm.pause(true), Ok(()));
        assert_eq!(pcm.pause(false), Ok(()));
        assert_eq!(pcm.xrun(), Ok(()));
        assert_eq!(pcm.prepare(), Ok(()));
        assert_eq!(pcm.start(), Ok(()));
        assert_eq!(pcm.drain(), Ok(()));
        pcm.close();
        assert_eq!(pcm.prepare(), Err(AlsaPluginError::InvalidState));
    }
}
