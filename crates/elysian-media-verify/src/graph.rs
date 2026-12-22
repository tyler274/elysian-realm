//! PipeWire graph lifecycle state machine coupled to DMA-BUF and ring ownership.

use crate::MediaError;
use crate::dmabuf::{DmaBufPool, FrameHandle, LeakReport};
use crate::ring::{BoundedAvRing, MAX_SAMPLE_RATE_HZ};

/// PipeWire graph lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphState {
    /// No active links or leased buffers.
    Stopped,
    /// Nodes discovered and ports being linked.
    Linking,
    /// Format/buffer negotiation complete.
    Negotiated,
    /// Actively streaming frames.
    Playing,
    /// Flushing queued buffers during seek.
    Seeking,
    /// Re-negotiating sample rate or channel count.
    Reconfiguring,
    /// Draining remaining buffers before shutdown.
    Draining,
}

/// Lifecycle control events for `PipeWireGraph`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphEvent {
    /// Begin port linking from `Stopped`.
    Link,
    /// Complete format negotiation from `Linking`.
    Negotiate,
    /// Start or resume streaming.
    Start,
    /// Flush buffers and jump to `target_pts_ms`.
    Seek {
        /// Destination presentation timestamp in milliseconds.
        target_pts_ms: u64,
    },
    /// Reconfigure audio format (draining leased buffers first).
    Reconfigure {
        /// New sample rate in Hz (`1..=384_000`).
        sample_rate_hz: u32,
        /// New channel count (`1..=8`).
        channels: u8,
    },
    /// Begin orderly drain.
    Drain,
    /// Immediate teardown reclaiming all leased DMA-BUF handles.
    Teardown,
    /// Inject a fault triggering fail-closed rollback and handle reclamation.
    Fault,
}

/// Combined PipeWire graph lifecycle, bounded ring buffer, and DMA-BUF handle pool.
#[derive(Debug, Clone)]
pub struct PipeWireGraph<const CAP: usize> {
    state: GraphState,
    pool: DmaBufPool<CAP>,
    ring: BoundedAvRing<FrameHandle, CAP>,
    sample_rate_hz: u32,
    channels: u8,
    pts_ms: u64,
    /// Number of completed `Stopped -> ... -> Stopped` cycles.
    pub cycle_count: u64,
    /// Number of fault rollbacks executed.
    pub fault_count: u64,
}

impl<const CAP: usize> Default for PipeWireGraph<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> PipeWireGraph<CAP> {
    /// Construct a stopped graph with default 48 kHz stereo format.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: GraphState::Stopped,
            pool: DmaBufPool::new(),
            ring: BoundedAvRing::new(),
            sample_rate_hz: 48_000,
            channels: 2,
            pts_ms: 0,
            cycle_count: 0,
            fault_count: 0,
        }
    }

    /// Current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> GraphState {
        self.state
    }

    /// Current live DMA-BUF handle count.
    #[must_use]
    pub const fn live_handles(&self) -> usize {
        self.pool.live_handles()
    }

    /// Current queued frame count in the ring buffer.
    #[must_use]
    pub const fn queued_frames(&self) -> usize {
        self.ring.len()
    }

    /// Current configured sample rate in Hz.
    #[must_use]
    pub const fn sample_rate_hz(&self) -> u32 {
        self.sample_rate_hz
    }

    /// Current configured channel count.
    #[must_use]
    pub const fn channels(&self) -> u8 {
        self.channels
    }

    /// Current presentation timestamp in milliseconds.
    #[must_use]
    pub const fn pts_ms(&self) -> u64 {
        self.pts_ms
    }

    /// Allocate a DMA-BUF frame handle and queue it; auto-releases on error.
    pub fn enqueue_frame(&mut self, bytes: u64) -> Result<FrameHandle, MediaError> {
        if self.state != GraphState::Playing {
            return Err(MediaError::InvalidTransition);
        }
        let handle = self.pool.alloc(bytes)?;
        if let Err(err) = self.ring.push(handle) {
            let _ = self.pool.release_ref(handle);
            return Err(err);
        }
        Ok(handle)
    }

    /// Dequeue one frame and release its DMA-BUF handle.
    pub fn dequeue_frame(&mut self) -> Option<FrameHandle> {
        let handle = self.ring.pop()?;
        let _ = self.pool.release_ref(handle);
        Some(handle)
    }

    /// Apply a lifecycle event with guaranteed rollback/reclamation on teardown or fault.
    pub fn apply(&mut self, event: GraphEvent) -> Result<GraphState, MediaError> {
        match event {
            GraphEvent::Fault => {
                self.reclaim_all();
                self.fault_count = self.fault_count.saturating_add(1);
                self.state = GraphState::Stopped;
                Ok(self.state)
            }
            GraphEvent::Teardown => {
                let was_active = self.state != GraphState::Stopped;
                self.reclaim_all();
                self.state = GraphState::Stopped;
                if was_active {
                    self.cycle_count = self.cycle_count.saturating_add(1);
                }
                Ok(self.state)
            }
            GraphEvent::Link if self.state == GraphState::Stopped => {
                self.state = GraphState::Linking;
                Ok(self.state)
            }
            GraphEvent::Negotiate
                if matches!(self.state, GraphState::Linking | GraphState::Reconfiguring) =>
            {
                self.state = GraphState::Negotiated;
                Ok(self.state)
            }
            GraphEvent::Start
                if matches!(
                    self.state,
                    GraphState::Negotiated | GraphState::Seeking | GraphState::Draining
                ) =>
            {
                self.state = GraphState::Playing;
                Ok(self.state)
            }
            GraphEvent::Seek { target_pts_ms } if self.state == GraphState::Playing => {
                self.reclaim_all();
                self.pts_ms = target_pts_ms;
                self.state = GraphState::Seeking;
                Ok(self.state)
            }
            GraphEvent::Reconfigure {
                sample_rate_hz,
                channels,
            } if matches!(self.state, GraphState::Negotiated | GraphState::Playing) => {
                if sample_rate_hz == 0 || sample_rate_hz > MAX_SAMPLE_RATE_HZ {
                    return Err(MediaError::InvalidSampleRate);
                }
                if channels == 0 || channels > 8 {
                    return Err(MediaError::InvalidChannelCount);
                }
                self.reclaim_all();
                self.sample_rate_hz = sample_rate_hz;
                self.channels = channels;
                self.state = GraphState::Reconfiguring;
                Ok(self.state)
            }
            GraphEvent::Drain if self.state == GraphState::Playing => {
                self.reclaim_all();
                self.state = GraphState::Draining;
                Ok(self.state)
            }
            _ => Err(MediaError::InvalidTransition),
        }
    }

    /// Audit that no DMA-BUF handle, reference, or byte leaked.
    pub fn audit_clean_teardown(&self) -> Result<(), LeakReport> {
        self.pool.audit_clean_teardown()
    }

    fn reclaim_all(&mut self) {
        self.ring.clear();
        self.pool.drain_all();
    }
}
