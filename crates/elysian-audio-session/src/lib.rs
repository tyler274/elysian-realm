//! Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`,
//! `#![warn(missing_docs)]` WirePlumber-class audio session manager (`DAB-1687`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

/// Maximum tracked audio endpoints.
pub const MAX_AUDIO_ENDPOINTS: usize = 32;
/// Maximum tracked audio streams.
pub const MAX_AUDIO_STREAMS: usize = 64;
/// Unity gain in basis points (`100.00%`).
pub const MAX_GAIN_BPS: u16 = 10_000;
/// Minimum allowed low-latency pinning quantum in frames.
pub const MIN_PINNED_QUANTUM: u32 = 32;
/// Maximum allowed low-latency pinning quantum in frames.
pub const MAX_PINNED_QUANTUM: u32 = 2_048;

/// Session latch: idle.
pub const SESSION_IDLE: u8 = 0;
/// Session latch: active.
pub const SESSION_ACTIVE: u8 = 1;
/// Session latch: draining/reconfiguring.
pub const SESSION_DRAINING: u8 = 2;
/// Session latch: faulted (absorbing terminal).
pub const SESSION_FAULTED: u8 = 3;

/// Audio endpoint hardware class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EndpointKind {
    /// On-board HDA analog/digital output.
    Hda,
    /// Hot-plugged USB Audio Class 2 DAC.
    UsbDac,
    /// DisplayPort / HDMI digital audio sink.
    Hdmi,
}

/// Active endpoint routing profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AudioProfile {
    /// Stereo playback (`2ch`, balanced latency).
    StereoPlayback,
    /// Full-duplex stereo playback + capture.
    Duplex,
    /// Pro-audio low-latency multichannel profile.
    ProAudio,
    /// Endpoint powered off / suspended.
    Off,
}

/// Priority/latency class assigned to a client stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StreamRole {
    /// General media playback (eligible for ducking).
    Media,
    /// Voice call / Voicebox communication stream (triggers ducking).
    Voicebox,
    /// Low-latency DAW production stream (eligible for pinning).
    Daw,
}

/// Errors returned by session policy operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// Endpoint/stream table capacity reached or duplicate ID.
    LimitOrDuplicate,
    /// Target endpoint or stream not found.
    NotFound,
    /// Invalid gain bps (`> MAX_GAIN_BPS`).
    InvalidGain,
    /// Invalid low-latency quantum (must be power of two in `32..=2048`).
    InvalidQuantum,
}

/// Registered hot-plug audio endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// Unique endpoint identifier.
    pub id: u32,
    /// Hardware class.
    pub kind: EndpointKind,
    /// Routing priority (higher wins automatic default selection).
    pub priority: u16,
    /// Active profile.
    pub profile: AudioProfile,
    /// True if currently attached/online.
    pub online: bool,
}

/// Registered audio stream governed by ducking, corking, and pinning policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioStream {
    /// Unique stream identifier.
    pub id: u32,
    /// Role governing ducking and pinning rules.
    pub role: StreamRole,
    /// Currently routed endpoint ID.
    pub endpoint_id: u32,
    /// Effective gain in basis points (`0..=MAX_GAIN_BPS`).
    pub gain_bps: u16,
    /// True when corked (paused) by session policy.
    pub corked: bool,
    /// Pinned low-latency quantum in frames (`None` for dynamic).
    pub pinned_quantum: Option<u32>,
}

/// Validates a pinned low-latency quantum (power of two in `32..=2048`).
#[must_use]
pub const fn is_valid_pinned_quantum(quantum: u32) -> bool {
    quantum >= MIN_PINNED_QUANTUM && quantum <= MAX_PINNED_QUANTUM && quantum.is_power_of_two()
}

/// Validates a stream gain value in basis points (`0..=10000`).
#[must_use]
pub const fn is_valid_gain_bps(gain_bps: u16) -> bool {
    gain_bps <= MAX_GAIN_BPS
}

/// In-memory clean-room WirePlumber-class audio session policy manager.
#[derive(Clone, Debug, Default)]
pub struct AudioSessionPolicy {
    endpoints: Vec<Endpoint>,
    streams: Vec<AudioStream>,
    duck_gain_bps: u16,
}

impl AudioSessionPolicy {
    /// Creates a new session policy manager with default ducking attenuation (`2500` bps = `25%`).
    pub fn new(duck_gain_bps: u16) -> Result<Self, SessionError> {
        if !is_valid_gain_bps(duck_gain_bps) {
            return Err(SessionError::InvalidGain);
        }
        Ok(Self {
            endpoints: Vec::new(),
            streams: Vec::new(),
            duck_gain_bps,
        })
    }

    /// Registers a hot-plug endpoint and selects the highest-priority online sink.
    pub fn attach_endpoint(&mut self, ep: Endpoint) -> Result<(), SessionError> {
        if self.endpoints.len() >= MAX_AUDIO_ENDPOINTS
            || self.endpoints.iter().any(|e| e.id == ep.id)
        {
            return Err(SessionError::LimitOrDuplicate);
        }
        self.endpoints.push(ep);
        self.reroute_to_best();
        Ok(())
    }

    /// Detaches a hot-plugged endpoint and reroutes active streams to the best remaining sink.
    pub fn detach_endpoint(&mut self, id: u32) -> Result<Option<u32>, SessionError> {
        let idx = self
            .endpoints
            .iter()
            .position(|e| e.id == id)
            .ok_or(SessionError::NotFound)?;
        self.endpoints.remove(idx);
        Ok(self.reroute_to_best())
    }

    /// Switches the active profile on an endpoint.
    pub fn set_profile(&mut self, id: u32, profile: AudioProfile) -> Result<(), SessionError> {
        let ep = self
            .endpoints
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(SessionError::NotFound)?;
        ep.profile = profile;
        self.reroute_to_best();
        Ok(())
    }

    /// Registers a stream and applies active ducking policy.
    pub fn add_stream(
        &mut self,
        id: u32,
        role: StreamRole,
        pinned_quantum: Option<u32>,
    ) -> Result<AudioStream, SessionError> {
        if self.streams.len() >= MAX_AUDIO_STREAMS || self.streams.iter().any(|s| s.id == id) {
            return Err(SessionError::LimitOrDuplicate);
        }
        if let Some(q) = pinned_quantum
            && !is_valid_pinned_quantum(q)
        {
            return Err(SessionError::InvalidQuantum);
        }
        let target_ep = self.best_endpoint_id().ok_or(SessionError::NotFound)?;
        let stream = AudioStream {
            id,
            role,
            endpoint_id: target_ep,
            gain_bps: MAX_GAIN_BPS,
            corked: false,
            pinned_quantum,
        };
        self.streams.push(stream);
        self.apply_ducking();
        Ok(self.streams.iter().copied().find(|s| s.id == id).unwrap())
    }

    /// Removes a stream and recomputes ducking attenuation.
    pub fn remove_stream(&mut self, id: u32) -> Result<(), SessionError> {
        let before = self.streams.len();
        self.streams.retain(|s| s.id != id);
        if self.streams.len() == before {
            return Err(SessionError::NotFound);
        }
        self.apply_ducking();
        Ok(())
    }

    /// Corks or uncorks a stream.
    pub fn set_corked(&mut self, id: u32, corked: bool) -> Result<(), SessionError> {
        let st = self
            .streams
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or(SessionError::NotFound)?;
        st.corked = corked;
        self.apply_ducking();
        Ok(())
    }

    /// Pins a stream's quantum (allowed only for valid powers of two in `32..=2048`).
    pub fn pin_quantum(&mut self, id: u32, quantum: u32) -> Result<(), SessionError> {
        if !is_valid_pinned_quantum(quantum) {
            return Err(SessionError::InvalidQuantum);
        }
        let st = self
            .streams
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or(SessionError::NotFound)?;
        st.pinned_quantum = Some(quantum);
        Ok(())
    }

    /// Looks up a stream by ID.
    #[must_use]
    pub fn stream(&self, id: u32) -> Option<AudioStream> {
        self.streams.iter().copied().find(|s| s.id == id)
    }

    /// Number of currently registered (active or corked) streams.
    #[must_use]
    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    /// Computes the effective graph quantum from active pinned streams, falling back to `default_quantum`.
    pub fn effective_quantum(&self, default_quantum: u32) -> Result<u32, SessionError> {
        if !is_valid_pinned_quantum(default_quantum) {
            return Err(SessionError::InvalidQuantum);
        }
        let mut best = default_quantum;
        for s in &self.streams {
            if !s.corked
                && let Some(q) = s.pinned_quantum
                && is_valid_pinned_quantum(q)
                && q < best
            {
                best = q;
            }
        }
        Ok(best)
    }

    /// Returns the highest-priority online non-`Off` endpoint ID.
    #[must_use]
    pub fn best_endpoint_id(&self) -> Option<u32> {
        self.endpoints
            .iter()
            .filter(|e| e.online && e.profile != AudioProfile::Off)
            .max_by_key(|e| (e.priority, e.id))
            .map(|e| e.id)
    }

    fn reroute_to_best(&mut self) -> Option<u32> {
        let best = self.best_endpoint_id();
        if let Some(ep_id) = best {
            for s in &mut self.streams {
                s.endpoint_id = ep_id;
            }
        } else {
            for s in &mut self.streams {
                s.corked = true;
            }
        }
        best
    }

    fn apply_ducking(&mut self) {
        let voice_active = self
            .streams
            .iter()
            .any(|s| s.role == StreamRole::Voicebox && !s.corked);
        for s in &mut self.streams {
            if s.role == StreamRole::Media {
                s.gain_bps = if voice_active {
                    self.duck_gain_bps
                } else {
                    MAX_GAIN_BPS
                };
            }
        }
    }
}

/// Absorbing single-word atomic session lifecycle latch.
pub struct AtomicSessionLatch {
    state: AtomicU8,
}

impl Default for AtomicSessionLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicSessionLatch {
    /// Creates a new latch in [`SESSION_IDLE`].
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(SESSION_IDLE),
        }
    }

    /// Creates a new latch in [`SESSION_IDLE`] under `cfg(all(test, loom))`.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(SESSION_IDLE),
        }
    }

    /// Reads current session latch state.
    #[must_use]
    pub fn state(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    /// Activates the session (`Idle -> Active`).
    #[must_use]
    pub fn activate(&self) -> bool {
        self.state
            .compare_exchange(
                SESSION_IDLE,
                SESSION_ACTIVE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Transitions `Active -> Draining` during device hot-plug reconfiguration.
    #[must_use]
    pub fn begin_drain(&self) -> bool {
        self.state
            .compare_exchange(
                SESSION_ACTIVE,
                SESSION_DRAINING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Permanently latches `SESSION_FAULTED` (absorbing).
    pub fn fault(&self) {
        self.state.swap(SESSION_FAULTED, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hotplug_routing_ducking_and_pinning_policy() {
        let mut p = AudioSessionPolicy::new(2500).unwrap();
        p.attach_endpoint(Endpoint {
            id: 1,
            kind: EndpointKind::Hda,
            priority: 10,
            profile: AudioProfile::StereoPlayback,
            online: true,
        })
        .unwrap();
        let media = p.add_stream(100, StreamRole::Media, None).unwrap();
        assert_eq!(media.endpoint_id, 1);
        assert_eq!(media.gain_bps, MAX_GAIN_BPS);

        // Hot-plugging higher-priority USB DAC reroutes active stream.
        p.attach_endpoint(Endpoint {
            id: 2,
            kind: EndpointKind::UsbDac,
            priority: 100,
            profile: AudioProfile::ProAudio,
            online: true,
        })
        .unwrap();
        assert_eq!(p.stream(100).unwrap().endpoint_id, 2);

        // Active Voicebox ducks media stream to 2500 bps.
        let _voice = p.add_stream(101, StreamRole::Voicebox, Some(128)).unwrap();
        assert_eq!(p.stream(100).unwrap().gain_bps, 2500);
        // Corking Voicebox restores unity gain.
        p.set_corked(101, true).unwrap();
        assert_eq!(p.stream(100).unwrap().gain_bps, MAX_GAIN_BPS);

        // DAW pinning rejects non-power-of-two quantum.
        assert_eq!(
            p.add_stream(102, StreamRole::Daw, Some(96)),
            Err(SessionError::InvalidQuantum)
        );
        let daw = p.add_stream(102, StreamRole::Daw, Some(64)).unwrap();
        assert_eq!(daw.pinned_quantum, Some(64));

        // Detaching USB DAC cleanly falls back to HDA.
        assert_eq!(p.detach_endpoint(2).unwrap(), Some(1));
        assert_eq!(p.stream(100).unwrap().endpoint_id, 1);

        // Effective quantum respects uncorked pinned DAW stream and ignores corked Voicebox.
        assert_eq!(p.stream_count(), 3);
        assert_eq!(p.effective_quantum(256), Ok(64));
        assert_eq!(p.effective_quantum(300), Err(SessionError::InvalidQuantum));
    }

    #[cfg(not(all(test, loom)))]
    #[test]
    fn latch_fault_is_absorbing() {
        let latch = AtomicSessionLatch::new();
        assert!(latch.activate());
        latch.fault();
        assert!(!latch.begin_drain());
        assert_eq!(latch.state(), SESSION_FAULTED);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_session_latch_fault_dominates_drain() {
        loom::model(|| {
            let latch = Arc::new(AtomicSessionLatch::new());
            assert!(latch.activate());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || l1.begin_drain());
            let t2 = thread::spawn(move || l2.fault());
            let _ = t1.join().unwrap();
            t2.join().unwrap();
            assert_eq!(latch.state(), SESSION_FAULTED);
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_pinned_quantum_bounds() {
        let q: u32 = kani::any();
        if is_valid_pinned_quantum(q) {
            assert!(q >= MIN_PINNED_QUANTUM);
            assert!(q <= MAX_PINNED_QUANTUM);
            assert!(q.is_power_of_two());
        }
    }

    #[kani::proof]
    fn kani_gain_bps_bounds() {
        let g: u16 = kani::any();
        assert_eq!(is_valid_gain_bps(g), g <= MAX_GAIN_BPS);
    }
}
