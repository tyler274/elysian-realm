//! WirePlumber-style session manager, `32..=64` sample low-latency quantum
//! policy, and lock-free absorbing daemon latch.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use elysian_pipewire_graph::{
    CompiledGraph, DoubleBufferGraphSwap, EdgeDesc, NodeDesc, compile_dag,
};
use elysian_pipewire_proto::proxy::MAX_PROXIES;
use elysian_rt_audio::{MAX_QUANTUM_NS, SAMPLE_RATE_48K, quantum_duration_ns};

use crate::DaemonError;

/// Minimum strict low-latency quantum size in frames (`32` samples).
pub const LOW_LATENCY_MIN_FRAMES: u32 = 32;
/// Maximum strict low-latency quantum size in frames (`64` samples).
pub const LOW_LATENCY_MAX_FRAMES: u32 = 64;
/// Default low-latency audio sample rate (`48 kHz`).
pub const DEFAULT_LOW_LATENCY_RATE_HZ: u32 = SAMPLE_RATE_48K;

/// Absorbing fault bit in [`AtomicDaemonLatch`].
pub const DAEMON_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
/// Active/running bit in [`AtomicDaemonLatch`].
pub const DAEMON_ACTIVE_BIT: u64 = 0x4000_0000_0000_0000;
/// Lower 32-bit xrun counter mask in [`AtomicDaemonLatch`].
pub const DAEMON_XRUN_MASK: u64 = 0xFFFF_FFFF;

/// Validates a strict `32..=64` sample low-latency quantum and returns its duration in ns.
pub const fn validate_low_latency_quantum(rate_hz: u32, frames: u32) -> Result<u64, DaemonError> {
    if frames < LOW_LATENCY_MIN_FRAMES || frames > LOW_LATENCY_MAX_FRAMES {
        return Err(DaemonError::InvalidQuantum);
    }
    let Some(dur_ns) = quantum_duration_ns(rate_hz, frames) else {
        return Err(DaemonError::InvalidQuantum);
    };
    if dur_ns > MAX_QUANTUM_NS {
        return Err(DaemonError::InvalidQuantum);
    }
    Ok(dur_ns)
}

/// Packs `(faulted, active, xruns)` into one `u64` daemon state word.
#[inline]
#[must_use]
pub const fn pack_daemon_latch(faulted: bool, active: bool, xruns: u32) -> u64 {
    (if faulted { DAEMON_FAULT_BIT } else { 0 })
        | (if active { DAEMON_ACTIVE_BIT } else { 0 })
        | (xruns as u64)
}

/// Unpacks `(faulted, active, xruns)` from one `u64` daemon state word.
#[inline]
#[must_use]
pub const fn unpack_daemon_latch(word: u64) -> (bool, bool, u32) {
    (
        (word & DAEMON_FAULT_BIT) != 0,
        (word & DAEMON_ACTIVE_BIT) != 0,
        (word & DAEMON_XRUN_MASK) as u32,
    )
}

/// Lock-free daemon state latch with permanent absorbing fault flag.
pub struct AtomicDaemonLatch {
    state: AtomicU64,
}

impl AtomicDaemonLatch {
    /// Creates an inactive clean latch with `0` xruns.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads `(faulted, active, xruns)` with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (bool, bool, u32) {
        unpack_daemon_latch(self.state.load(Ordering::Acquire))
    }

    /// Marks the daemon active iff no fault has been latched.
    pub fn set_active(&self, active: bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (faulted, _, xruns) = unpack_daemon_latch(cur);
            let next = pack_daemon_latch(faulted, active && !faulted, xruns);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Increments the saturating xrun counter while preserving fault and active flags.
    pub fn record_xrun(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (faulted, active, xruns) = unpack_daemon_latch(cur);
            let next = pack_daemon_latch(faulted, active, xruns.saturating_add(1));
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the fault flag and clears the active flag.
    pub fn latch_fault(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (_, _, xruns) = unpack_daemon_latch(cur);
            let next = pack_daemon_latch(true, false, xruns);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }
}

impl Default for AtomicDaemonLatch {
    fn default() -> Self {
        Self::new()
    }
}

/// Declarative WirePlumber-style session routing policy rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WirePlumberRule {
    /// Scheduling priority (`0..=255`, higher wins).
    pub priority: u8,
    /// Target sample rate in Hz.
    pub target_rate_hz: u32,
    /// Target low-latency quantum frames (`32..=64`).
    pub quantum_frames: u32,
    /// Whether matching clients auto-connect to the default sink/source.
    pub auto_connect: bool,
}

/// Live session-manager state uniting graph compilation, swap, and daemon latch.
pub struct DaemonSession {
    swap: DoubleBufferGraphSwap,
    latch: AtomicDaemonLatch,
    quantum_ns: u64,
    active_graph: Option<CompiledGraph>,
}

impl DaemonSession {
    /// Initializes a session with a validated `32..=64` sample low-latency quantum.
    pub fn new(rule: WirePlumberRule) -> Result<Self, DaemonError> {
        let quantum_ns = validate_low_latency_quantum(rule.target_rate_hz, rule.quantum_frames)?;
        Ok(Self {
            swap: DoubleBufferGraphSwap::new(),
            latch: AtomicDaemonLatch::new(),
            quantum_ns,
            active_graph: None,
        })
    }

    /// Returns the validated scheduling quantum duration in nanoseconds.
    #[inline]
    #[must_use]
    pub const fn quantum_ns(&self) -> u64 {
        self.quantum_ns
    }

    /// Returns the current `(faulted, active, xruns)` latch snapshot.
    #[must_use]
    pub fn status(&self) -> (bool, bool, u32) {
        self.latch.snapshot()
    }

    /// Returns the currently compiled audio graph snapshot, if any.
    #[inline]
    #[must_use]
    pub fn active_graph(&self) -> Option<&CompiledGraph> {
        self.active_graph.as_ref()
    }

    /// Compiles and atomically publishes a new audio/video graph snapshot.
    pub fn commit_graph(
        &mut self,
        nodes: &[NodeDesc],
        edges: &[EdgeDesc],
    ) -> Result<usize, DaemonError> {
        if nodes.len() > MAX_PROXIES {
            return Err(DaemonError::GraphError);
        }
        let compiled = compile_dag(nodes, edges).map_err(|_| DaemonError::GraphError)?;
        self.active_graph = Some(compiled);
        let slot = self.swap.publish_staging();
        self.latch.set_active(true);
        Ok(slot)
    }

    /// Records a single xrun event.
    pub fn record_xrun(&self) {
        self.latch.record_xrun();
    }

    /// Permanently faults the session.
    pub fn fault(&self) {
        self.latch.latch_fault();
    }
}
