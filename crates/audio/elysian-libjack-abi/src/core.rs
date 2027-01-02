//! Pure-safe JACK ABI runtime state wrapping `elysian-jack-shim` and
//! lock-free single-word absorbing [`AtomicJackAbiLatch`].

#![forbid(unsafe_code)]

use core::mem::{align_of, offset_of, size_of};
use std::collections::BTreeMap;
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use elysian_jack_shim::{
    ClientId, JACK_MAX_MIDI_EVENTS, JackError, JackGraph, PortDir, PortId, PortKind,
    TRANSPORT_ROLLING, TRANSPORT_STOPPED,
};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// JACK port flag bit: input port.
pub const JACK_PORT_IS_INPUT: u32 = 1;
/// JACK port flag bit: output port.
pub const JACK_PORT_IS_OUTPUT: u32 = 2;
/// JACK port flag bit: physical hardware port.
pub const JACK_PORT_IS_PHYSICAL: u32 = 4;
/// JACK port flag bit: terminal port.
pub const JACK_PORT_IS_TERMINAL: u32 = 8;
/// JACK port flag bit: MIDI media type marker (internal ABI mapping).
pub const JACK_PORT_TYPE_MIDI: u32 = 16;
/// Default sample rate in Hz reported by the JACK ABI runtime.
pub const JACK_DEFAULT_SAMPLE_RATE: u32 = 48_000;
/// Minimum valid JACK sample rate in Hz.
pub const JACK_MIN_SAMPLE_RATE: u32 = 8_000;
/// Maximum valid JACK sample rate in Hz.
pub const JACK_MAX_SAMPLE_RATE: u32 = 384_000;
/// Default cycle buffer size in frames.
pub const JACK_DEFAULT_BUFFER_SIZE: u32 = 256;
/// Minimum valid cycle buffer size in frames.
pub const JACK_MIN_BUFFER_SIZE: u32 = 16;
/// Maximum valid cycle buffer size in frames.
pub const JACK_MAX_BUFFER_SIZE: u32 = 8_192;

/// `#[repr(C)]` mirror of `jack_midi_event_t` (`libjack.so.0`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JackMidiEvent {
    /// Sample offset within the current process cycle.
    pub time: u32,
    /// Size of the MIDI payload in bytes.
    pub size: usize,
    /// Pointer to raw MIDI payload bytes (opaque).
    pub buffer: usize,
}

const _: () = {
    assert!(size_of::<JackMidiEvent>() == 8 + 2 * size_of::<usize>());
    assert!(align_of::<JackMidiEvent>() == align_of::<usize>());
    assert!(offset_of!(JackMidiEvent, time) == 0);
    assert!(offset_of!(JackMidiEvent, size) == size_of::<usize>());
    assert!(offset_of!(JackMidiEvent, buffer) == 2 * size_of::<usize>());
};

/// Maximum byte length accepted for bounded C-string inputs (excluding NUL).
pub const JACK_MAX_CSTR_BYTES: usize = 256;

/// Pure-safe bounded NUL-terminated UTF-8 C-string scanner.
///
/// Scans at most `max_len.min(JACK_MAX_CSTR_BYTES) + 1` bytes looking for a
/// NUL terminator, rejecting unterminated buffers, oversized strings, invalid
/// UTF-8, and ASCII control bytes.
#[must_use]
pub fn scan_cstr_bounded(bytes: &[u8], max_len: usize) -> Option<&str> {
    let cap = max_len.min(JACK_MAX_CSTR_BYTES);
    let window = &bytes[..bytes.len().min(cap.saturating_add(1))];
    let nul_pos = window.iter().position(|&b| b == 0)?;
    if nul_pos > cap {
        return None;
    }
    let slice = &window[..nul_pos];
    if slice.iter().any(|&b| b < 0x20 || b == 0x7F) {
        return None;
    }
    core::str::from_utf8(slice).ok()
}

/// Validates a JACK cycle buffer size (power-of-two in `[16, 8192]`).
#[inline]
#[must_use]
pub const fn validate_buffer_size(nframes: u32) -> bool {
    nframes >= JACK_MIN_BUFFER_SIZE && nframes <= JACK_MAX_BUFFER_SIZE && nframes.is_power_of_two()
}

/// Validates a JACK sample rate in `[8000, 384000]` Hz.
#[inline]
#[must_use]
pub const fn validate_sample_rate(hz: u32) -> bool {
    hz >= JACK_MIN_SAMPLE_RATE && hz <= JACK_MAX_SAMPLE_RATE
}
/// Low-bit marker in [`AtomicJackAbiLatch`] denoting an absorbing fault.
pub const JACK_ABI_FAULT_BIT: u64 = 1;
/// Bit shift separating the monotonic epoch from [`JACK_ABI_FAULT_BIT`].
pub const JACK_ABI_EPOCH_SHIFT: u32 = 1;
/// Maximum monotonic epoch representable in 63 bits.
pub const MAX_JACK_ABI_EPOCH: u64 = 9_223_372_036_854_775_807;
/// Maximum number of active clients accepted in the ABI runtime.
pub const MAX_JACK_ABI_CLIENTS: usize = 64;

/// Packs `(faulted, epoch)` into a single atomic word.
#[inline]
#[must_use]
pub const fn pack_jack_word(faulted: bool, epoch: u64) -> u64 {
    let ep = if epoch > MAX_JACK_ABI_EPOCH {
        MAX_JACK_ABI_EPOCH
    } else {
        epoch
    };
    (ep << JACK_ABI_EPOCH_SHIFT) | (faulted as u64)
}

/// Unpacks `(faulted, epoch)` from a single atomic word.
#[inline]
#[must_use]
pub const fn unpack_jack_word(word: u64) -> (bool, u64) {
    (
        (word & JACK_ABI_FAULT_BIT) != 0,
        word >> JACK_ABI_EPOCH_SHIFT,
    )
}

/// Lock-free single-word absorbing fault and epoch latch for the JACK ABI.
pub struct AtomicJackAbiLatch {
    state: AtomicU64,
}

impl Default for AtomicJackAbiLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicJackAbiLatch {
    /// Creates an unfaulted latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates an unfaulted latch at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads `(faulted, epoch)` with acquire ordering.
    #[must_use]
    pub fn snapshot(&self) -> (bool, u64) {
        unpack_jack_word(self.state.load(Ordering::Acquire))
    }

    /// Advances epoch monotonically while preserving any latched fault.
    pub fn bump_epoch(&self) -> u64 {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (faulted, epoch) = unpack_jack_word(cur);
            let next_epoch = if epoch < MAX_JACK_ABI_EPOCH {
                epoch + 1
            } else {
                MAX_JACK_ABI_EPOCH
            };
            let next = pack_jack_word(faulted, next_epoch);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_epoch,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the fault bit and bumps epoch monotonically.
    pub fn latch_fault(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (_, epoch) = unpack_jack_word(cur);
            let next_epoch = if epoch < MAX_JACK_ABI_EPOCH {
                epoch + 1
            } else {
                MAX_JACK_ABI_EPOCH
            };
            let next = pack_jack_word(true, next_epoch);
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

/// Safe in-process runtime state backing `libjack.so.0` C-ABI exports.
#[derive(Debug)]
pub struct JackAbiRuntime {
    graph: JackGraph,
    active_clients: BTreeMap<u32, bool>,
    callbacks_bound: BTreeMap<u32, usize>,
    port_flags: BTreeMap<u32, u32>,
    port_owners: BTreeMap<u32, u32>,
    midi_counts: BTreeMap<u32, u32>,
    sample_rate: u32,
    buffer_size: u32,
    transport_state: u8,
    seq_name: u32,
}

impl Default for JackAbiRuntime {
    fn default() -> Self {
        Self {
            graph: JackGraph::new(),
            active_clients: BTreeMap::new(),
            callbacks_bound: BTreeMap::new(),
            port_flags: BTreeMap::new(),
            port_owners: BTreeMap::new(),
            midi_counts: BTreeMap::new(),
            sample_rate: JACK_DEFAULT_SAMPLE_RATE,
            buffer_size: JACK_DEFAULT_BUFFER_SIZE,
            transport_state: TRANSPORT_STOPPED,
            seq_name: 0,
        }
    }
}

impl JackAbiRuntime {
    /// Creates an empty runtime with transport stopped.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens a new JACK client using a generated unique ASCII name.
    pub fn client_open(&mut self) -> Result<u32, JackError> {
        if self.active_clients.len() >= MAX_JACK_ABI_CLIENTS {
            return Err(JackError::LimitExceeded);
        }
        let id_num = self.seq_name;
        self.seq_name = self.seq_name.wrapping_add(1);
        let name = format!("elysian_client_{id_num}");
        let cid = self.graph.register_client(&name)?;
        self.active_clients.insert(cid.0, false);
        Ok(cid.0)
    }

    /// Closes an active client handle and removes its owned port metadata.
    pub fn client_close(&mut self, client_id: u32) -> Result<(), JackError> {
        self.active_clients
            .remove(&client_id)
            .ok_or(JackError::NotFound)?;
        self.callbacks_bound.remove(&client_id);
        let owned: Vec<u32> = self
            .port_owners
            .iter()
            .filter_map(|(&pid, &owner)| (owner == client_id).then_some(pid))
            .collect();
        for pid in owned {
            self.port_owners.remove(&pid);
            self.port_flags.remove(&pid);
            self.midi_counts.remove(&pid);
        }
        Ok(())
    }

    /// Registers a port for `client_id` using standard JACK flag bits.
    pub fn port_register(&mut self, client_id: u32, flags: u32) -> Result<u32, JackError> {
        if !self.active_clients.contains_key(&client_id) {
            return Err(JackError::NotFound);
        }
        let dir = if (flags & JACK_PORT_IS_OUTPUT) != 0 && (flags & JACK_PORT_IS_INPUT) == 0 {
            PortDir::Output
        } else if (flags & JACK_PORT_IS_INPUT) != 0 && (flags & JACK_PORT_IS_OUTPUT) == 0 {
            PortDir::Input
        } else {
            return Err(JackError::IncompatiblePorts);
        };
        let kind = if (flags & JACK_PORT_TYPE_MIDI) != 0 {
            PortKind::Midi
        } else {
            PortKind::AudioF32
        };
        let pname = format!("port_{}", self.seq_name);
        self.seq_name = self.seq_name.wrapping_add(1);
        let pid = self
            .graph
            .register_port(ClientId(client_id), &pname, kind, dir)?;
        self.port_flags.insert(pid.0, flags);
        self.port_owners.insert(pid.0, client_id);
        if kind == PortKind::Midi {
            self.midi_counts.insert(pid.0, 0);
        }
        Ok(pid.0)
    }

    /// Returns stored flag bits for `port_id`.
    #[must_use]
    pub fn port_flags(&self, port_id: u32) -> Option<u32> {
        self.port_flags.get(&port_id).copied()
    }

    /// Returns whether `port_id` belongs to `client_id`.
    #[must_use]
    pub fn port_is_mine(&self, client_id: u32, port_id: u32) -> bool {
        self.port_owners.get(&port_id).copied() == Some(client_id)
    }

    /// Returns the configured sample rate in Hz.
    #[must_use]
    pub const fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    /// Updates the sample rate if within [`JACK_MIN_SAMPLE_RATE`]`..=`[`JACK_MAX_SAMPLE_RATE`].
    pub fn set_sample_rate(&mut self, hz: u32) -> Result<(), JackError> {
        if !validate_sample_rate(hz) {
            return Err(JackError::InvalidConnection);
        }
        self.sample_rate = hz;
        Ok(())
    }

    /// Returns the configured cycle buffer size in frames.
    #[must_use]
    pub const fn buffer_size(&self) -> u32 {
        self.buffer_size
    }

    /// Updates the cycle buffer size if it is a power of two within `[16, 8192]`.
    pub fn set_buffer_size(&mut self, nframes: u32) -> Result<(), JackError> {
        if !validate_buffer_size(nframes) {
            return Err(JackError::InvalidConnection);
        }
        self.buffer_size = nframes;
        Ok(())
    }

    /// Connects two compatible ports (`Output -> Input`).
    pub fn connect(&mut self, src_port: u32, dst_port: u32) -> Result<(), JackError> {
        self.graph.connect(PortId(src_port), PortId(dst_port))
    }

    /// Disconnects two connected ports.
    pub fn disconnect(&mut self, src_port: u32, dst_port: u32) -> Result<(), JackError> {
        self.graph.disconnect(PortId(src_port), PortId(dst_port))
    }

    /// Records a non-null process callback address for `client_id`.
    pub fn set_process_callback(
        &mut self,
        client_id: u32,
        cb_addr: usize,
    ) -> Result<(), JackError> {
        if !self.active_clients.contains_key(&client_id) {
            return Err(JackError::NotFound);
        }
        if cb_addr == 0 {
            return Err(JackError::InvalidConnection);
        }
        self.callbacks_bound.insert(client_id, cb_addr);
        Ok(())
    }

    /// Marks `client_id` active.
    pub fn activate(&mut self, client_id: u32) -> Result<(), JackError> {
        let slot = self
            .active_clients
            .get_mut(&client_id)
            .ok_or(JackError::NotFound)?;
        *slot = true;
        Ok(())
    }

    /// Marks `client_id` inactive.
    pub fn deactivate(&mut self, client_id: u32) -> Result<(), JackError> {
        let slot = self
            .active_clients
            .get_mut(&client_id)
            .ok_or(JackError::NotFound)?;
        *slot = false;
        Ok(())
    }

    /// Queries the pending MIDI event count on `port_id`.
    #[must_use]
    pub fn midi_event_count(&self, port_id: u32) -> Option<u32> {
        self.midi_counts.get(&port_id).copied()
    }

    /// Clears the MIDI event buffer for `port_id`.
    pub fn midi_clear_buffer(&mut self, port_id: u32) -> Result<(), JackError> {
        let cnt = self
            .midi_counts
            .get_mut(&port_id)
            .ok_or(JackError::NotFound)?;
        *cnt = 0;
        Ok(())
    }

    /// Enqueues a simulated MIDI event count (bounded by [`JACK_MAX_MIDI_EVENTS`]).
    pub fn midi_push_event(&mut self, port_id: u32) -> Result<u32, JackError> {
        let cnt = self
            .midi_counts
            .get_mut(&port_id)
            .ok_or(JackError::NotFound)?;
        if (*cnt as usize) >= JACK_MAX_MIDI_EVENTS {
            return Err(JackError::LimitExceeded);
        }
        *cnt += 1;
        Ok(*cnt)
    }

    /// Starts transport rolling.
    pub fn transport_start(&mut self) {
        self.transport_state = TRANSPORT_ROLLING;
    }

    /// Stops transport.
    pub fn transport_stop(&mut self) {
        self.transport_state = TRANSPORT_STOPPED;
    }

    /// Returns the current transport state code.
    #[must_use]
    pub const fn transport_query(&self) -> u8 {
        self.transport_state
    }
}

/// Global safe runtime instance backing `extern "C"` exports.
pub fn global_runtime() -> &'static Mutex<JackAbiRuntime> {
    static RT: OnceLock<Mutex<JackAbiRuntime>> = OnceLock::new();
    RT.get_or_init(|| Mutex::new(JackAbiRuntime::new()))
}

/// Global absorbing fault latch backing `extern "C"` exports.
#[cfg(not(all(test, loom)))]
pub static GLOBAL_JACK_LATCH: AtomicJackAbiLatch = AtomicJackAbiLatch::new();
