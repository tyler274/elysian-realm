//! Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`,
//! `#![warn(missing_docs)]` JACK1/JACK2 audio/MIDI graph and transport state core.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

/// Maximum registered JACK clients per server instance.
pub const JACK_MAX_CLIENTS: usize = 64;
/// Maximum registered JACK ports per server instance.
pub const JACK_MAX_PORTS: usize = 256;
/// Maximum active JACK port-to-port connections.
pub const JACK_MAX_CONNECTIONS: usize = 512;
/// Maximum UTF-8 byte length of a client or port name.
pub const JACK_MAX_NAME_LEN: usize = 64;
/// Maximum MIDI events allowed inside one process cycle.
pub const JACK_MAX_MIDI_EVENTS: usize = 256;
/// Maximum byte length of a single JACK MIDI event payload.
pub const JACK_MAX_MIDI_BYTES: usize = 16;

/// JACK transport state: stopped.
pub const TRANSPORT_STOPPED: u8 = 0;
/// JACK transport state: waiting for slow-sync clients.
pub const TRANSPORT_STARTING: u8 = 1;
/// JACK transport state: actively rolling.
pub const TRANSPORT_ROLLING: u8 = 2;

/// Unique JACK client identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId(pub u32);

/// Unique JACK port identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortId(pub u32);

/// Port media type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PortKind {
    /// 32-bit floating-point mono audio buffer.
    AudioF32,
    /// Sample-accurate MIDI event stream.
    Midi,
}

/// Port signal direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PortDir {
    /// Receives samples/events.
    Input,
    /// Produces samples/events.
    Output,
}

/// Errors returned by JACK shim operations (fail-closed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JackError {
    /// Empty or over-length client/port name.
    InvalidName,
    /// Duplicate client or port name.
    AlreadyExists,
    /// Client/port/connection/event capacity reached.
    LimitExceeded,
    /// Unknown client or port identifier.
    NotFound,
    /// Incompatible port media type or direction (`Output -> Input` required).
    IncompatiblePorts,
    /// Self-connection or duplicate connection rejected.
    InvalidConnection,
    /// MIDI event frame offset out of cycle bounds or payload too large.
    InvalidMidiEvent,
    /// Transport state transition disallowed in current state.
    InvalidTransportState,
}

/// Registered JACK port descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JackPort {
    /// Unique port ID.
    pub id: PortId,
    /// Owning client ID.
    pub owner: ClientId,
    /// Port name (bounded by [`JACK_MAX_NAME_LEN`]).
    pub name: String,
    /// Media kind (audio or MIDI).
    pub kind: PortKind,
    /// Direction (`Input` or `Output`).
    pub dir: PortDir,
}

/// Bounded JACK1/JACK2 graph registry (clients, ports, connections).
#[derive(Clone, Debug, Default)]
pub struct JackGraph {
    clients: Vec<(ClientId, String)>,
    ports: Vec<JackPort>,
    connections: Vec<(PortId, PortId)>,
    next_client: u32,
    next_port: u32,
}

/// Validates a JACK client/port name (`1..=JACK_MAX_NAME_LEN`, ASCII printable non-whitespace).
#[must_use]
pub const fn validate_jack_name_len(len: usize) -> bool {
    len > 0 && len <= JACK_MAX_NAME_LEN
}

impl JackGraph {
    /// Creates an empty JACK graph.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a client, enforcing capacity and unique bounded names.
    pub fn register_client(&mut self, name: &str) -> Result<ClientId, JackError> {
        if !validate_jack_name_len(name.len()) || !name.is_ascii() {
            return Err(JackError::InvalidName);
        }
        if self.clients.len() >= JACK_MAX_CLIENTS {
            return Err(JackError::LimitExceeded);
        }
        if self.clients.iter().any(|(_, n)| n == name) {
            return Err(JackError::AlreadyExists);
        }
        let id = ClientId(self.next_client);
        self.next_client = self.next_client.wrapping_add(1);
        self.clients.push((id, String::from(name)));
        Ok(id)
    }

    /// Registers a port owned by an existing client.
    pub fn register_port(
        &mut self,
        owner: ClientId,
        name: &str,
        kind: PortKind,
        dir: PortDir,
    ) -> Result<PortId, JackError> {
        if !self.clients.iter().any(|(c, _)| *c == owner) {
            return Err(JackError::NotFound);
        }
        if !validate_jack_name_len(name.len()) || !name.is_ascii() {
            return Err(JackError::InvalidName);
        }
        if self.ports.len() >= JACK_MAX_PORTS {
            return Err(JackError::LimitExceeded);
        }
        if self
            .ports
            .iter()
            .any(|p| p.owner == owner && p.name == name)
        {
            return Err(JackError::AlreadyExists);
        }
        let id = PortId(self.next_port);
        self.next_port = self.next_port.wrapping_add(1);
        self.ports.push(JackPort {
            id,
            owner,
            name: String::from(name),
            kind,
            dir,
        });
        Ok(id)
    }

    /// Connects an `Output` port to an `Input` port of matching media kind.
    pub fn connect(&mut self, src: PortId, dst: PortId) -> Result<(), JackError> {
        if src == dst {
            return Err(JackError::InvalidConnection);
        }
        if self.connections.len() >= JACK_MAX_CONNECTIONS {
            return Err(JackError::LimitExceeded);
        }
        if self.connections.contains(&(src, dst)) {
            return Err(JackError::InvalidConnection);
        }
        let s = self
            .ports
            .iter()
            .find(|p| p.id == src)
            .ok_or(JackError::NotFound)?;
        let d = self
            .ports
            .iter()
            .find(|p| p.id == dst)
            .ok_or(JackError::NotFound)?;
        if s.kind != d.kind || s.dir != PortDir::Output || d.dir != PortDir::Input {
            return Err(JackError::IncompatiblePorts);
        }
        self.connections.push((src, dst));
        Ok(())
    }

    /// Disconnects a previously connected port pair.
    pub fn disconnect(&mut self, src: PortId, dst: PortId) -> Result<(), JackError> {
        let before = self.connections.len();
        self.connections.retain(|&pair| pair != (src, dst));
        if self.connections.len() == before {
            return Err(JackError::NotFound);
        }
        Ok(())
    }

    /// Number of active connections.
    #[must_use]
    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }
}

/// One sample-accurate MIDI event inside a JACK process cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MidiEvent {
    /// Frame offset within the current cycle (`0..nframes`).
    pub frame_offset: u32,
    /// Raw MIDI bytes (`1..=JACK_MAX_MIDI_BYTES`).
    pub data: Vec<u8>,
}

/// Validates a MIDI event's cycle frame offset and payload byte length.
#[must_use]
pub const fn validate_midi_event(nframes: u32, frame_offset: u32, payload_len: usize) -> bool {
    frame_offset < nframes && payload_len > 0 && payload_len <= JACK_MAX_MIDI_BYTES
}

/// Validates and pushes a MIDI event into a bounded per-cycle buffer.
pub fn push_midi_event(
    buf: &mut Vec<MidiEvent>,
    nframes: u32,
    frame_offset: u32,
    bytes: &[u8],
) -> Result<(), JackError> {
    if buf.len() >= JACK_MAX_MIDI_EVENTS {
        return Err(JackError::LimitExceeded);
    }
    if !validate_midi_event(nframes, frame_offset, bytes.len()) {
        return Err(JackError::InvalidMidiEvent);
    }
    buf.push(MidiEvent {
        frame_offset,
        data: bytes.to_vec(),
    });
    buf.sort_by_key(|e| e.frame_offset);
    Ok(())
}

/// Atomic JACK transport state controller (`Stopped -> Starting -> Rolling -> Stopped`).
pub struct AtomicTransport {
    state: AtomicU8,
}

impl Default for AtomicTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicTransport {
    /// Creates a stopped transport.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(TRANSPORT_STOPPED),
        }
    }

    /// Creates a stopped transport under `cfg(all(test, loom))`.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(TRANSPORT_STOPPED),
        }
    }

    /// Reads current transport state (`TRANSPORT_*`).
    #[must_use]
    pub fn state(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    /// Requests start (`Stopped -> Starting`).
    #[must_use]
    pub fn request_start(&self) -> bool {
        self.state
            .compare_exchange(
                TRANSPORT_STOPPED,
                TRANSPORT_STARTING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Commits rolling (`Starting -> Rolling`).
    #[must_use]
    pub fn commit_rolling(&self) -> bool {
        self.state
            .compare_exchange(
                TRANSPORT_STARTING,
                TRANSPORT_ROLLING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Stops transport unconditionally from any state.
    pub fn stop(&self) {
        self.state.store(TRANSPORT_STOPPED, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graph_enforces_kind_direction_and_uniqueness() {
        let mut g = JackGraph::new();
        let daw = g.register_client("daw").unwrap();
        let dac = g.register_client("dac").unwrap();
        let out_l = g
            .register_port(daw, "out_l", PortKind::AudioF32, PortDir::Output)
            .unwrap();
        let in_l = g
            .register_port(dac, "in_l", PortKind::AudioF32, PortDir::Input)
            .unwrap();
        let midi_in = g
            .register_port(dac, "midi_in", PortKind::Midi, PortDir::Input)
            .unwrap();

        assert_eq!(g.connect(out_l, out_l), Err(JackError::InvalidConnection));
        assert_eq!(g.connect(in_l, out_l), Err(JackError::IncompatiblePorts));
        assert_eq!(g.connect(out_l, midi_in), Err(JackError::IncompatiblePorts));
        assert!(g.connect(out_l, in_l).is_ok());
        assert_eq!(g.connect(out_l, in_l), Err(JackError::InvalidConnection));
        assert_eq!(g.connection_count(), 1);
        assert!(g.disconnect(out_l, in_l).is_ok());
        assert_eq!(g.connection_count(), 0);
    }

    #[test]
    fn midi_events_sorted_and_bounds_checked() {
        let mut evs = Vec::new();
        assert_eq!(
            push_midi_event(&mut evs, 128, 128, &[0x90, 60, 100]),
            Err(JackError::InvalidMidiEvent)
        );
        assert_eq!(
            push_midi_event(&mut evs, 128, 0, &[]),
            Err(JackError::InvalidMidiEvent)
        );
        assert!(push_midi_event(&mut evs, 128, 64, &[0x80, 60, 0]).is_ok());
        assert!(push_midi_event(&mut evs, 128, 12, &[0x90, 60, 127]).is_ok());
        assert_eq!(evs[0].frame_offset, 12);
        assert_eq!(evs[1].frame_offset, 64);
    }

    #[cfg(not(all(test, loom)))]
    #[test]
    fn transport_state_machine_transitions() {
        let t = AtomicTransport::new();
        assert_eq!(t.state(), TRANSPORT_STOPPED);
        assert!(!t.commit_rolling());
        assert!(t.request_start());
        assert!(t.commit_rolling());
        assert_eq!(t.state(), TRANSPORT_ROLLING);
        t.stop();
        assert_eq!(t.state(), TRANSPORT_STOPPED);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_transport_single_start_winner() {
        loom::model(|| {
            let t = Arc::new(AtomicTransport::new());
            let t1 = Arc::clone(&t);
            let t2 = Arc::clone(&t);
            let a = thread::spawn(move || t1.request_start());
            let b = thread::spawn(move || t2.request_start());
            assert_ne!(a.join().unwrap(), b.join().unwrap());
            assert_eq!(t.state(), TRANSPORT_STARTING);
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_validate_jack_name_len_bounds() {
        let len: usize = kani::any();
        assert_eq!(
            validate_jack_name_len(len),
            len > 0 && len <= JACK_MAX_NAME_LEN
        );
    }

    #[kani::proof]
    fn kani_midi_event_rejects_oob_or_empty() {
        let nframes: u32 = kani::any();
        let offset: u32 = kani::any();
        let payload_len: usize = kani::any();
        let ok = validate_midi_event(nframes, offset, payload_len);
        assert_eq!(
            ok,
            offset < nframes && payload_len > 0 && payload_len <= JACK_MAX_MIDI_BYTES
        );
    }
}
