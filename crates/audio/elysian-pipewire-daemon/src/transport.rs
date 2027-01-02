//! Live `pipewire-0` socket path validation, client lifecycle state machine,
//! and zero-copy-style loopback ring transport backed by `elysian-rt-audio`.

use alloc::string::String;
use alloc::vec::Vec;

use elysian_pipewire_proto::header::{PwHeader, decode_header};
use elysian_rt_audio::SpscAudioRing;

use crate::DaemonError;
use crate::session::DaemonSession;

/// Default PipeWire client socket name.
pub const PW_SOCKET_NAME: &str = "pipewire-0";
/// Default PipeWire manager socket name.
pub const PW_MANAGER_SOCKET_NAME: &str = "pipewire-0-manager";
/// Default runtime directory for Elysia's live PipeWire daemon sockets.
pub const DEFAULT_RUNTIME_DIR: &str = "/run/elysian-pipewire";
/// Maximum simultaneous clients tracked by [`PipeWireTransport`].
pub const MAX_DAEMON_CLIENTS: usize = 64;
/// Maximum ring capacity (in samples) allocated per client connection.
pub const MAX_CLIENT_RING_CAPACITY: usize = 4_096;
/// Maximum Unix domain socket path byte length (Linux `sun_path` minus NUL).
pub const MAX_SOCKET_PATH_BYTES: usize = 107;

/// Validates a socket basename (ASCII `[A-Za-z0-9._-]+`, no leading dot/dash).
#[must_use]
pub fn is_valid_socket_name(name: &str) -> bool {
    is_valid_socket_name_bytes(name.as_bytes())
}

pub(crate) fn is_valid_socket_name_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if bytes[0] == b'.' || bytes[0] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'_' || *b == b'-')
}

/// Validates a runtime directory and socket name and returns `<runtime_dir>/<socket_name>`.
pub fn validate_socket_path(runtime_dir: &str, socket_name: &str) -> Result<String, DaemonError> {
    if !is_valid_socket_name(socket_name) {
        return Err(DaemonError::InvalidSocketPath);
    }
    if runtime_dir.is_empty()
        || runtime_dir == "/"
        || !runtime_dir.starts_with('/')
        || runtime_dir.contains("..")
        || runtime_dir.contains("//")
        || runtime_dir.contains("/./")
        || runtime_dir.ends_with("/.")
        || runtime_dir.ends_with('/')
    {
        return Err(DaemonError::InvalidSocketPath);
    }
    if !runtime_dir
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'/' || b == b'_' || b == b'.' || b == b'-')
    {
        return Err(DaemonError::InvalidSocketPath);
    }
    let blocked = [
        "/dev",
        "/etc",
        "/boot",
        "/proc",
        "/sys",
        "/var/lib/sbctl",
        "/tmp",
        "/var/tmp",
        "/home",
        "/root",
        "/nix/store",
    ];
    let dir_bytes = runtime_dir.as_bytes();
    for prefix in blocked {
        let p_bytes = prefix.as_bytes();
        if dir_bytes.len() >= p_bytes.len()
            && dir_bytes[..p_bytes.len()].eq_ignore_ascii_case(p_bytes)
            && (dir_bytes.len() == p_bytes.len() || dir_bytes[p_bytes.len()] == b'/')
        {
            return Err(DaemonError::InvalidSocketPath);
        }
    }
    let total_len = runtime_dir
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(socket_name.len()))
        .ok_or(DaemonError::Overflow)?;
    if total_len > MAX_SOCKET_PATH_BYTES {
        return Err(DaemonError::InvalidSocketPath);
    }
    let mut path = String::with_capacity(total_len);
    path.push_str(runtime_dir);
    path.push('/');
    path.push_str(socket_name);
    Ok(path)
}

/// Validates a control frame header received on the `pipewire-0` socket.
pub fn validate_control_frame(bytes: &[u8]) -> Result<PwHeader, DaemonError> {
    let hdr = decode_header(bytes).map_err(|_| DaemonError::InvalidSocketPath)?;
    let expected = 16usize
        .checked_add(hdr.size as usize)
        .ok_or(DaemonError::Overflow)?;
    if bytes.len() < expected {
        return Err(DaemonError::InvalidSocketPath);
    }
    Ok(hdr)
}

/// Unique client identifier assigned by [`PipeWireTransport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClientId(pub u32);

/// Lifecycle state for a connected `pipewire-0` client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientState {
    /// Connected to `pipewire-0`, idle.
    Connected,
    /// Actively exchanging audio frames through its ring buffer.
    Streaming,
    /// Disconnected cleanly; ring drained and slot released.
    Disconnected,
}

/// Snapshot of client transport telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientStats {
    /// Client identifier.
    pub id: ClientId,
    /// Current lifecycle state.
    pub state: ClientState,
    /// Total frames produced into the client ring.
    pub frames_tx: u64,
    /// Total frames consumed from the client ring.
    pub frames_rx: u64,
    /// Total underrun/overrun xruns observed for this client.
    pub xruns: u32,
    /// Currently queued samples waiting in the ring.
    pub queued_samples: usize,
}

struct ClientSlot {
    id: ClientId,
    state: ClientState,
    ring: SpscAudioRing,
    frames_tx: u64,
    frames_rx: u64,
    xruns: u32,
}

/// Live `pipewire-0` transport uniting socket validation, bounded client slots,
/// and `elysian-rt-audio` SPSC ring loopback.
pub struct PipeWireTransport {
    socket_path: String,
    ring_capacity: usize,
    next_client_id: u32,
    clients: Vec<ClientSlot>,
    max_clients: usize,
    total_xruns: u64,
}

impl PipeWireTransport {
    /// Creates a new validated `pipewire-0` transport endpoint.
    pub fn new(
        runtime_dir: &str,
        socket_name: &str,
        ring_capacity: usize,
        max_clients: usize,
    ) -> Result<Self, DaemonError> {
        let socket_path = validate_socket_path(runtime_dir, socket_name)?;
        if !(2..=MAX_CLIENT_RING_CAPACITY).contains(&ring_capacity)
            || !ring_capacity.is_power_of_two()
        {
            return Err(DaemonError::InvalidQuantum);
        }
        if max_clients == 0 || max_clients > MAX_DAEMON_CLIENTS {
            return Err(DaemonError::ClientLimitReached);
        }
        Ok(Self {
            socket_path,
            ring_capacity,
            next_client_id: 1,
            clients: Vec::new(),
            max_clients,
            total_xruns: 0,
        })
    }

    /// Returns the validated absolute Unix socket path (e.g. `/run/elysian-pipewire/pipewire-0`).
    #[must_use]
    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    /// Returns the number of currently active (non-disconnected) clients.
    #[must_use]
    pub fn live_client_count(&self) -> usize {
        self.clients
            .iter()
            .filter(|c| c.state != ClientState::Disconnected)
            .count()
    }

    /// Returns total accumulated underrun/overrun xruns across all clients.
    #[must_use]
    pub const fn total_xruns(&self) -> u64 {
        self.total_xruns
    }

    /// Registers a new connected client with its dedicated SPSC ring buffer.
    pub fn connect_client(&mut self) -> Result<ClientId, DaemonError> {
        if self.live_client_count() >= self.max_clients {
            return Err(DaemonError::ClientLimitReached);
        }
        let id = ClientId(self.next_client_id);
        self.next_client_id = self
            .next_client_id
            .checked_add(1)
            .ok_or(DaemonError::Overflow)?;
        let ring =
            SpscAudioRing::new(self.ring_capacity).map_err(|_| DaemonError::InvalidQuantum)?;
        self.clients.push(ClientSlot {
            id,
            state: ClientState::Connected,
            ring,
            frames_tx: 0,
            frames_rx: 0,
            xruns: 0,
        });
        Ok(id)
    }

    /// Transitions a connected client to [`ClientState::Streaming`].
    pub fn begin_stream(&mut self, id: ClientId) -> Result<(), DaemonError> {
        let slot = self.slot_mut(id)?;
        if slot.state == ClientState::Disconnected {
            return Err(DaemonError::ClientDisconnected);
        }
        slot.state = ClientState::Streaming;
        Ok(())
    }

    /// Cleanly disconnects a client, drains its ring, and frees its slot for reuse.
    pub fn disconnect_client(&mut self, id: ClientId) -> Result<(), DaemonError> {
        let pos = self
            .clients
            .iter()
            .position(|c| c.id == id)
            .ok_or(DaemonError::UnknownClient)?;
        self.clients[pos].ring.clear();
        self.clients[pos].state = ClientState::Disconnected;
        self.clients.remove(pos);
        Ok(())
    }

    /// Pushes audio samples into a live client's ring, recording an overrun xrun if truncated.
    pub fn push_client_frames(
        &mut self,
        id: ClientId,
        samples: &[i32],
        session: Option<&DaemonSession>,
    ) -> Result<usize, DaemonError> {
        let mut xrun = false;
        let written = {
            let slot = self.slot_mut(id)?;
            if slot.state == ClientState::Disconnected {
                return Err(DaemonError::ClientDisconnected);
            }
            let w = slot.ring.push_block(samples);
            slot.frames_tx = slot.frames_tx.saturating_add(w as u64);
            if w < samples.len() {
                slot.xruns = slot.xruns.saturating_add(1);
                xrun = true;
            }
            w
        };
        if xrun {
            self.total_xruns = self.total_xruns.saturating_add(1);
            if let Some(s) = session {
                s.record_xrun();
            }
        }
        Ok(written)
    }

    /// Pops audio samples from a live client's ring, recording an underrun xrun if short.
    pub fn pop_client_frames(
        &mut self,
        id: ClientId,
        out: &mut [i32],
        session: Option<&DaemonSession>,
    ) -> Result<usize, DaemonError> {
        let mut xrun = false;
        let read = {
            let slot = self.slot_mut(id)?;
            if slot.state == ClientState::Disconnected {
                return Err(DaemonError::ClientDisconnected);
            }
            let r = slot.ring.pop_block(out);
            slot.frames_rx = slot.frames_rx.saturating_add(r as u64);
            if r < out.len() {
                slot.xruns = slot.xruns.saturating_add(1);
                xrun = true;
            }
            r
        };
        if xrun {
            self.total_xruns = self.total_xruns.saturating_add(1);
            if let Some(s) = session {
                s.record_xrun();
            }
        }
        Ok(read)
    }

    /// Executes one loopback transfer from `src` to `dst` using a caller scratch slice.
    /// Records underrun/overrun xruns on `src`, `dst`, and optional [`DaemonSession`].
    pub fn loopback_cycle(
        &mut self,
        src: ClientId,
        dst: ClientId,
        scratch: &mut [i32],
        session: Option<&DaemonSession>,
    ) -> Result<usize, DaemonError> {
        if src == dst {
            return Err(DaemonError::GraphError);
        }
        // Validate both endpoints before popping from `src` so a missing or
        // disconnected `dst` never drops samples from a healthy producer.
        self.ensure_live(src)?;
        self.ensure_live(dst)?;
        let read = self.pop_client_frames(src, scratch, session)?;
        let written = self.push_client_frames(dst, &scratch[..read], session)?;
        Ok(written)
    }

    fn ensure_live(&self, id: ClientId) -> Result<(), DaemonError> {
        let slot = self
            .clients
            .iter()
            .find(|c| c.id == id)
            .ok_or(DaemonError::UnknownClient)?;
        if slot.state == ClientState::Disconnected {
            return Err(DaemonError::ClientDisconnected);
        }
        Ok(())
    }

    /// Returns telemetry for a live client.
    #[must_use]
    pub fn client_stats(&self, id: ClientId) -> Option<ClientStats> {
        self.clients
            .iter()
            .find(|c| c.id == id)
            .map(|c| ClientStats {
                id: c.id,
                state: c.state,
                frames_tx: c.frames_tx,
                frames_rx: c.frames_rx,
                xruns: c.xruns,
                queued_samples: c.ring.len(),
            })
    }

    fn slot_mut(&mut self, id: ClientId) -> Result<&mut ClientSlot, DaemonError> {
        self.clients
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or(DaemonError::UnknownClient)
    }
}
