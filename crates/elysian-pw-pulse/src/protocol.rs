//! PulseAudio native command dispatch and bounded stream/sink/source tables.

use crate::framing::PulseError;
use alloc::string::String;
use alloc::vec::Vec;

/// Maximum concurrent streams accepted per server instance.
pub const PA_MAX_STREAMS: usize = 128;

/// Maximum sinks registered in the bounded sink table.
pub const PA_MAX_SINKS: usize = 32;

/// Maximum sources registered in the bounded source table.
pub const PA_MAX_SOURCES: usize = 32;

/// Normal 100% PulseAudio linear volume constant (`PA_VOLUME_NORM`).
pub const PA_MAX_VOLUME: u32 = 0x0001_0000;

/// Stream direction classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PulseStreamKind {
    /// Playback stream targeting a sink.
    Playback,
    /// Record stream reading from a source.
    Record,
}

/// Active stream descriptor stored in [`PulseServerState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulseStream {
    /// Monotonic stream identifier.
    pub id: u32,
    /// Stream direction.
    pub kind: PulseStreamKind,
    /// Target sink or source identifier.
    pub device_id: u32,
    /// Corked (paused) state flag.
    pub corked: bool,
    /// Linear volume (`0..=PA_MAX_VOLUME`).
    pub volume: u32,
}

/// Sink or source metadata exposed to `pactl` and KDE `plasma-pa`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulseDeviceInfo {
    /// Device identifier.
    pub id: u32,
    /// Device name.
    pub name: String,
    /// Linear volume (`0..=PA_MAX_VOLUME`).
    pub volume: u32,
    /// Mute state.
    pub muted: bool,
}

/// Subset of PulseAudio native commands required by desktop and game clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PulseCommand {
    /// Client protocol handshake / auth (`PA_COMMAND_AUTH`).
    Auth {
        /// Client protocol version.
        version: u32,
    },
    /// Set client application name (`PA_COMMAND_SET_CLIENT_NAME`).
    SetClientName {
        /// Display name (for example `pactl`, `plasma-pa`, `Chromium`, `Steam`).
        name: String,
    },
    /// Create a playback stream (`PA_COMMAND_CREATE_PLAYBACK_STREAM`).
    CreatePlaybackStream {
        /// Target sink id.
        sink_id: u32,
    },
    /// Delete a playback stream (`PA_COMMAND_DELETE_PLAYBACK_STREAM`).
    DeletePlaybackStream {
        /// Stream id.
        stream_id: u32,
    },
    /// Create a record stream (`PA_COMMAND_CREATE_RECORD_STREAM`).
    CreateRecordStream {
        /// Target source id.
        source_id: u32,
    },
    /// Delete a record stream (`PA_COMMAND_DELETE_RECORD_STREAM`).
    DeleteRecordStream {
        /// Stream id.
        stream_id: u32,
    },
    /// Cork or uncork a playback stream (`PA_COMMAND_CORK_PLAYBACK_STREAM`).
    CorkPlaybackStream {
        /// Stream id.
        stream_id: u32,
        /// Desired corked state.
        corked: bool,
    },
    /// Flush a playback stream (`PA_COMMAND_FLUSH_PLAYBACK_STREAM`).
    FlushPlaybackStream {
        /// Stream id.
        stream_id: u32,
    },
    /// Drain a playback stream (`PA_COMMAND_DRAIN_PLAYBACK_STREAM`).
    DrainPlaybackStream {
        /// Stream id.
        stream_id: u32,
    },
    /// List registered sinks (`PA_COMMAND_GET_SINK_INFO_LIST`).
    GetSinkInfoList,
    /// List registered sources (`PA_COMMAND_GET_SOURCE_INFO_LIST`).
    GetSourceInfoList,
    /// Query server info (`PA_COMMAND_GET_SERVER_INFO`).
    GetServerInfo,
    /// Set sink volume (`PA_COMMAND_SET_SINK_VOLUME`).
    SetSinkVolume {
        /// Sink id.
        sink_id: u32,
        /// New volume (`0..=PA_MAX_VOLUME`).
        volume: u32,
    },
    /// Set sink mute state (`PA_COMMAND_SET_SINK_MUTE`).
    SetSinkMute {
        /// Sink id.
        sink_id: u32,
        /// Desired mute state.
        muted: bool,
    },
    /// Subscribe to server events (`PA_COMMAND_SUBSCRIBE`).
    Subscribe {
        /// Subscription bitmask.
        mask: u32,
    },
}

/// Reply returned by [`PulseServerState::dispatch_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PulseReply {
    /// Generic acknowledgement.
    Ack,
    /// Auth reply with negotiated protocol version.
    AuthOk {
        /// Negotiated protocol version.
        version: u32,
    },
    /// Newly created stream identifier.
    StreamCreated {
        /// Stream identifier.
        stream_id: u32,
    },
    /// Snapshot of sink count.
    SinkCount(usize),
    /// Snapshot of source count.
    SourceCount(usize),
    /// Server info summary.
    ServerInfo {
        /// Protocol version reported to clients.
        protocol_version: u32,
        /// Active sink count.
        sink_count: usize,
        /// Active source count.
        source_count: usize,
    },
}

/// Bounded pure-safe PulseAudio native server state.
#[derive(Debug, Clone, Default)]
pub struct PulseServerState {
    authenticated: bool,
    protocol_version: u32,
    client_name: Option<String>,
    subscribe_mask: u32,
    next_id: u32,
    sinks: Vec<PulseDeviceInfo>,
    sources: Vec<PulseDeviceInfo>,
    streams: Vec<PulseStream>,
}

impl PulseServerState {
    /// Creates an empty unauthenticated server state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            authenticated: false,
            protocol_version: 0,
            client_name: None,
            subscribe_mask: 0,
            next_id: 1,
            sinks: Vec::new(),
            sources: Vec::new(),
            streams: Vec::new(),
        }
    }

    /// Registers a sink subject to [`PA_MAX_SINKS`].
    pub fn register_sink(&mut self, name: &str) -> Result<u32, PulseError> {
        if self.sinks.len() >= PA_MAX_SINKS {
            return Err(PulseError::CapacityExceeded);
        }
        let id = self.alloc_id();
        self.sinks.push(PulseDeviceInfo {
            id,
            name: String::from(name),
            volume: PA_MAX_VOLUME,
            muted: false,
        });
        Ok(id)
    }

    /// Registers a source subject to [`PA_MAX_SOURCES`].
    pub fn register_source(&mut self, name: &str) -> Result<u32, PulseError> {
        if self.sources.len() >= PA_MAX_SOURCES {
            return Err(PulseError::CapacityExceeded);
        }
        let id = self.alloc_id();
        self.sources.push(PulseDeviceInfo {
            id,
            name: String::from(name),
            volume: PA_MAX_VOLUME,
            muted: false,
        });
        Ok(id)
    }

    /// Returns registered sinks.
    #[must_use]
    pub fn sinks(&self) -> &[PulseDeviceInfo] {
        &self.sinks
    }

    /// Returns registered sources.
    #[must_use]
    pub fn sources(&self) -> &[PulseDeviceInfo] {
        &self.sources
    }

    /// Returns active streams.
    #[must_use]
    pub fn streams(&self) -> &[PulseStream] {
        &self.streams
    }

    /// Returns the last registered client display name.
    #[must_use]
    pub fn client_name(&self) -> Option<&str> {
        self.client_name.as_deref()
    }

    /// Returns the current event subscription mask.
    #[must_use]
    pub const fn subscribe_mask(&self) -> u32 {
        self.subscribe_mask
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    /// Dispatches a PulseAudio command against bounded server state.
    pub fn dispatch_command(&mut self, cmd: PulseCommand) -> Result<PulseReply, PulseError> {
        if let PulseCommand::Auth { version } = cmd {
            if version == 0 {
                return Err(PulseError::UnsupportedCommand);
            }
            self.authenticated = true;
            self.protocol_version = version;
            return Ok(PulseReply::AuthOk { version });
        }
        if !self.authenticated {
            return Err(PulseError::Unauthenticated);
        }
        match cmd {
            PulseCommand::Auth { .. } => unreachable!(),
            PulseCommand::SetClientName { name } => {
                self.client_name = Some(name);
                Ok(PulseReply::Ack)
            }
            PulseCommand::CreatePlaybackStream { sink_id } => {
                if !self.sinks.iter().any(|s| s.id == sink_id) {
                    return Err(PulseError::NotFound);
                }
                if self.streams.len() >= PA_MAX_STREAMS {
                    return Err(PulseError::CapacityExceeded);
                }
                let id = self.alloc_id();
                self.streams.push(PulseStream {
                    id,
                    kind: PulseStreamKind::Playback,
                    device_id: sink_id,
                    corked: false,
                    volume: PA_MAX_VOLUME,
                });
                Ok(PulseReply::StreamCreated { stream_id: id })
            }
            PulseCommand::DeletePlaybackStream { stream_id } => {
                self.remove_stream(stream_id, PulseStreamKind::Playback)
            }
            PulseCommand::CreateRecordStream { source_id } => {
                if !self.sources.iter().any(|s| s.id == source_id) {
                    return Err(PulseError::NotFound);
                }
                if self.streams.len() >= PA_MAX_STREAMS {
                    return Err(PulseError::CapacityExceeded);
                }
                let id = self.alloc_id();
                self.streams.push(PulseStream {
                    id,
                    kind: PulseStreamKind::Record,
                    device_id: source_id,
                    corked: false,
                    volume: PA_MAX_VOLUME,
                });
                Ok(PulseReply::StreamCreated { stream_id: id })
            }
            PulseCommand::DeleteRecordStream { stream_id } => {
                self.remove_stream(stream_id, PulseStreamKind::Record)
            }
            PulseCommand::CorkPlaybackStream { stream_id, corked } => {
                let s = self
                    .streams
                    .iter_mut()
                    .find(|s| s.id == stream_id && s.kind == PulseStreamKind::Playback)
                    .ok_or(PulseError::NotFound)?;
                s.corked = corked;
                Ok(PulseReply::Ack)
            }
            PulseCommand::FlushPlaybackStream { stream_id }
            | PulseCommand::DrainPlaybackStream { stream_id } => {
                if self
                    .streams
                    .iter()
                    .any(|s| s.id == stream_id && s.kind == PulseStreamKind::Playback)
                {
                    Ok(PulseReply::Ack)
                } else {
                    Err(PulseError::NotFound)
                }
            }
            PulseCommand::GetSinkInfoList => Ok(PulseReply::SinkCount(self.sinks.len())),
            PulseCommand::GetSourceInfoList => Ok(PulseReply::SourceCount(self.sources.len())),
            PulseCommand::GetServerInfo => Ok(PulseReply::ServerInfo {
                protocol_version: self.protocol_version,
                sink_count: self.sinks.len(),
                source_count: self.sources.len(),
            }),
            PulseCommand::SetSinkVolume { sink_id, volume } => {
                if volume > PA_MAX_VOLUME {
                    return Err(PulseError::VolumeOutOfRange);
                }
                let sink = self
                    .sinks
                    .iter_mut()
                    .find(|s| s.id == sink_id)
                    .ok_or(PulseError::NotFound)?;
                sink.volume = volume;
                Ok(PulseReply::Ack)
            }
            PulseCommand::SetSinkMute { sink_id, muted } => {
                let sink = self
                    .sinks
                    .iter_mut()
                    .find(|s| s.id == sink_id)
                    .ok_or(PulseError::NotFound)?;
                sink.muted = muted;
                Ok(PulseReply::Ack)
            }
            PulseCommand::Subscribe { mask } => {
                self.subscribe_mask = mask;
                Ok(PulseReply::Ack)
            }
        }
    }

    fn remove_stream(
        &mut self,
        stream_id: u32,
        kind: PulseStreamKind,
    ) -> Result<PulseReply, PulseError> {
        let pos = self
            .streams
            .iter()
            .position(|s| s.id == stream_id && s.kind == kind)
            .ok_or(PulseError::NotFound)?;
        self.streams.swap_remove(pos);
        Ok(PulseReply::Ack)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn desktop_client_lifecycle_and_bounds() {
        let mut srv = PulseServerState::new();
        let sink = srv.register_sink("default_sink").expect("sink");
        let src = srv.register_source("default_source").expect("source");
        assert_eq!(
            srv.dispatch_command(PulseCommand::GetServerInfo),
            Err(PulseError::Unauthenticated)
        );
        assert_eq!(
            srv.dispatch_command(PulseCommand::Auth { version: 35 }),
            Ok(PulseReply::AuthOk { version: 35 })
        );
        assert_eq!(
            srv.dispatch_command(PulseCommand::SetClientName {
                name: String::from("plasma-pa"),
            }),
            Ok(PulseReply::Ack)
        );
        assert_eq!(
            srv.dispatch_command(PulseCommand::SetSinkVolume {
                sink_id: sink,
                volume: PA_MAX_VOLUME + 1,
            }),
            Err(PulseError::VolumeOutOfRange)
        );
        assert_eq!(
            srv.dispatch_command(PulseCommand::SetSinkVolume {
                sink_id: sink,
                volume: 32768,
            }),
            Ok(PulseReply::Ack)
        );
        assert_eq!(
            srv.dispatch_command(PulseCommand::SetSinkMute {
                sink_id: sink,
                muted: true,
            }),
            Ok(PulseReply::Ack)
        );
        let PulseReply::StreamCreated { stream_id } = srv
            .dispatch_command(PulseCommand::CreatePlaybackStream { sink_id: sink })
            .expect("playback")
        else {
            panic!("expected StreamCreated");
        };
        assert_eq!(
            srv.dispatch_command(PulseCommand::CorkPlaybackStream {
                stream_id,
                corked: true,
            }),
            Ok(PulseReply::Ack)
        );
        assert_eq!(
            srv.dispatch_command(PulseCommand::DrainPlaybackStream { stream_id }),
            Ok(PulseReply::Ack)
        );
        assert_eq!(
            srv.dispatch_command(PulseCommand::DeletePlaybackStream { stream_id }),
            Ok(PulseReply::Ack)
        );
        let PulseReply::StreamCreated { stream_id: rec_id } = srv
            .dispatch_command(PulseCommand::CreateRecordStream { source_id: src })
            .expect("record")
        else {
            panic!("expected StreamCreated");
        };
        assert_eq!(
            srv.dispatch_command(PulseCommand::DeleteRecordStream { stream_id: rec_id }),
            Ok(PulseReply::Ack)
        );
        assert_eq!(srv.streams().len(), 0);
        assert_eq!(
            srv.dispatch_command(PulseCommand::GetSinkInfoList),
            Ok(PulseReply::SinkCount(1))
        );
        assert_eq!(
            srv.dispatch_command(PulseCommand::GetSourceInfoList),
            Ok(PulseReply::SourceCount(1))
        );
    }
}
