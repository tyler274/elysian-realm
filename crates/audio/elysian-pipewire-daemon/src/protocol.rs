//! Binary-private `protocol-native` Core/Registry/Client/Node dispatcher.
//!
//! Uses `elysian-pipewire-proto` framing and bounded `SpaPod` serialization
//! with `elysian-pipewire-graph` live node descriptors. Keeps `src/lib.rs`
//! strictly `#![no_std]`.

use std::collections::BTreeMap;

use elysian_pipewire_daemon::ClientId;
use elysian_pipewire_graph::{CompiledGraph, NodeDesc, NodeKind};
use elysian_pipewire_proto::header::{PW_HEADER_BYTES, PwHeader, encode_header};
use elysian_pipewire_proto::pod::{SpaPod, decode_pod, encode_pod};
use elysian_pipewire_proto::proxy::{ProxyKind, ProxyTable};

/// Maximum ports advertised per direction per node in `Registry::Global`.
pub const MAX_PORTS_PER_NODE: u16 = 8;
/// Daemon `protocol-native` Core version advertised in `Core::Info`.
pub const PW_CORE_VERSION: i32 = 4;
/// Daemon `protocol-native` Client interface version.
pub const PW_CLIENT_VERSION: i32 = 3;
/// Daemon `protocol-native` Node interface version.
pub const PW_NODE_VERSION: i32 = 3;
/// Daemon `protocol-native` Port interface version.
pub const PW_PORT_VERSION: i32 = 3;

/// `Core` server-to-client events (`id = 0`).
pub const CORE_EVENT_INFO: u8 = 0;
pub const CORE_EVENT_DONE: u8 = 1;
pub const CORE_EVENT_PING: u8 = 2;
pub const CORE_EVENT_ERROR: u8 = 3;
pub const CORE_EVENT_REMOVE_ID: u8 = 4;

/// `Core` client-to-server methods (`id = 0`).
pub const CORE_METHOD_HELLO: u8 = 1;
pub const CORE_METHOD_SYNC: u8 = 2;
pub const CORE_METHOD_PONG: u8 = 3;
pub const CORE_METHOD_ERROR: u8 = 4;
pub const CORE_METHOD_GET_REGISTRY: u8 = 5;
pub const CORE_METHOD_DESTROY: u8 = 7;
pub const CORE_METHOD_PING: u8 = 8;

/// `Registry` events and methods.
pub const REGISTRY_EVENT_GLOBAL: u8 = 0;
pub const REGISTRY_METHOD_BIND: u8 = 1;
pub const REGISTRY_METHOD_DESTROY: u8 = 2;

/// `Client` events and methods.
pub const CLIENT_EVENT_INFO: u8 = 0;
pub const CLIENT_METHOD_UPDATE_PROPERTIES: u8 = 2;

/// `Node` events and methods.
pub const NODE_EVENT_INFO: u8 = 0;
pub const NODE_METHOD_SUBSCRIBE_PARAMS: u8 = 1;
pub const NODE_METHOD_ENUM_PARAMS: u8 = 2;

/// Clean-room `SpaPod::Object` type tag for property dictionaries.
pub const SPA_TYPE_OBJECT_PROPS: u32 = 0x0004_0002;

/// Clean-room property keys inside `SpaPod::Object` dictionaries.
pub const PROP_NODE_ID: u32 = 1;
pub const PROP_NODE_NAME: u32 = 2;
pub const PROP_MEDIA_CLASS: u32 = 3;
pub const PROP_AUDIO_RATE: u32 = 4;
pub const PROP_AUDIO_CHANNELS: u32 = 5;
pub const PROP_LATENCY_FRAMES: u32 = 6;
pub const PROP_PORT_DIRECTION: u32 = 7;
pub const PROP_PORT_INDEX: u32 = 8;
pub const PROP_CLIENT_ID: u32 = 9;
pub const PROP_QUANTUM_NS: u32 = 10;

/// Standard PipeWire interface type strings.
pub const IFACE_CORE: &str = "PipeWire:Interface:Core";
pub const IFACE_CLIENT: &str = "PipeWire:Interface:Client";
pub const IFACE_NODE: &str = "PipeWire:Interface:Node";
pub const IFACE_PORT: &str = "PipeWire:Interface:Port";

/// Standard POSIX-shaped negative error codes carried in `Core::Error`.
pub const ERR_EPERM: i32 = -1;
pub const ERR_ENOENT: i32 = -2;
pub const ERR_EINVAL: i32 = -22;
pub const ERR_ENOSPC: i32 = -28;
pub const ERR_EPROTO: i32 = -71;
pub const ERR_ENOTSUP: i32 = -95;

/// Read-only permission bitmask (`PERM_R | PERM_X`).
const GLOBAL_PERM_RX: i32 = 0x100 | 0x040;

#[derive(Clone, Debug)]
struct GlobalEntry {
    global_id: u32,
    kind: ProxyKind,
    iface_type: &'static str,
    version: i32,
    props: Vec<(u32, u32, SpaPod)>,
    node: Option<NodeDesc>,
}

/// Encodes one header + `SpaPod` body into a single wire frame buffer.
pub fn encode_message(id: u32, opcode: u8, seq: u32, pod: &SpaPod) -> Result<Vec<u8>, String> {
    let payload = encode_pod(pod).map_err(|e| format!("pod encode failed: {e:?}"))?;
    let payload_len =
        u32::try_from(payload.len()).map_err(|_| "pod payload length overflow".to_owned())?;
    let hdr = encode_header(PwHeader {
        id,
        opcode,
        size: payload_len,
        seq,
        n_fds: 0,
    })
    .map_err(|e| format!("header encode failed: {e:?}"))?;
    let mut out = Vec::with_capacity(PW_HEADER_BYTES + payload.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&payload);
    Ok(out)
}

fn node_role_strings(kind: NodeKind) -> (&'static str, &'static str) {
    match kind {
        NodeKind::HdaSink => ("hda-sink", "Audio/Sink"),
        NodeKind::HdaSource => ("hda-source", "Audio/Source"),
        NodeKind::Uac2Sink => ("uac2-sink", "Audio/Sink"),
        NodeKind::Uac2Source => ("uac2-source", "Audio/Source"),
        NodeKind::FpgaDsp => ("fpga-dsp", "Audio/Filter"),
        NodeKind::Mixer => ("mixer", "Audio/Filter"),
        NodeKind::Resampler => ("resampler", "Audio/Filter"),
    }
}

fn node_port_directions(kind: NodeKind) -> &'static [&'static str] {
    match kind {
        NodeKind::HdaSource | NodeKind::Uac2Source => &["out"],
        NodeKind::HdaSink | NodeKind::Uac2Sink => &["in"],
        NodeKind::FpgaDsp | NodeKind::Mixer | NodeKind::Resampler => &["in", "out"],
    }
}

fn build_globals(
    client_id: ClientId,
    quantum_ns: u64,
    graph: Option<&CompiledGraph>,
) -> Vec<GlobalEntry> {
    let mut entries = Vec::new();
    entries.push(GlobalEntry {
        global_id: 0,
        kind: ProxyKind::Core,
        iface_type: IFACE_CORE,
        version: PW_CORE_VERSION,
        props: vec![(PROP_QUANTUM_NS, 0, SpaPod::Long(quantum_ns as i64))],
        node: None,
    });
    entries.push(GlobalEntry {
        global_id: 1,
        kind: ProxyKind::Client,
        iface_type: IFACE_CLIENT,
        version: PW_CLIENT_VERSION,
        props: vec![(PROP_CLIENT_ID, 0, SpaPod::Int(client_id.0 as i32))],
        node: None,
    });

    let mut next_id = 2u32;
    if let Some(compiled) = graph {
        for &node in &compiled.topo_order {
            let (role_slug, media_class) = node_role_strings(node.kind);
            let node_name = format!("{role_slug}-{}", node.id);
            let node_global_id = next_id;
            next_id = next_id.saturating_add(1);
            entries.push(GlobalEntry {
                global_id: node_global_id,
                kind: node.kind.proxy_kind(),
                iface_type: IFACE_NODE,
                version: PW_NODE_VERSION,
                props: vec![
                    (PROP_NODE_ID, 0, SpaPod::Int(node.id as i32)),
                    (PROP_NODE_NAME, 0, SpaPod::String(node_name)),
                    (PROP_MEDIA_CLASS, 0, SpaPod::String(media_class.to_owned())),
                    (PROP_AUDIO_RATE, 0, SpaPod::Int(node.sample_rate_hz as i32)),
                    (PROP_AUDIO_CHANNELS, 0, SpaPod::Int(node.channels as i32)),
                    (
                        PROP_LATENCY_FRAMES,
                        0,
                        SpaPod::Int(node.latency_frames as i32),
                    ),
                ],
                node: Some(node),
            });

            let port_count = node.channels.min(MAX_PORTS_PER_NODE);
            for &dir in node_port_directions(node.kind) {
                for ch in 0..port_count {
                    let port_global_id = next_id;
                    next_id = next_id.saturating_add(1);
                    entries.push(GlobalEntry {
                        global_id: port_global_id,
                        kind: ProxyKind::Port,
                        iface_type: IFACE_PORT,
                        version: PW_PORT_VERSION,
                        props: vec![
                            (PROP_NODE_ID, 0, SpaPod::Int(node.id as i32)),
                            (PROP_PORT_DIRECTION, 0, SpaPod::String(dir.to_owned())),
                            (PROP_PORT_INDEX, 0, SpaPod::Int(i32::from(ch))),
                            (PROP_AUDIO_RATE, 0, SpaPod::Int(node.sample_rate_hz as i32)),
                        ],
                        node: None,
                    });
                }
            }
        }
    }
    entries
}

fn core_error_frame(
    obj_id: u32,
    seq: u32,
    code: i32,
    message: &str,
) -> Result<Vec<Vec<u8>>, String> {
    let pod = SpaPod::Struct(vec![
        SpaPod::Int(obj_id as i32),
        SpaPod::Int(seq as i32),
        SpaPod::Int(code),
        SpaPod::String(message.to_owned()),
    ]);
    Ok(vec![encode_message(0, CORE_EVENT_ERROR, seq, &pod)?])
}

/// Per-client `protocol-native` session state tracking proxies, globals, and keepalive.
pub struct ProtocolState {
    client_id: ClientId,
    quantum_ns: u64,
    proxies: ProxyTable,
    hello_version: Option<i32>,
    pending_ping: Option<(i32, i32)>,
    globals_snapshot: Vec<GlobalEntry>,
    bound_nodes: BTreeMap<u32, NodeDesc>,
    server_cookie: i32,
}

impl ProtocolState {
    /// Creates a fresh protocol state starting with only the singleton `Core` proxy (`id = 0`).
    pub fn new(client_id: ClientId, quantum_ns: u64) -> Self {
        Self {
            client_id,
            quantum_ns,
            proxies: ProxyTable::with_core(),
            hello_version: None,
            pending_ping: None,
            globals_snapshot: Vec::new(),
            bound_nodes: BTreeMap::new(),
            server_cookie: client_id.0 as i32,
        }
    }

    /// Dispatches one validated `protocol-native` frame and returns zero or more reply frames.
    pub fn handle_frame(
        &mut self,
        hdr: PwHeader,
        payload: &[u8],
        graph: Option<&CompiledGraph>,
    ) -> Result<Vec<Vec<u8>>, String> {
        let Some(kind) = self.proxies.get(hdr.id) else {
            return core_error_frame(hdr.id, hdr.seq, ERR_ENOENT, "unknown proxy id");
        };

        match kind {
            ProxyKind::Core => self.handle_core(hdr, payload, graph),
            ProxyKind::Registry => self.handle_registry(hdr, payload),
            ProxyKind::Client => self.handle_client(hdr, payload),
            ProxyKind::Node => self.handle_node(hdr, payload, graph),
            _ => core_error_frame(hdr.id, hdr.seq, ERR_ENOTSUP, "unsupported proxy interface"),
        }
    }

    fn handle_core(
        &mut self,
        hdr: PwHeader,
        payload: &[u8],
        graph: Option<&CompiledGraph>,
    ) -> Result<Vec<Vec<u8>>, String> {
        match hdr.opcode {
            CORE_METHOD_HELLO => {
                let Ok(SpaPod::Struct(items)) = decode_pod(payload) else {
                    return core_error_frame(hdr.id, hdr.seq, ERR_EINVAL, "invalid hello pod");
                };
                let [SpaPod::Int(version)] = items.as_slice() else {
                    return core_error_frame(
                        hdr.id,
                        hdr.seq,
                        ERR_EINVAL,
                        "hello expects [version]",
                    );
                };
                if *version <= 0 {
                    return core_error_frame(hdr.id, hdr.seq, ERR_EINVAL, "invalid hello version");
                }
                self.hello_version = Some(*version);
                let info = SpaPod::Struct(vec![
                    SpaPod::Int(0),
                    SpaPod::Int(self.server_cookie),
                    SpaPod::String("elysian".to_owned()),
                    SpaPod::String("elysia".to_owned()),
                    SpaPod::String("0.1.0-alpha.1".to_owned()),
                    SpaPod::String("elysian-pipewire-daemon".to_owned()),
                    SpaPod::Object {
                        object_type: SPA_TYPE_OBJECT_PROPS,
                        object_id: 0,
                        props: vec![
                            (PROP_CLIENT_ID, 0, SpaPod::Int(self.client_id.0 as i32)),
                            (PROP_QUANTUM_NS, 0, SpaPod::Long(self.quantum_ns as i64)),
                        ],
                    },
                ]);
                Ok(vec![encode_message(0, CORE_EVENT_INFO, hdr.seq, &info)?])
            }
            CORE_METHOD_SYNC => {
                let Ok(SpaPod::Struct(items)) = decode_pod(payload) else {
                    return core_error_frame(hdr.id, hdr.seq, ERR_EINVAL, "invalid sync pod");
                };
                let [SpaPod::Int(sync_id), SpaPod::Int(sync_seq)] = items.as_slice() else {
                    return core_error_frame(hdr.id, hdr.seq, ERR_EINVAL, "sync expects [id, seq]");
                };
                let done = SpaPod::Struct(vec![SpaPod::Int(*sync_id), SpaPod::Int(*sync_seq)]);
                Ok(vec![encode_message(0, CORE_EVENT_DONE, hdr.seq, &done)?])
            }
            CORE_METHOD_PING => {
                let Ok(SpaPod::Struct(items)) = decode_pod(payload) else {
                    return core_error_frame(hdr.id, hdr.seq, ERR_EINVAL, "invalid ping pod");
                };
                let [SpaPod::Int(ping_id), SpaPod::Int(ping_seq)] = items.as_slice() else {
                    return core_error_frame(hdr.id, hdr.seq, ERR_EINVAL, "ping expects [id, seq]");
                };
                let ping = SpaPod::Struct(vec![SpaPod::Int(*ping_id), SpaPod::Int(*ping_seq)]);
                self.pending_ping = Some((*ping_id, *ping_seq));
                Ok(vec![encode_message(0, CORE_EVENT_PING, hdr.seq, &ping)?])
            }
            CORE_METHOD_PONG => {
                let Ok(SpaPod::Struct(items)) = decode_pod(payload) else {
                    return core_error_frame(hdr.id, hdr.seq, ERR_EINVAL, "invalid pong pod");
                };
                let [SpaPod::Int(ping_id), SpaPod::Int(ping_seq)] = items.as_slice() else {
                    return core_error_frame(hdr.id, hdr.seq, ERR_EINVAL, "pong expects [id, seq]");
                };
                if let Some(expected) = self.pending_ping
                    && expected != (*ping_id, *ping_seq)
                {
                    return core_error_frame(
                        hdr.id,
                        hdr.seq,
                        ERR_EINVAL,
                        "pong does not match pending ping",
                    );
                }
                self.pending_ping = None;
                Ok(Vec::new())
            }
            CORE_METHOD_ERROR => {
                let Ok(SpaPod::Struct(items)) = decode_pod(payload) else {
                    return core_error_frame(hdr.id, hdr.seq, ERR_EINVAL, "invalid error pod");
                };
                if !matches!(
                    items.as_slice(),
                    [
                        SpaPod::Int(_),
                        SpaPod::Int(_),
                        SpaPod::Int(_),
                        SpaPod::String(_)
                    ]
                ) {
                    return core_error_frame(
                        hdr.id,
                        hdr.seq,
                        ERR_EINVAL,
                        "error expects [id, seq, res, message]",
                    );
                }
                Ok(Vec::new())
            }
            CORE_METHOD_GET_REGISTRY => {
                if self.hello_version.is_none() {
                    return core_error_frame(
                        hdr.id,
                        hdr.seq,
                        ERR_EPROTO,
                        "hello required before get_registry",
                    );
                }
                let Ok(SpaPod::Struct(items)) = decode_pod(payload) else {
                    return core_error_frame(
                        hdr.id,
                        hdr.seq,
                        ERR_EINVAL,
                        "invalid get_registry pod",
                    );
                };
                let [SpaPod::Int(version), SpaPod::Int(new_id)] = items.as_slice() else {
                    return core_error_frame(
                        hdr.id,
                        hdr.seq,
                        ERR_EINVAL,
                        "get_registry expects [version, new_id]",
                    );
                };
                if *version <= 0 || *new_id <= 0 {
                    return core_error_frame(
                        hdr.id,
                        hdr.seq,
                        ERR_EINVAL,
                        "invalid registry version or proxy id",
                    );
                }
                let reg_id = *new_id as u32;
                if self.proxies.insert(reg_id, ProxyKind::Registry).is_err() {
                    return core_error_frame(
                        hdr.id,
                        hdr.seq,
                        ERR_ENOSPC,
                        "registry proxy id rejected",
                    );
                }
                self.globals_snapshot = build_globals(self.client_id, self.quantum_ns, graph);
                let mut replies = Vec::with_capacity(self.globals_snapshot.len());
                for entry in &self.globals_snapshot {
                    let pod = SpaPod::Struct(vec![
                        SpaPod::Int(entry.global_id as i32),
                        SpaPod::Int(GLOBAL_PERM_RX),
                        SpaPod::String(entry.iface_type.to_owned()),
                        SpaPod::Int(entry.version),
                        SpaPod::Object {
                            object_type: SPA_TYPE_OBJECT_PROPS,
                            object_id: 0,
                            props: entry.props.clone(),
                        },
                    ]);
                    replies.push(encode_message(
                        reg_id,
                        REGISTRY_EVENT_GLOBAL,
                        hdr.seq,
                        &pod,
                    )?);
                }
                Ok(replies)
            }
            CORE_METHOD_DESTROY => {
                let Ok(SpaPod::Struct(items)) = decode_pod(payload) else {
                    return core_error_frame(hdr.id, hdr.seq, ERR_EINVAL, "invalid destroy pod");
                };
                let [SpaPod::Int(target_id)] = items.as_slice() else {
                    return core_error_frame(hdr.id, hdr.seq, ERR_EINVAL, "destroy expects [id]");
                };
                if *target_id <= 0 {
                    return core_error_frame(hdr.id, hdr.seq, ERR_EINVAL, "invalid destroy id");
                }
                let tid = *target_id as u32;
                if self.proxies.remove(tid).is_err() {
                    return core_error_frame(hdr.id, hdr.seq, ERR_ENOENT, "unknown proxy id");
                }
                self.bound_nodes.remove(&tid);
                let removed = SpaPod::Struct(vec![SpaPod::Int(*target_id)]);
                Ok(vec![encode_message(
                    0,
                    CORE_EVENT_REMOVE_ID,
                    hdr.seq,
                    &removed,
                )?])
            }
            _ => core_error_frame(hdr.id, hdr.seq, ERR_ENOTSUP, "unsupported core opcode"),
        }
    }

    fn handle_registry(&mut self, hdr: PwHeader, payload: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        match hdr.opcode {
            REGISTRY_METHOD_BIND => {
                let Ok(SpaPod::Struct(items)) = decode_pod(payload) else {
                    return core_error_frame(hdr.id, hdr.seq, ERR_EINVAL, "invalid bind pod");
                };
                let [
                    SpaPod::Int(global_id),
                    SpaPod::String(iface_type),
                    SpaPod::Int(version),
                    SpaPod::Int(new_id),
                ] = items.as_slice()
                else {
                    return core_error_frame(
                        hdr.id,
                        hdr.seq,
                        ERR_EINVAL,
                        "bind expects [global_id, type, version, new_id]",
                    );
                };
                if *global_id < 0 || *version <= 0 || *new_id <= 0 {
                    return core_error_frame(hdr.id, hdr.seq, ERR_EINVAL, "invalid bind arguments");
                }
                let gid = *global_id as u32;
                let Some(entry) = self
                    .globals_snapshot
                    .iter()
                    .find(|e| e.global_id == gid)
                    .cloned()
                else {
                    return core_error_frame(hdr.id, hdr.seq, ERR_ENOENT, "unknown global id");
                };
                if entry.iface_type != iface_type.as_str() {
                    return core_error_frame(
                        hdr.id,
                        hdr.seq,
                        ERR_EINVAL,
                        "interface type mismatch",
                    );
                }
                let pid = *new_id as u32;
                if self.proxies.insert(pid, entry.kind).is_err() {
                    return core_error_frame(hdr.id, hdr.seq, ERR_ENOSPC, "proxy id rejected");
                }
                if let Some(node) = entry.node {
                    self.bound_nodes.insert(pid, node);
                }
                Ok(Vec::new())
            }
            REGISTRY_METHOD_DESTROY => {
                core_error_frame(hdr.id, hdr.seq, ERR_EPERM, "globals are read-only")
            }
            _ => core_error_frame(hdr.id, hdr.seq, ERR_ENOTSUP, "unsupported registry opcode"),
        }
    }

    fn handle_client(&mut self, hdr: PwHeader, payload: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        match hdr.opcode {
            CLIENT_METHOD_UPDATE_PROPERTIES => {
                let Ok(SpaPod::Object { props, .. }) = decode_pod(payload) else {
                    return core_error_frame(
                        hdr.id,
                        hdr.seq,
                        ERR_EINVAL,
                        "invalid client properties pod",
                    );
                };
                let info = SpaPod::Struct(vec![
                    SpaPod::Int(self.client_id.0 as i32),
                    SpaPod::Object {
                        object_type: SPA_TYPE_OBJECT_PROPS,
                        object_id: 0,
                        props,
                    },
                ]);
                Ok(vec![encode_message(
                    hdr.id,
                    CLIENT_EVENT_INFO,
                    hdr.seq,
                    &info,
                )?])
            }
            _ => core_error_frame(hdr.id, hdr.seq, ERR_ENOTSUP, "unsupported client opcode"),
        }
    }

    fn handle_node(
        &mut self,
        hdr: PwHeader,
        payload: &[u8],
        graph: Option<&CompiledGraph>,
    ) -> Result<Vec<Vec<u8>>, String> {
        match hdr.opcode {
            NODE_METHOD_SUBSCRIBE_PARAMS | NODE_METHOD_ENUM_PARAMS => {
                if !payload.is_empty() && decode_pod(payload).is_err() {
                    return core_error_frame(hdr.id, hdr.seq, ERR_EINVAL, "invalid node param pod");
                }
                let Some(cached) = self.bound_nodes.get(&hdr.id).copied() else {
                    return core_error_frame(hdr.id, hdr.seq, ERR_ENOENT, "unbound node proxy");
                };
                let node = graph
                    .and_then(|g| g.topo_order.iter().find(|n| n.id == cached.id).copied())
                    .unwrap_or(cached);
                let (role_slug, media_class) = node_role_strings(node.kind);
                let info = SpaPod::Struct(vec![
                    SpaPod::Int(node.id as i32),
                    SpaPod::String(format!("{role_slug}-{}", node.id)),
                    SpaPod::String(media_class.to_owned()),
                    SpaPod::Int(node.sample_rate_hz as i32),
                    SpaPod::Int(node.channels as i32),
                    SpaPod::Int(node.latency_frames as i32),
                ]);
                Ok(vec![encode_message(
                    hdr.id,
                    NODE_EVENT_INFO,
                    hdr.seq,
                    &info,
                )?])
            }
            _ => core_error_frame(hdr.id, hdr.seq, ERR_ENOTSUP, "unsupported node opcode"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elysian_pipewire_proto::header::decode_header;

    #[test]
    fn hello_ping_and_pong_track_protocol_state() {
        let mut proto = ProtocolState::new(ClientId(7), 1_000_000);
        assert!(proto.hello_version.is_none());
        assert_eq!(proto.pending_ping, None);

        let hello_body = encode_pod(&SpaPod::Struct(vec![SpaPod::Int(4)])).expect("hello pod");
        let replies = proto
            .handle_frame(
                PwHeader {
                    id: 0,
                    opcode: CORE_METHOD_HELLO,
                    size: hello_body.len() as u32,
                    seq: 1,
                    n_fds: 0,
                },
                &hello_body,
                None,
            )
            .expect("hello ok");
        assert_eq!(replies.len(), 1);
        assert_eq!(
            decode_header(&replies[0]).expect("hdr").opcode,
            CORE_EVENT_INFO
        );
        assert_eq!(proto.hello_version, Some(4));

        let ping_body =
            encode_pod(&SpaPod::Struct(vec![SpaPod::Int(11), SpaPod::Int(22)])).expect("ping pod");
        let ping_replies = proto
            .handle_frame(
                PwHeader {
                    id: 0,
                    opcode: CORE_METHOD_PING,
                    size: ping_body.len() as u32,
                    seq: 2,
                    n_fds: 0,
                },
                &ping_body,
                None,
            )
            .expect("ping ok");
        assert_eq!(ping_replies.len(), 1);
        assert_eq!(
            decode_header(&ping_replies[0]).expect("hdr").opcode,
            CORE_EVENT_PING
        );
        assert_eq!(proto.pending_ping, Some((11, 22)));

        let bad_pong = encode_pod(&SpaPod::Struct(vec![SpaPod::Int(11), SpaPod::Int(99)]))
            .expect("bad pong pod");
        let bad_replies = proto
            .handle_frame(
                PwHeader {
                    id: 0,
                    opcode: CORE_METHOD_PONG,
                    size: bad_pong.len() as u32,
                    seq: 3,
                    n_fds: 0,
                },
                &bad_pong,
                None,
            )
            .expect("bad pong returns core error");
        assert_eq!(bad_replies.len(), 1);
        assert_eq!(
            decode_header(&bad_replies[0]).expect("hdr").opcode,
            CORE_EVENT_ERROR
        );
        assert_eq!(proto.pending_ping, Some((11, 22)));

        let pong_replies = proto
            .handle_frame(
                PwHeader {
                    id: 0,
                    opcode: CORE_METHOD_PONG,
                    size: ping_body.len() as u32,
                    seq: 4,
                    n_fds: 0,
                },
                &ping_body,
                None,
            )
            .expect("pong ok");
        assert!(pong_replies.is_empty());
        assert_eq!(proto.pending_ping, None);
    }
}
