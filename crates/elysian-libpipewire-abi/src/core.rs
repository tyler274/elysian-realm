//! Pure-safe core for `elysian-libpipewire-abi` (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    ffi::CString,
    mem::{align_of, offset_of, size_of},
    sync::Mutex,
};

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

use elysian_pipewire_graph::graph::{MAX_GRAPH_NODES, NodeKind};
use elysian_pipewire_proto::pod::{SpaPod, decode_pod};
use elysian_pipewire_proto::proxy::{MAX_PROXIES, ProxyKind};
use elysian_rt_audio::MAX_CHANNELS;

/// Target shared library SONAME matching Linux PipeWire 0.3 ABI.
pub const LIBPIPEWIRE_SONAME: &str = "libpipewire-0.3.so.0";
/// Target SPA interface ABI version (`libspa-0.2`).
pub const LIBSPA_ABI_VERSION: u32 = 2;
/// Maximum live opaque handles per category in the safe handle table.
pub const MAX_ABI_HANDLES: usize = 1024;
/// Maximum property entries stored in a single `PwProperties` object.
pub const ABI_PROP_MAX_ENTRIES: usize = 128;
/// Maximum UTF-8 byte length for a property key, value, or C-string input.
pub const ABI_PROP_MAX_BYTES: usize = 4_096;
/// Bit flag indicating `pw_init` has completed.
pub const ABI_INIT_BIT: u64 = 1 << 0;
/// Absorbing bit flag indicating an unrecoverable ABI fault.
pub const ABI_FAULT_BIT: u64 = 1 << 1;
/// Monotonic epoch step stored in upper 62 bits of [`AtomicAbiLatch`].
pub const ABI_EPOCH_STEP: u64 = 1 << 2;
/// `SPA_DIRECTION_INPUT` direction code.
pub const PW_DIRECTION_INPUT: u32 = 0;
/// `SPA_DIRECTION_OUTPUT` direction code.
pub const PW_DIRECTION_OUTPUT: u32 = 1;
/// `PW_STREAM_FLAG_AUTOCONNECT` stream connect flag.
pub const PW_STREAM_FLAG_AUTOCONNECT: u32 = 1 << 0;
/// `SPA_TYPE_OBJECT_Format` pod object type ID.
pub const SPA_TYPE_OBJECT_FORMAT: u32 = 0x4_0003;
/// `SPA_PARAM_EnumFormat` parameter ID.
pub const SPA_PARAM_ENUM_FORMAT: u32 = 3;
/// `SPA_PARAM_Format` parameter ID.
pub const SPA_PARAM_FORMAT: u32 = 4;
/// `SPA_FORMAT_mediaType` property key.
pub const SPA_FORMAT_MEDIA_TYPE: u32 = 1;
/// `SPA_FORMAT_AUDIO_rate` property key.
pub const SPA_FORMAT_AUDIO_RATE: u32 = 0x1_0002;
/// `SPA_FORMAT_AUDIO_channels` property key.
pub const SPA_FORMAT_AUDIO_CHANNELS: u32 = 0x1_0003;
/// `SPA_MEDIA_TYPE_audio` media class ID.
pub const SPA_MEDIA_TYPE_AUDIO: u32 = 1;
/// `SPA_MEDIA_TYPE_video` media class ID.
pub const SPA_MEDIA_TYPE_VIDEO: u32 = 2;
/// Maximum parameter POD pointers accepted in `pw_stream_connect`.
pub const MAX_STREAM_PARAMS: usize = 64;
/// Maximum zero-copy ring buffer slots per stream.
pub const MAX_STREAM_BUFFERS: usize = 32;
/// Maximum negotiated sample rate in Hertz.
pub const MAX_SAMPLE_RATE_HZ: u32 = 384_000;
/// Maximum attached listener hooks per handle.
pub const MAX_STREAM_LISTENERS: usize = 16;
/// Maximum nested `pw_thread_loop_lock` depth.
pub const MAX_THREAD_LOCK_DEPTH: u32 = 64;
/// Minimum zero-copy `mmap` ring size in bytes (one 4 KiB page).
pub const PW_MIN_MMAP_BYTES: usize = 4_096;
/// Maximum zero-copy `mmap` ring size in bytes (64 MiB).
pub const PW_MAX_MMAP_BYTES: usize = 64 * 1024 * 1024;

/// `#[repr(C)]` mirror of `struct spa_interface` (`libspa-0.2`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaInterface {
    /// Interface type URI pointer (opaque).
    pub iface_type: usize,
    /// ABI version (expected `LIBSPA_ABI_VERSION`).
    pub version: u32,
    /// Reserved alignment padding.
    pub reserved: u32,
    /// Callback vtable pointer (opaque).
    pub cb_funcs: usize,
    /// Callback user-data pointer (opaque).
    pub cb_data: usize,
}

/// `#[repr(C)]` mirror of `struct spa_pod` header (`libspa-0.2`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaPodHeader {
    /// Payload size in bytes excluding this 8-byte header.
    pub size: u32,
    /// `SPA_TYPE_*` identifier.
    pub pod_type: u32,
}

/// `#[repr(C)]` mirror of `struct spa_hook` (`libspa-0.2`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaHook {
    /// Intrusive list `next` link pointer.
    pub link_next: usize,
    /// Intrusive list `prev` link pointer.
    pub link_prev: usize,
    /// Callback vtable pointer.
    pub cb_funcs: usize,
    /// Callback data pointer.
    pub cb_data: usize,
    /// Optional removal callback pointer.
    pub removed: usize,
    /// Private state pointer.
    pub priv_data: usize,
}

/// `#[repr(C)]` mirror of `struct spa_fraction` (`libspa-0.2`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaFraction {
    /// Numerator.
    pub num: u32,
    /// Denominator.
    pub denom: u32,
}

/// `#[repr(C)]` mirror of `struct spa_rectangle` (`libspa-0.2`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaRectangle {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
}

/// `#[repr(C)]` mirror of `struct spa_chunk` (`libspa-0.2`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaChunk {
    /// Start offset within the backing `spa_data` span.
    pub offset: u32,
    /// Valid byte count starting at `offset`.
    pub size: u32,
    /// Stride in bytes (must be non-negative).
    pub stride: i32,
    /// Optional chunk flags (`SPA_CHUNK_FLAG_*`).
    pub flags: i32,
}

/// `#[repr(C)]` mirror of `struct spa_data` (`libspa-0.2`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaData {
    /// Data type discriminant (`SPA_DATA_*`).
    pub data_type: u32,
    /// Data flags (`SPA_DATA_FLAG_*`).
    pub flags: u32,
    /// Backing descriptor (`memfd` or `dmabuf`) or `-1`.
    pub fd: i64,
    /// Offset within the mapped descriptor.
    pub mapoffset: u32,
    /// Maximum mapped capacity in bytes.
    pub maxsize: u32,
    /// Mapped data pointer (opaque).
    pub data: usize,
    /// Pointer to associated [`SpaChunk`] (opaque).
    pub chunk: usize,
}

/// `#[repr(C)]` mirror of `struct spa_buffer` (`libspa-0.2`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaBuffer {
    /// Number of metadata blocks.
    pub n_metas: u32,
    /// Number of data planes/blocks.
    pub n_datas: u32,
    /// Pointer to `spa_meta` array (opaque).
    pub metas: usize,
    /// Pointer to `spa_data` array (opaque).
    pub datas: usize,
}

/// `#[repr(C)]` mirror of `struct pw_buffer` (`libpipewire-0.3`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PwBuffer {
    /// Pointer to associated [`SpaBuffer`] (opaque).
    pub buffer: usize,
    /// Caller user-data pointer (opaque).
    pub user_data: usize,
    /// Buffer capacity/size hint.
    pub size: u64,
    /// Requested sample/frame count.
    pub requested: u64,
}

// Compile-time 64-bit C-ABI layout invariants for libspa-0.2 / libpipewire-0.3 structs.
const _: () = {
    assert!(size_of::<SpaPodHeader>() == 8);
    assert!(align_of::<SpaPodHeader>() == 4);
    assert!(offset_of!(SpaPodHeader, size) == 0);
    assert!(offset_of!(SpaPodHeader, pod_type) == 4);

    assert!(size_of::<SpaFraction>() == 8);
    assert!(align_of::<SpaFraction>() == 4);
    assert!(offset_of!(SpaFraction, denom) == 4);

    assert!(size_of::<SpaRectangle>() == 8);
    assert!(align_of::<SpaRectangle>() == 4);
    assert!(offset_of!(SpaRectangle, height) == 4);

    assert!(size_of::<SpaChunk>() == 16);
    assert!(align_of::<SpaChunk>() == 4);
    assert!(offset_of!(SpaChunk, size) == 4);
    assert!(offset_of!(SpaChunk, stride) == 8);
    assert!(offset_of!(SpaChunk, flags) == 12);

    assert!(size_of::<SpaData>() == 16 + 8 + 2 * size_of::<usize>());
    assert!(offset_of!(SpaData, fd) == 8);
    assert!(offset_of!(SpaData, mapoffset) == 16);
    assert!(offset_of!(SpaData, maxsize) == 20);
    assert!(offset_of!(SpaData, data) == 24);
    assert!(offset_of!(SpaData, chunk) == 24 + size_of::<usize>());

    assert!(size_of::<SpaBuffer>() == 8 + 2 * size_of::<usize>());
    assert!(offset_of!(SpaBuffer, n_datas) == 4);
    assert!(offset_of!(SpaBuffer, metas) == 8);
    assert!(offset_of!(SpaBuffer, datas) == 8 + size_of::<usize>());

    assert!(size_of::<PwBuffer>() == 2 * size_of::<usize>() + 16);
    assert!(offset_of!(PwBuffer, user_data) == size_of::<usize>());
    assert!(offset_of!(PwBuffer, size) == 2 * size_of::<usize>());
    assert!(offset_of!(PwBuffer, requested) == 2 * size_of::<usize>() + 8);

    assert!(size_of::<SpaInterface>() == 4 * size_of::<usize>());
    assert!(offset_of!(SpaInterface, version) == size_of::<usize>());

    assert!(size_of::<SpaHook>() == 6 * size_of::<usize>());
    assert!(offset_of!(SpaHook, link_next) == 0);
    assert!(offset_of!(SpaHook, link_prev) == size_of::<usize>());
    assert!(offset_of!(SpaHook, priv_data) == 5 * size_of::<usize>());
};

/// `#[repr(i32)]` lifecycle state mirroring `enum pw_stream_state`.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PwStreamState {
    /// Stream encountered an error.
    Error = -1,
    /// Newly created or disconnected stream.
    Unconnected = 0,
    /// Connection negotiation in progress.
    Connecting = 1,
    /// Connected and negotiated, paused.
    Paused = 2,
    /// Actively streaming audio/video buffers.
    Streaming = 3,
}

/// Slot state for the bounded zero-copy stream ring state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingSlotState {
    /// Available to dequeue.
    Free,
    /// Checked out by client callback.
    Dequeued,
    /// Submitted back to the graph for playback/capture.
    Queued,
}

/// Validated format summary extracted from a SPA-Pod format negotiation object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegotiatedFormat {
    /// Media type (`SPA_MEDIA_TYPE_AUDIO` or `SPA_MEDIA_TYPE_VIDEO`).
    pub media_type: u32,
    /// Audio sample rate in Hz (or `0` for video).
    pub sample_rate: u32,
    /// Audio channel count (or `0` for video).
    pub channels: u32,
}

/// Error returned by safe `libpipewire-0.3` ABI core operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PwAbiError {
    /// Caller passed a null or unknown opaque handle.
    InvalidHandle,
    /// Handle table reached `MAX_ABI_HANDLES`.
    TableFull,
    /// Property key or value exceeded `ABI_PROP_MAX_BYTES` or entry cap.
    PropertyLimit,
    /// Input contained invalid UTF-8 or interior NUL bytes.
    InvalidString,
    /// Parameter direction, format POD, or listener limit was invalid.
    InvalidParam,
    /// Operation is illegal in the handle's current lifecycle state.
    InvalidState,
    /// Zero-copy `mmap` ring or `spa_data`/`spa_chunk` span was out of bounds.
    BufferOutOfBounds,
    /// Stream ring has no free/queued slots available.
    RingEmpty,
    /// Stream ring or listener slot limit reached.
    RingFull,
    /// Runtime latch is faulted.
    Faulted,
}

/// Validates a zero-copy `mmap` ring geometry with checked arithmetic.
pub const fn validate_ring_spec(
    total_bytes: usize,
    slot_count: usize,
    slot_bytes: usize,
) -> Result<(), PwAbiError> {
    if slot_count == 0
        || slot_count > MAX_STREAM_BUFFERS
        || slot_bytes == 0
        || total_bytes == 0
        || total_bytes > PW_MAX_MMAP_BYTES
    {
        return Err(PwAbiError::BufferOutOfBounds);
    }
    let Some(needed) = slot_count.checked_mul(slot_bytes) else {
        return Err(PwAbiError::BufferOutOfBounds);
    };
    if needed > total_bytes {
        return Err(PwAbiError::BufferOutOfBounds);
    }
    Ok(())
}

/// Validates a `spa_data` mapping and its associated `spa_chunk` span.
pub const fn validate_spa_data_span(
    map_len: usize,
    mapoffset: u32,
    maxsize: u32,
    chunk: &SpaChunk,
) -> Result<(), PwAbiError> {
    if map_len > PW_MAX_MMAP_BYTES || chunk.stride < 0 {
        return Err(PwAbiError::BufferOutOfBounds);
    }
    let Some(map_end) = (mapoffset as usize).checked_add(maxsize as usize) else {
        return Err(PwAbiError::BufferOutOfBounds);
    };
    if map_end > map_len {
        return Err(PwAbiError::BufferOutOfBounds);
    }
    let Some(chunk_end) = (chunk.offset as usize).checked_add(chunk.size as usize) else {
        return Err(PwAbiError::BufferOutOfBounds);
    };
    if chunk_end > (maxsize as usize) {
        return Err(PwAbiError::BufferOutOfBounds);
    }
    Ok(())
}

/// Decodes and validates a bounded SPA-Pod format negotiation object.
pub fn validate_format_pod(bytes: &[u8]) -> Result<NegotiatedFormat, PwAbiError> {
    let pod = decode_pod(bytes).map_err(|_| PwAbiError::InvalidParam)?;
    let SpaPod::Object {
        object_type,
        object_id,
        props,
    } = pod
    else {
        return Err(PwAbiError::InvalidParam);
    };
    if object_type != SPA_TYPE_OBJECT_FORMAT
        || (object_id != SPA_PARAM_ENUM_FORMAT && object_id != SPA_PARAM_FORMAT)
    {
        return Err(PwAbiError::InvalidParam);
    }

    let mut media_type: Option<u32> = None;
    let mut sample_rate: u32 = 0;
    let mut channels: u32 = 0;
    for (key, _flags, val) in props {
        match (key, val) {
            (SPA_FORMAT_MEDIA_TYPE, SpaPod::Id(mt)) => media_type = Some(mt),
            (SPA_FORMAT_AUDIO_RATE, SpaPod::Int(r))
                if r > 0 && (r as u32) <= MAX_SAMPLE_RATE_HZ =>
            {
                sample_rate = r as u32;
            }
            (SPA_FORMAT_AUDIO_RATE, _) => return Err(PwAbiError::InvalidParam),
            (SPA_FORMAT_AUDIO_CHANNELS, SpaPod::Int(c))
                if c > 0 && (c as usize) <= usize::from(MAX_CHANNELS) =>
            {
                channels = c as u32;
            }
            (SPA_FORMAT_AUDIO_CHANNELS, _) => return Err(PwAbiError::InvalidParam),
            _ => {}
        }
    }

    let mt = media_type.ok_or(PwAbiError::InvalidParam)?;
    if mt == SPA_MEDIA_TYPE_AUDIO {
        if sample_rate == 0 || channels == 0 {
            return Err(PwAbiError::InvalidParam);
        }
    } else if mt != SPA_MEDIA_TYPE_VIDEO {
        return Err(PwAbiError::InvalidParam);
    }
    Ok(NegotiatedFormat {
        media_type: mt,
        sample_rate,
        channels,
    })
}

/// Safe UTF-8 key/value property dictionary mirroring `pw_properties`.
#[derive(Debug, Default)]
pub struct PwProperties {
    entries: BTreeMap<String, CString>,
}

impl PwProperties {
    /// Creates an empty property dictionary.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Inserts or replaces a bounded property entry.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), PwAbiError> {
        if key.is_empty() || key.len() > ABI_PROP_MAX_BYTES || value.len() > ABI_PROP_MAX_BYTES {
            return Err(PwAbiError::PropertyLimit);
        }
        if !self.entries.contains_key(key) && self.entries.len() >= ABI_PROP_MAX_ENTRIES {
            return Err(PwAbiError::PropertyLimit);
        }
        let cval = CString::new(value).map_err(|_| PwAbiError::InvalidString)?;
        self.entries.insert(String::from(key), cval);
        Ok(())
    }

    /// Looks up a property value by key.
    pub fn get(&self, key: &str) -> Option<&CString> {
        self.entries.get(key)
    }

    /// Removes a property key if present.
    pub fn remove(&mut self, key: &str) -> bool {
        self.entries.remove(key).is_some()
    }

    /// Number of stored properties.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Category tag for opaque ABI handles managed by [`PwAbiRuntime`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleKind {
    /// `pw_main_loop` handle.
    MainLoop,
    /// `pw_thread_loop` handle.
    ThreadLoop,
    /// `pw_context` handle.
    Context,
    /// `pw_core` handle.
    Core,
    /// `pw_stream` handle.
    Stream,
    /// `pw_filter` handle.
    Filter,
    /// `pw_properties` handle.
    Properties,
    /// `pw_registry` handle.
    Registry,
    /// Bound `pw_proxy` handle returned by `pw_registry_bind`.
    Proxy,
}

/// Internal lifecycle state tracked for a live opaque handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleEntry {
    /// Handle category.
    pub kind: HandleKind,
    /// Whether the loop/stream/filter is currently running or connected.
    pub active: bool,
    /// Associated PipeWire proxy kind when applicable.
    pub proxy_kind: Option<ProxyKind>,
    /// Associated graph node kind when applicable.
    pub node_kind: Option<NodeKind>,
    /// Owning `pw_core` handle ID when applicable.
    pub parent_core: Option<usize>,
    /// Stream lifecycle state (for `HandleKind::Stream`).
    pub stream_state: PwStreamState,
    /// Stream direction (`PW_DIRECTION_INPUT`/`OUTPUT`).
    pub direction: Option<u32>,
    /// Last negotiated SPA format on this stream.
    pub format: Option<NegotiatedFormat>,
    /// Balanced lock depth (for `HandleKind::ThreadLoop`).
    pub lock_depth: u32,
    /// Number of attached listener hooks.
    pub listener_count: usize,
    /// Last monotonic sync sequence number (for `HandleKind::Core`).
    pub sync_seq: u32,
    /// Configured zero-copy ring slot count (for `HandleKind::Stream`).
    pub ring_slot_count: usize,
    /// Per-slot ring state machine (for `HandleKind::Stream`).
    pub ring_slots: [RingSlotState; MAX_STREAM_BUFFERS],
}

/// Thread-safe pure-Rust runtime backing the `libpipewire-0.3.so.0` C-ABI.
pub struct PwAbiRuntime {
    next_id: usize,
    handles: BTreeMap<usize, HandleEntry>,
    props: BTreeMap<usize, PwProperties>,
}

impl Default for PwAbiRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl PwAbiRuntime {
    /// Creates an empty ABI handle table starting IDs at `1` (never `0`/NULL).
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            handles: BTreeMap::new(),
            props: BTreeMap::new(),
        }
    }

    /// Allocates a bounded opaque handle.
    pub fn alloc(&mut self, kind: HandleKind) -> Result<usize, PwAbiError> {
        self.alloc_with_parent(kind, None)
    }

    /// Allocates a bounded opaque handle associated with an optional live `pw_core`.
    pub fn alloc_with_parent(
        &mut self,
        kind: HandleKind,
        parent_core: Option<usize>,
    ) -> Result<usize, PwAbiError> {
        if let Some(core_id) = parent_core {
            self.validate_handle(core_id, HandleKind::Core)?;
        }
        if self.handles.len() >= MAX_ABI_HANDLES {
            return Err(PwAbiError::TableFull);
        }
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(PwAbiError::TableFull)?;
        let (proxy_kind, node_kind) = match kind {
            HandleKind::Core => (Some(ProxyKind::Core), None),
            HandleKind::Registry => (Some(ProxyKind::Registry), None),
            HandleKind::Stream => (Some(ProxyKind::Node), Some(NodeKind::Mixer)),
            HandleKind::Filter => (Some(ProxyKind::Node), Some(NodeKind::FpgaDsp)),
            HandleKind::Proxy => (Some(ProxyKind::Node), None),
            _ => (None, None),
        };
        let _ = (MAX_GRAPH_NODES, MAX_PROXIES, MAX_CHANNELS);
        self.handles.insert(
            id,
            HandleEntry {
                kind,
                active: false,
                proxy_kind,
                node_kind,
                parent_core,
                stream_state: PwStreamState::Unconnected,
                direction: None,
                format: None,
                lock_depth: 0,
                listener_count: 0,
                sync_seq: 0,
                ring_slot_count: 0,
                ring_slots: [RingSlotState::Free; MAX_STREAM_BUFFERS],
            },
        );
        if kind == HandleKind::Properties {
            self.props.insert(id, PwProperties::new());
        }
        Ok(id)
    }

    /// Validates that `id` is live and matches `expected`.
    pub fn validate_handle(&self, id: usize, expected: HandleKind) -> Result<(), PwAbiError> {
        let entry = self.handles.get(&id).ok_or(PwAbiError::InvalidHandle)?;
        if entry.kind != expected {
            return Err(PwAbiError::InvalidHandle);
        }
        Ok(())
    }

    /// Marks an existing handle active/connected if its kind matches.
    pub fn set_active(
        &mut self,
        id: usize,
        expected: HandleKind,
        active: bool,
    ) -> Result<(), PwAbiError> {
        let entry = self.handles.get_mut(&id).ok_or(PwAbiError::InvalidHandle)?;
        if entry.kind != expected {
            return Err(PwAbiError::InvalidHandle);
        }
        entry.active = active;
        if expected == HandleKind::Stream {
            entry.stream_state = if active {
                PwStreamState::Streaming
            } else {
                PwStreamState::Unconnected
            };
        }
        Ok(())
    }

    /// Connects a `pw_stream` with validated direction, optional format, and lifecycle transition.
    pub fn connect_stream(
        &mut self,
        id: usize,
        direction: u32,
        flags: u32,
        format: Option<NegotiatedFormat>,
    ) -> Result<PwStreamState, PwAbiError> {
        if direction != PW_DIRECTION_INPUT && direction != PW_DIRECTION_OUTPUT {
            return Err(PwAbiError::InvalidParam);
        }
        let entry = self.handles.get_mut(&id).ok_or(PwAbiError::InvalidHandle)?;
        if entry.kind != HandleKind::Stream {
            return Err(PwAbiError::InvalidHandle);
        }
        entry.direction = Some(direction);
        entry.format = format;
        entry.active = true;
        entry.stream_state = if (flags & PW_STREAM_FLAG_AUTOCONNECT) != 0 {
            PwStreamState::Streaming
        } else {
            PwStreamState::Paused
        };
        Ok(entry.stream_state)
    }

    /// Returns the current lifecycle state of a `pw_stream`.
    pub fn stream_state(&self, id: usize) -> Result<PwStreamState, PwAbiError> {
        let entry = self.handles.get(&id).ok_or(PwAbiError::InvalidHandle)?;
        if entry.kind != HandleKind::Stream {
            return Err(PwAbiError::InvalidHandle);
        }
        Ok(entry.stream_state)
    }

    /// Registers a bounded listener hook count on a live handle.
    pub fn add_listener(&mut self, id: usize, expected: HandleKind) -> Result<usize, PwAbiError> {
        let entry = self.handles.get_mut(&id).ok_or(PwAbiError::InvalidHandle)?;
        if entry.kind != expected {
            return Err(PwAbiError::InvalidHandle);
        }
        if entry.listener_count >= MAX_STREAM_LISTENERS {
            return Err(PwAbiError::RingFull);
        }
        entry.listener_count += 1;
        Ok(entry.listener_count)
    }

    /// Records a balanced `pw_thread_loop_lock` increment.
    pub fn thread_loop_lock(&mut self, id: usize) -> Result<u32, PwAbiError> {
        let entry = self.handles.get_mut(&id).ok_or(PwAbiError::InvalidHandle)?;
        if entry.kind != HandleKind::ThreadLoop {
            return Err(PwAbiError::InvalidHandle);
        }
        if entry.lock_depth >= MAX_THREAD_LOCK_DEPTH {
            return Err(PwAbiError::InvalidState);
        }
        entry.lock_depth += 1;
        Ok(entry.lock_depth)
    }

    /// Records a balanced `pw_thread_loop_unlock` decrement.
    pub fn thread_loop_unlock(&mut self, id: usize) -> Result<u32, PwAbiError> {
        let entry = self.handles.get_mut(&id).ok_or(PwAbiError::InvalidHandle)?;
        if entry.kind != HandleKind::ThreadLoop {
            return Err(PwAbiError::InvalidHandle);
        }
        if entry.lock_depth == 0 {
            return Err(PwAbiError::InvalidState);
        }
        entry.lock_depth -= 1;
        Ok(entry.lock_depth)
    }

    /// Advances the sync sequence counter on a `pw_core` handle.
    pub fn core_sync(&mut self, id: usize, seq: i32) -> Result<u32, PwAbiError> {
        let entry = self.handles.get_mut(&id).ok_or(PwAbiError::InvalidHandle)?;
        if entry.kind != HandleKind::Core {
            return Err(PwAbiError::InvalidHandle);
        }
        let next = if seq >= 0 {
            (seq as u32).max(entry.sync_seq.wrapping_add(1))
        } else {
            entry.sync_seq.wrapping_add(1)
        };
        entry.sync_seq = next;
        Ok(next)
    }

    /// Configures a bounded zero-copy ring buffer pool on a `pw_stream`.
    pub fn configure_stream_ring(
        &mut self,
        id: usize,
        total_bytes: usize,
        slot_count: usize,
        slot_bytes: usize,
    ) -> Result<(), PwAbiError> {
        validate_ring_spec(total_bytes, slot_count, slot_bytes)?;
        let entry = self.handles.get_mut(&id).ok_or(PwAbiError::InvalidHandle)?;
        if entry.kind != HandleKind::Stream {
            return Err(PwAbiError::InvalidHandle);
        }
        entry.ring_slot_count = slot_count;
        entry.ring_slots = [RingSlotState::Free; MAX_STREAM_BUFFERS];
        Ok(())
    }

    /// Transitions the first `Free` (or recycled `Queued`) ring slot to `Dequeued`.
    pub fn dequeue_buffer(&mut self, id: usize) -> Result<usize, PwAbiError> {
        let entry = self.handles.get_mut(&id).ok_or(PwAbiError::InvalidHandle)?;
        if entry.kind != HandleKind::Stream {
            return Err(PwAbiError::InvalidHandle);
        }
        if entry.ring_slot_count == 0 {
            return Err(PwAbiError::RingEmpty);
        }
        let count = entry.ring_slot_count;
        for (idx, slot) in entry.ring_slots.iter_mut().enumerate().take(count) {
            if *slot == RingSlotState::Free {
                *slot = RingSlotState::Dequeued;
                return Ok(idx);
            }
        }
        Err(PwAbiError::RingEmpty)
    }

    /// Submits a `Dequeued` ring slot back to `Queued` (rejects double-queue/OOB).
    pub fn queue_buffer(&mut self, id: usize, slot_idx: usize) -> Result<(), PwAbiError> {
        let entry = self.handles.get_mut(&id).ok_or(PwAbiError::InvalidHandle)?;
        if entry.kind != HandleKind::Stream {
            return Err(PwAbiError::InvalidHandle);
        }
        if slot_idx >= entry.ring_slot_count {
            return Err(PwAbiError::BufferOutOfBounds);
        }
        if entry.ring_slots[slot_idx] != RingSlotState::Dequeued {
            return Err(PwAbiError::InvalidState);
        }
        entry.ring_slots[slot_idx] = RingSlotState::Queued;
        Ok(())
    }

    /// Releases a `Queued` ring slot back to `Free` after graph consumption.
    pub fn release_buffer(&mut self, id: usize, slot_idx: usize) -> Result<(), PwAbiError> {
        let entry = self.handles.get_mut(&id).ok_or(PwAbiError::InvalidHandle)?;
        if entry.kind != HandleKind::Stream {
            return Err(PwAbiError::InvalidHandle);
        }
        if slot_idx >= entry.ring_slot_count {
            return Err(PwAbiError::BufferOutOfBounds);
        }
        if entry.ring_slots[slot_idx] != RingSlotState::Queued {
            return Err(PwAbiError::InvalidState);
        }
        entry.ring_slots[slot_idx] = RingSlotState::Free;
        Ok(())
    }

    /// Destroys a handle only if its kind matches, preventing cross-type frees.
    pub fn destroy(&mut self, id: usize, expected: HandleKind) -> Result<(), PwAbiError> {
        let Some(entry) = self.handles.get(&id) else {
            return Err(PwAbiError::InvalidHandle);
        };
        if entry.kind != expected {
            return Err(PwAbiError::InvalidHandle);
        }
        self.handles.remove(&id);
        self.props.remove(&id);
        Ok(())
    }

    /// Sets a key/value pair on a `PwProperties` handle.
    pub fn prop_set(&mut self, id: usize, key: &str, value: &str) -> Result<(), PwAbiError> {
        let p = self.props.get_mut(&id).ok_or(PwAbiError::InvalidHandle)?;
        p.set(key, value)
    }

    /// Removes a key from a `PwProperties` handle.
    pub fn prop_remove(&mut self, id: usize, key: &str) -> Result<bool, PwAbiError> {
        let p = self.props.get_mut(&id).ok_or(PwAbiError::InvalidHandle)?;
        Ok(p.remove(key))
    }

    /// Gets a stored `CString` pointer for a `PwProperties` key.
    pub fn prop_get(&self, id: usize, key: &str) -> Option<*const core::ffi::c_char> {
        self.props
            .get(&id)
            .and_then(|p| p.get(key))
            .map(|c| c.as_ptr())
    }

    /// Returns total live handle count.
    pub fn live_count(&self) -> usize {
        self.handles.len()
    }
}

/// Global safe runtime instance behind a standard mutex.
pub static GLOBAL_RUNTIME: Mutex<PwAbiRuntime> = Mutex::new(PwAbiRuntime::new());

/// Single-word lock-free initialization and absorbing fault latch.
pub struct AtomicAbiLatch {
    word: AtomicU64,
}

impl Default for AtomicAbiLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicAbiLatch {
    /// Creates an uninitialized latch (epoch 0).
    #[cfg(not(all(test, loom)))]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an uninitialized latch (Loom constructor).
    #[cfg(all(test, loom))]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Marks the ABI initialized unless permanently faulted.
    pub fn init(&self) -> Result<u64, PwAbiError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & ABI_FAULT_BIT) != 0 {
                return Err(PwAbiError::Faulted);
            }
            if (cur & ABI_INIT_BIT) != 0 {
                return Ok(cur >> 2);
            }
            let next = cur.saturating_add(ABI_EPOCH_STEP) | ABI_INIT_BIT;
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next >> 2),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Clears the initialized bit without clearing any permanent fault bit.
    pub fn deinit(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(ABI_EPOCH_STEP) & !ABI_INIT_BIT;
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next >> 2,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the fault bit and increments the epoch.
    pub fn fault(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let next = (cur.saturating_add(ABI_EPOCH_STEP) & !ABI_INIT_BIT) | ABI_FAULT_BIT;
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next >> 2,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Returns `true` if the fault bit is permanently latched.
    pub fn is_faulted(&self) -> bool {
        (self.word.load(Ordering::Acquire) & ABI_FAULT_BIT) != 0
    }
}

/// Global initialization latch for `pw_init`/`pw_deinit`.
#[cfg(not(all(test, loom)))]
pub static GLOBAL_LATCH: AtomicAbiLatch = AtomicAbiLatch::new();
