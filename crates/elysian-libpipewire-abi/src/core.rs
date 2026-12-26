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

// Compile-time 64-bit C-ABI layout invariants for libspa-0.2 structs.
const _: () = {
    assert!(size_of::<SpaPodHeader>() == 8);
    assert!(align_of::<SpaPodHeader>() == 4);
    assert!(offset_of!(SpaPodHeader, size) == 0);
    assert!(offset_of!(SpaPodHeader, pod_type) == 4);

    assert!(size_of::<SpaInterface>() == 4 * size_of::<usize>());
    assert!(offset_of!(SpaInterface, version) == size_of::<usize>());

    assert!(size_of::<SpaHook>() == 6 * size_of::<usize>());
    assert!(offset_of!(SpaHook, link_next) == 0);
    assert!(offset_of!(SpaHook, link_prev) == size_of::<usize>());
    assert!(offset_of!(SpaHook, priv_data) == 5 * size_of::<usize>());
};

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
    /// Runtime latch is faulted.
    Faulted,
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
            },
        );
        if kind == HandleKind::Properties {
            self.props.insert(id, PwProperties::new());
        }
        Ok(id)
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
