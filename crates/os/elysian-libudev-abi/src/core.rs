//! Pure-safe handle table, refcounting, C-string arena, and runtime backing
//! for `elysian-libudev-abi`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, c_char};
use std::sync::{Mutex, OnceLock};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use elysian_udevd::{
    HwdbStore, MAX_GLOB_STEPS, MonitorFilter, SysfsDevice, UdevMonitorHub, Uevent, UeventAction,
    glob_match_bounded, validate_syspath,
};

/// Canonical SONAME for the exported C-ABI shared library.
pub const LIBUDEV_SONAME: &str = "libudev.so.1";
/// Maximum number of simultaneously live opaque ABI handles.
pub const MAX_HANDLES: usize = 1_024;
/// Maximum byte length accepted for any C string crossing the FFI boundary.
pub const MAX_CSTR_BYTES: usize = 4_096;
/// Maximum interned C strings retained per owning handle.
pub const MAX_ARENA_STRINGS: usize = 1_024;
/// Epoch increment step in `AtomicAbiLatch`.
pub const ABI_EPOCH_STEP: u64 = 1;
/// Initialized bit in `AtomicAbiLatch`.
pub const ABI_INIT_BIT: u64 = 1u64 << 62;
/// Absorbing fault bit in `AtomicAbiLatch`.
pub const ABI_FAULT_BIT: u64 = 1u64 << 63;

/// Opaque handle categories managed by `UdevAbiRuntime`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleKind {
    /// `struct udev`.
    Context,
    /// `struct udev_device`.
    Device,
    /// `struct udev_enumerate`.
    Enumerate,
    /// `struct udev_monitor`.
    Monitor,
    /// `struct udev_hwdb`.
    Hwdb,
    /// `struct udev_queue`.
    Queue,
    /// `struct udev_list_entry`.
    ListEntry,
}

/// Errors produced by `UdevAbiRuntime`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UdevAbiError {
    /// Handle ID was unknown, stale, or of the wrong kind.
    InvalidHandle,
    /// Handle table or arena reached its hard limit.
    CapacityExceeded,
    /// Reference count reached `u32::MAX` and cannot be incremented safely.
    RefcountOverflow,
    /// Argument string or path failed validation.
    InvalidArgument,
    /// Device or entry was not found.
    NotFound,
    /// Underlying `elysian-udevd` operation failed.
    Backend(String),
    /// Latch is permanently faulted.
    Faulted,
}

/// Lock-free single-word ABI lifecycle latch packing `(epoch, init, fault)`.
pub struct AtomicAbiLatch {
    word: AtomicU64,
}

impl AtomicAbiLatch {
    /// Creates a new idle, non-faulted latch.
    #[cfg(not(all(test, loom)))]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates a new idle, non-faulted latch (Loom variant).
    #[cfg(all(test, loom))]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns `(faulted, initialized, epoch)`.
    pub fn snapshot(&self) -> (bool, bool, u64) {
        let w = self.word.load(Ordering::Acquire);
        let mask = !(ABI_INIT_BIT | ABI_FAULT_BIT);
        ((w & ABI_FAULT_BIT) != 0, (w & ABI_INIT_BIT) != 0, w & mask)
    }

    /// Marks initialized and increments epoch unless faulted.
    pub fn init(&self) -> Result<u64, UdevAbiError> {
        let mask = !(ABI_INIT_BIT | ABI_FAULT_BIT);
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & ABI_FAULT_BIT) != 0 {
                return Err(UdevAbiError::Faulted);
            }
            let next_epoch = (cur & mask).saturating_add(ABI_EPOCH_STEP).min(mask);
            let next = ABI_INIT_BIT | next_epoch;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently sets the absorbing fault bit and clears initialized.
    pub fn fault(&self) -> u64 {
        let mask = !(ABI_INIT_BIT | ABI_FAULT_BIT);
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let next = (cur | ABI_FAULT_BIT) & !ABI_INIT_BIT;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next & mask,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Returns `true` when permanently faulted.
    pub fn is_faulted(&self) -> bool {
        (self.word.load(Ordering::Acquire) & ABI_FAULT_BIT) != 0
    }
}

impl Default for AtomicAbiLatch {
    fn default() -> Self {
        Self::new()
    }
}

/// Global ABI lifecycle latch (non-Loom builds).
#[cfg(not(all(test, loom)))]
pub static GLOBAL_LATCH: AtomicAbiLatch = AtomicAbiLatch::new();

#[derive(Clone, Debug, Default)]
struct CStringArena {
    strings: BTreeMap<String, CString>,
}

impl CStringArena {
    fn intern(&mut self, val: &str) -> *const c_char {
        if let Some(existing) = self.strings.get(val) {
            return existing.as_ptr();
        }
        if self.strings.len() >= MAX_ARENA_STRINGS {
            return core::ptr::null();
        }
        let Ok(cs) = CString::new(val) else {
            return core::ptr::null();
        };
        let entry = self.strings.entry(val.to_string()).or_insert(cs);
        entry.as_ptr()
    }
}

/// Default libudev log priority (`LOG_ERR = 3`).
pub const DEFAULT_LOG_PRIORITY: i32 = 3;

/// Encodes unsafe characters in `input` as `\xNN` matching `udev_util_encode_string`.
///
/// Safe ASCII characters (`A-Z`, `a-z`, `0-9`, `#+-.:=@_`) pass through verbatim.
pub fn encode_udev_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let safe = b.is_ascii_alphanumeric()
            || matches!(b, b'#' | b'+' | b'-' | b'.' | b':' | b'=' | b'@' | b'_');
        if safe {
            out.push(b as char);
        } else {
            use core::fmt::Write;
            let _ = write!(&mut out, "\\x{b:02x}");
        }
    }
    out
}

#[derive(Clone, Debug)]
struct ContextRecord {
    refcount: u32,
    devices: BTreeMap<String, SysfsDevice>,
    env_device: Option<SysfsDevice>,
    hwdb: HwdbStore,
    hub: UdevMonitorHub,
    queued_events: usize,
    kernel_seqnum: u64,
    udev_seqnum: u64,
    log_priority: i32,
    active: bool,
}

#[derive(Clone, Debug)]
struct DeviceRecord {
    refcount: u32,
    ctx_id: usize,
    device: SysfsDevice,
    action: Option<UeventAction>,
    seqnum: u64,
    usec_since_init: u64,
    arena: CStringArena,
    devlinks_head: Option<usize>,
    props_head: Option<usize>,
    tags_head: Option<usize>,
    sysattrs_head: Option<usize>,
    owned_entries: Vec<usize>,
}

#[derive(Clone, Debug, Default)]
struct EnumerateFilters {
    match_subsystem: Vec<String>,
    nomatch_subsystem: Vec<String>,
    match_sysattr: Vec<(String, Option<String>)>,
    nomatch_sysattr: Vec<(String, Option<String>)>,
    match_property: Vec<(String, String)>,
    match_sysname: Vec<String>,
    match_tag: Vec<String>,
    match_parent_devpath: Option<String>,
    match_initialized: Option<bool>,
    explicit_syspaths: Vec<String>,
}

#[derive(Clone, Debug)]
struct EnumerateRecord {
    refcount: u32,
    ctx_id: usize,
    filters: EnumerateFilters,
    list_head: Option<usize>,
    owned_entries: Vec<usize>,
}

#[derive(Clone, Debug)]
struct MonitorRecord {
    refcount: u32,
    ctx_id: usize,
    sub_id: u64,
    filter: MonitorFilter,
    receiving: bool,
    recv_buf_bytes: usize,
}

#[derive(Clone, Debug)]
struct HwdbRecord {
    refcount: u32,
    ctx_id: usize,
    list_head: Option<usize>,
    owned_entries: Vec<usize>,
}

#[derive(Clone, Debug)]
struct QueueRecord {
    refcount: u32,
    ctx_id: usize,
    list_head: Option<usize>,
    owned_entries: Vec<usize>,
}

#[derive(Clone, Debug)]
struct ListEntryRecord {
    owner_id: usize,
    name: CString,
    value: CString,
    next: Option<usize>,
}

/// Safe runtime backing all `libudev.so.1` C-ABI handles.
#[derive(Debug)]
pub struct UdevAbiRuntime {
    next_id: usize,
    contexts: BTreeMap<usize, ContextRecord>,
    devices: BTreeMap<usize, DeviceRecord>,
    enumerates: BTreeMap<usize, EnumerateRecord>,
    monitors: BTreeMap<usize, MonitorRecord>,
    hwdbs: BTreeMap<usize, HwdbRecord>,
    queues: BTreeMap<usize, QueueRecord>,
    list_entries: BTreeMap<usize, ListEntryRecord>,
}

impl Default for UdevAbiRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl UdevAbiRuntime {
    /// Creates an empty runtime.
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            contexts: BTreeMap::new(),
            devices: BTreeMap::new(),
            enumerates: BTreeMap::new(),
            monitors: BTreeMap::new(),
            hwdbs: BTreeMap::new(),
            queues: BTreeMap::new(),
            list_entries: BTreeMap::new(),
        }
    }

    fn total_handles(&self) -> usize {
        self.contexts.len()
            + self.devices.len()
            + self.enumerates.len()
            + self.monitors.len()
            + self.hwdbs.len()
            + self.queues.len()
    }

    fn alloc_id(&mut self) -> Result<usize, UdevAbiError> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or(UdevAbiError::CapacityExceeded)?;
        Ok(id)
    }

    fn check_capacity(&self) -> Result<(), UdevAbiError> {
        if self.total_handles() >= MAX_HANDLES {
            Err(UdevAbiError::CapacityExceeded)
        } else {
            Ok(())
        }
    }

    fn release_entries(&mut self, ids: Vec<usize>) {
        for id in ids {
            self.list_entries.remove(&id);
        }
    }

    fn build_list_chain(
        &mut self,
        owner_id: usize,
        pairs: Vec<(String, String)>,
    ) -> Result<(Option<usize>, Vec<usize>), UdevAbiError> {
        let mut owned = Vec::with_capacity(pairs.len());
        let mut next: Option<usize> = None;
        for (k, v) in pairs.into_iter().rev() {
            let name = match CString::new(k) {
                Ok(cs) => cs,
                Err(_) => {
                    self.release_entries(owned);
                    return Err(UdevAbiError::InvalidArgument);
                }
            };
            let value = match CString::new(v) {
                Ok(cs) => cs,
                Err(_) => {
                    self.release_entries(owned);
                    return Err(UdevAbiError::InvalidArgument);
                }
            };
            let id = match self.alloc_id() {
                Ok(id) => id,
                Err(err) => {
                    self.release_entries(owned);
                    return Err(err);
                }
            };
            self.list_entries.insert(
                id,
                ListEntryRecord {
                    owner_id,
                    name,
                    value,
                    next,
                },
            );
            owned.push(id);
            next = Some(id);
        }
        owned.reverse();
        Ok((next, owned))
    }

    /// Returns count of live primary handles (contexts, devices, enumerates,
    /// monitors, hwdb, and queue objects).
    pub fn live_handle_count(&self) -> usize {
        self.total_handles()
    }

    /// Allocates a new `udev` context handle.
    pub fn ctx_new(&mut self) -> Result<usize, UdevAbiError> {
        self.check_capacity()?;
        let id = self.alloc_id()?;
        self.contexts.insert(
            id,
            ContextRecord {
                refcount: 1,
                devices: BTreeMap::new(),
                env_device: None,
                hwdb: HwdbStore::new(),
                hub: UdevMonitorHub::new(),
                queued_events: 0,
                kernel_seqnum: 0,
                udev_seqnum: 0,
                log_priority: DEFAULT_LOG_PRIORITY,
                active: true,
            },
        );
        Ok(id)
    }

    /// Returns the configured syslog priority (`0..=7`) for `ctx_id`.
    pub fn ctx_get_log_priority(&self, ctx_id: usize) -> i32 {
        self.contexts
            .get(&ctx_id)
            .map(|c| c.log_priority)
            .unwrap_or(DEFAULT_LOG_PRIORITY)
    }

    /// Sets the syslog priority (`0..=7`) for `ctx_id`, clamping out-of-range values.
    pub fn ctx_set_log_priority(&mut self, ctx_id: usize, priority: i32) {
        if let Some(ctx) = self.contexts.get_mut(&ctx_id) {
            ctx.log_priority = priority.clamp(0, 7);
        }
    }

    /// Registers an explicit synthetic environment device for `udev_device_new_from_environment`.
    pub fn set_env_device(
        &mut self,
        ctx_id: usize,
        dev: Option<SysfsDevice>,
    ) -> Result<(), UdevAbiError> {
        let ctx = self
            .contexts
            .get_mut(&ctx_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        ctx.env_device = dev;
        Ok(())
    }

    /// Updates `(kernel_seqnum, udev_seqnum)` reported by `udev_queue_*`.
    pub fn set_queue_seqnums(
        &mut self,
        ctx_id: usize,
        kernel_seqnum: u64,
        udev_seqnum: u64,
    ) -> Result<(), UdevAbiError> {
        let ctx = self
            .contexts
            .get_mut(&ctx_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        ctx.kernel_seqnum = kernel_seqnum;
        ctx.udev_seqnum = udev_seqnum;
        Ok(())
    }

    /// Increments a `udev` context refcount.
    pub fn ctx_ref(&mut self, id: usize) -> Result<usize, UdevAbiError> {
        let ctx = self
            .contexts
            .get_mut(&id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        ctx.refcount = ctx
            .refcount
            .checked_add(1)
            .ok_or(UdevAbiError::RefcountOverflow)?;
        Ok(id)
    }

    /// Decrements a `udev` context refcount. Returns `true` when freed.
    pub fn ctx_unref(&mut self, id: usize) -> bool {
        let Some(ctx) = self.contexts.get_mut(&id) else {
            return false;
        };
        ctx.refcount = ctx.refcount.saturating_sub(1);
        if ctx.refcount == 0 {
            self.contexts.remove(&id);
            true
        } else {
            false
        }
    }

    /// Registers a synthetic `SysfsDevice` into a `udev` context (for tests and daemons).
    pub fn register_device(&mut self, ctx_id: usize, dev: SysfsDevice) -> Result<(), UdevAbiError> {
        let ctx = self
            .contexts
            .get_mut(&ctx_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        ctx.devices.insert(dev.syspath(), dev);
        Ok(())
    }

    /// Registers a HWDB modalias rule into a `udev` context.
    pub fn register_hwdb(
        &mut self,
        ctx_id: usize,
        pattern: &str,
        props: BTreeMap<String, String>,
    ) -> Result<(), UdevAbiError> {
        let ctx = self
            .contexts
            .get_mut(&ctx_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        ctx.hwdb
            .insert(pattern, props)
            .map_err(|e| UdevAbiError::Backend(e.to_string()))
    }

    /// Publishes a `Uevent` to all subscribed monitors in `ctx_id`.
    pub fn publish_uevent(
        &mut self,
        ctx_id: usize,
        event: &Uevent,
    ) -> Result<(usize, usize), UdevAbiError> {
        let ctx = self
            .contexts
            .get_mut(&ctx_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        Ok(ctx.hub.publish(event))
    }

    fn alloc_device_record(
        &mut self,
        ctx_id: usize,
        dev: SysfsDevice,
        action: Option<UeventAction>,
        seqnum: u64,
    ) -> Result<usize, UdevAbiError> {
        self.check_capacity()?;
        let id = self.alloc_id()?;
        self.devices.insert(
            id,
            DeviceRecord {
                refcount: 1,
                ctx_id,
                device: dev,
                action,
                seqnum,
                usec_since_init: 0,
                arena: CStringArena::default(),
                devlinks_head: None,
                props_head: None,
                tags_head: None,
                sysattrs_head: None,
                owned_entries: Vec::new(),
            },
        );
        Ok(id)
    }

    /// Creates a `udev_device` from the context's environment device snapshot
    /// or process `DEVPATH`/`SUBSYSTEM` environment variables when present.
    pub fn device_new_from_environment(&mut self, ctx_id: usize) -> Result<usize, UdevAbiError> {
        let ctx = self
            .contexts
            .get(&ctx_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        if let Some(dev) = ctx.env_device.clone() {
            return self.alloc_device_record(ctx_id, dev, Some(UeventAction::Add), 0);
        }
        let devpath = std::env::var("DEVPATH").map_err(|_| UdevAbiError::NotFound)?;
        let subsystem = std::env::var("SUBSYSTEM").map_err(|_| UdevAbiError::NotFound)?;
        let mut dev = SysfsDevice::new(devpath, subsystem)
            .map_err(|e| UdevAbiError::Backend(e.to_string()))?;
        if let Ok(dt) = std::env::var("DEVTYPE") {
            dev.devtype = Some(dt);
        }
        if let Ok(dn) = std::env::var("DEVNAME") {
            dev.devnode = Some(dn);
        }
        let action = std::env::var("ACTION")
            .ok()
            .and_then(|a| UeventAction::parse(&a).ok());
        let seqnum = std::env::var("SEQNUM")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        dev.initialized = true;
        self.alloc_device_record(ctx_id, dev, action, seqnum)
    }

    /// Returns elapsed microseconds since device initialization (`0` if unset).
    pub fn device_get_usec_since_initialized(&self, dev_id: usize) -> u64 {
        self.devices
            .get(&dev_id)
            .map(|d| d.usec_since_init)
            .unwrap_or(0)
    }

    /// Sets the deterministic `usec_since_initialized` value for `dev_id`.
    pub fn set_device_usec_since_initialized(
        &mut self,
        dev_id: usize,
        usec: u64,
    ) -> Result<(), UdevAbiError> {
        let rec = self
            .devices
            .get_mut(&dev_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        rec.usec_since_init = usec;
        Ok(())
    }

    /// Creates a `udev_device` handle from a validated `/sys/...` path.
    pub fn device_new_from_syspath(
        &mut self,
        ctx_id: usize,
        syspath: &str,
    ) -> Result<usize, UdevAbiError> {
        validate_syspath(syspath).map_err(|_| UdevAbiError::InvalidArgument)?;
        let dev = self
            .contexts
            .get(&ctx_id)
            .ok_or(UdevAbiError::InvalidHandle)?
            .devices
            .get(syspath)
            .cloned()
            .ok_or(UdevAbiError::NotFound)?;
        self.alloc_device_record(ctx_id, dev, None, 0)
    }

    /// Creates a `udev_device` handle matching `dev_type` (`'b'`/`'c'`) and `devnum`.
    pub fn device_new_from_devnum(
        &mut self,
        ctx_id: usize,
        dev_type: char,
        devnum: u64,
    ) -> Result<usize, UdevAbiError> {
        if !matches!(dev_type, 'b' | 'c') {
            return Err(UdevAbiError::InvalidArgument);
        }
        let is_block = dev_type == 'b';
        let dev = self
            .contexts
            .get(&ctx_id)
            .ok_or(UdevAbiError::InvalidHandle)?
            .devices
            .values()
            .find(|d| d.devnum == devnum && ((d.subsystem == "block") == is_block))
            .cloned()
            .ok_or(UdevAbiError::NotFound)?;
        self.alloc_device_record(ctx_id, dev, None, 0)
    }

    /// Creates a `udev_device` handle matching `(subsystem, sysname)`.
    pub fn device_new_from_subsystem_sysname(
        &mut self,
        ctx_id: usize,
        subsystem: &str,
        sysname: &str,
    ) -> Result<usize, UdevAbiError> {
        let dev = self
            .contexts
            .get(&ctx_id)
            .ok_or(UdevAbiError::InvalidHandle)?
            .devices
            .values()
            .find(|d| d.subsystem == subsystem && d.sysname() == sysname)
            .cloned()
            .ok_or(UdevAbiError::NotFound)?;
        self.alloc_device_record(ctx_id, dev, None, 0)
    }

    /// Creates a `udev_device` handle from a `b259:1` / `c1:3` device ID string.
    pub fn device_new_from_device_id(
        &mut self,
        ctx_id: usize,
        id_str: &str,
    ) -> Result<usize, UdevAbiError> {
        let mut chars = id_str.chars();
        let kind = chars.next().ok_or(UdevAbiError::InvalidArgument)?;
        if !matches!(kind, 'b' | 'c') {
            return Err(UdevAbiError::InvalidArgument);
        }
        let rest: &str = &id_str[1..];
        let (maj_s, min_s) = rest.split_once(':').ok_or(UdevAbiError::InvalidArgument)?;
        let maj: u32 = maj_s.parse().map_err(|_| UdevAbiError::InvalidArgument)?;
        let min: u32 = min_s.parse().map_err(|_| UdevAbiError::InvalidArgument)?;
        let devt = elysian_udevd::makedev(maj, min);
        self.device_new_from_devnum(ctx_id, kind, devt)
    }

    /// Increments a `udev_device` refcount.
    pub fn device_ref(&mut self, id: usize) -> Result<usize, UdevAbiError> {
        let dev = self
            .devices
            .get_mut(&id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        dev.refcount = dev
            .refcount
            .checked_add(1)
            .ok_or(UdevAbiError::RefcountOverflow)?;
        Ok(id)
    }

    /// Decrements a `udev_device` refcount and frees owned list entries when 0.
    pub fn device_unref(&mut self, id: usize) -> bool {
        let Some(dev) = self.devices.get_mut(&id) else {
            return false;
        };
        dev.refcount = dev.refcount.saturating_sub(1);
        if dev.refcount == 0 {
            if let Some(removed) = self.devices.remove(&id) {
                self.release_entries(removed.owned_entries);
            }
            true
        } else {
            false
        }
    }

    /// Returns the owning `udev` context ID for `dev_id`.
    pub fn device_get_udev(&self, dev_id: usize) -> Option<usize> {
        self.devices.get(&dev_id).map(|d| d.ctx_id)
    }

    /// Returns the parent `udev_device` handle if registered in the same context.
    pub fn device_get_parent(&mut self, dev_id: usize) -> Option<usize> {
        let (ctx_id, parent_dp) = {
            let rec = self.devices.get(&dev_id)?;
            (rec.ctx_id, rec.device.parent_devpath()?.to_string())
        };
        let parent_sys = format!("/sys{parent_dp}");
        self.device_new_from_syspath(ctx_id, &parent_sys).ok()
    }

    /// Walks parents up to find one matching `(subsystem, optional devtype)`.
    pub fn device_get_parent_with_subsystem_devtype(
        &mut self,
        dev_id: usize,
        subsystem: &str,
        devtype: Option<&str>,
    ) -> Option<usize> {
        let (ctx_id, mut cur_dp) = {
            let rec = self.devices.get(&dev_id)?;
            (rec.ctx_id, rec.device.parent_devpath()?.to_string())
        };
        for _ in 0..elysian_udevd::MAX_SYMLINK_DEPTH {
            let sys = format!("/sys{cur_dp}");
            let found = self.contexts.get(&ctx_id)?.devices.get(&sys).cloned();
            if let Some(dev) = found {
                let dt_ok = match devtype {
                    Some(want) => dev.devtype.as_deref() == Some(want),
                    None => true,
                };
                if dev.subsystem == subsystem && dt_ok {
                    return self.alloc_device_record(ctx_id, dev, None, 0).ok();
                }
                cur_dp = dev.parent_devpath()?.to_string();
            } else {
                let idx = cur_dp.rfind('/')?;
                if idx == 0 {
                    return None;
                }
                cur_dp = cur_dp[..idx].to_string();
            }
        }
        None
    }

    /// Returns a stable C string pointer owned by `dev_id`.
    pub fn device_str(&mut self, dev_id: usize, field: &str) -> *const c_char {
        let Some(rec) = self.devices.get_mut(&dev_id) else {
            return core::ptr::null();
        };
        let owned = match field {
            "devpath" => Some(rec.device.devpath.clone()),
            "subsystem" => Some(rec.device.subsystem.clone()),
            "devtype" => rec.device.devtype.clone(),
            "syspath" => Some(rec.device.syspath()),
            "sysname" => Some(rec.device.sysname().to_string()),
            "sysnum" => rec.device.sysnum().map(str::to_string),
            "devnode" => rec.device.devnode.as_ref().map(|n| format!("/dev/{n}")),
            "driver" => rec.device.driver.clone(),
            "action" => rec.action.map(|a| a.as_str().to_string()),
            _ => None,
        };
        match owned {
            Some(s) => rec.arena.intern(&s),
            None => core::ptr::null(),
        }
    }

    /// Returns a property value pointer owned by `dev_id`.
    pub fn device_get_property(&mut self, dev_id: usize, key: &str) -> *const c_char {
        let Some(rec) = self.devices.get_mut(&dev_id) else {
            return core::ptr::null();
        };
        let Some(val) = rec.device.properties.get(key).cloned() else {
            return core::ptr::null();
        };
        rec.arena.intern(&val)
    }

    /// Returns a sysattr value pointer owned by `dev_id`.
    pub fn device_get_sysattr(&mut self, dev_id: usize, key: &str) -> *const c_char {
        let Some(rec) = self.devices.get_mut(&dev_id) else {
            return core::ptr::null();
        };
        let Some(val) = rec.device.sysattrs.get(key).cloned() else {
            return core::ptr::null();
        };
        rec.arena.intern(&val)
    }

    /// Sets a validated sysattr on `dev_id`.
    pub fn device_set_sysattr(
        &mut self,
        dev_id: usize,
        key: &str,
        value: &str,
    ) -> Result<(), UdevAbiError> {
        let rec = self
            .devices
            .get_mut(&dev_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        rec.device
            .set_sysattr(key, value)
            .map_err(|e| UdevAbiError::Backend(e.to_string()))?;
        Ok(())
    }

    /// Returns whether `dev_id` is initialized.
    pub fn device_is_initialized(&self, dev_id: usize) -> i32 {
        self.devices
            .get(&dev_id)
            .map(|r| i32::from(r.device.initialized))
            .unwrap_or(0)
    }

    /// Returns encoded `dev_t` for `dev_id` (`0` if invalid/unset).
    pub fn device_get_devnum(&self, dev_id: usize) -> u64 {
        self.devices
            .get(&dev_id)
            .map(|r| r.device.devnum)
            .unwrap_or(0)
    }

    /// Returns event sequence number for `dev_id`.
    pub fn device_get_seqnum(&self, dev_id: usize) -> u64 {
        self.devices.get(&dev_id).map(|r| r.seqnum).unwrap_or(0)
    }

    /// Returns `1` if `dev_id` carries `tag`, otherwise `0`.
    pub fn device_has_tag(&self, dev_id: usize, tag: &str) -> i32 {
        self.devices
            .get(&dev_id)
            .map(|r| i32::from(r.device.tags.iter().any(|t| t == tag)))
            .unwrap_or(0)
    }

    /// Returns or materializes a device list-entry head (`devlinks`, `props`, `tags`, `sysattrs`).
    pub fn device_list_entry(&mut self, dev_id: usize, which: &str) -> Option<usize> {
        let cached = {
            let rec = self.devices.get(&dev_id)?;
            match which {
                "devlinks" => rec.devlinks_head,
                "props" => rec.props_head,
                "tags" => rec.tags_head,
                "sysattrs" => rec.sysattrs_head,
                _ => return None,
            }
        };
        if cached.is_some() {
            return cached;
        }
        let pairs: Vec<(String, String)> = {
            let rec = self.devices.get(&dev_id)?;
            match which {
                "devlinks" => rec
                    .device
                    .devlinks
                    .iter()
                    .map(|l| (format!("/dev/{l}"), String::new()))
                    .collect(),
                "props" => rec
                    .device
                    .properties
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                "tags" => rec
                    .device
                    .tags
                    .iter()
                    .map(|t| (t.clone(), String::new()))
                    .collect(),
                "sysattrs" => rec
                    .device
                    .sysattrs
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                _ => Vec::new(),
            }
        };
        let (head, owned) = self.build_list_chain(dev_id, pairs).ok()?;
        let rec = self.devices.get_mut(&dev_id)?;
        rec.owned_entries.extend(owned);
        match which {
            "devlinks" => rec.devlinks_head = head,
            "props" => rec.props_head = head,
            "tags" => rec.tags_head = head,
            "sysattrs" => rec.sysattrs_head = head,
            _ => {}
        }
        head
    }

    /// Walks to the next entry in a list-entry chain.
    pub fn list_entry_next(&self, entry_id: usize) -> Option<usize> {
        self.list_entries.get(&entry_id).and_then(|e| e.next)
    }

    /// Finds the first entry matching `name` starting at `entry_id`.
    pub fn list_entry_by_name(&self, mut entry_id: usize, name: &str) -> Option<usize> {
        for _ in 0..(MAX_ARENA_STRINGS * 4) {
            let rec = self.list_entries.get(&entry_id)?;
            if rec.name.to_str().ok() == Some(name) {
                return Some(entry_id);
            }
            entry_id = rec.next?;
        }
        None
    }

    /// Returns the name pointer of a list entry.
    pub fn list_entry_name(&self, entry_id: usize) -> *const c_char {
        self.list_entries
            .get(&entry_id)
            .map(|e| e.name.as_ptr())
            .unwrap_or(core::ptr::null())
    }

    /// Returns the value pointer of a list entry.
    pub fn list_entry_value(&self, entry_id: usize) -> *const c_char {
        self.list_entries
            .get(&entry_id)
            .map(|e| e.value.as_ptr())
            .unwrap_or(core::ptr::null())
    }

    /// Returns owning handle ID of a list entry (internal invariant helper).
    pub fn list_entry_owner(&self, entry_id: usize) -> Option<usize> {
        self.list_entries.get(&entry_id).map(|e| e.owner_id)
    }

    /// Allocates a new `udev_enumerate` handle.
    pub fn enumerate_new(&mut self, ctx_id: usize) -> Result<usize, UdevAbiError> {
        if !self.contexts.contains_key(&ctx_id) {
            return Err(UdevAbiError::InvalidHandle);
        }
        self.check_capacity()?;
        let id = self.alloc_id()?;
        self.enumerates.insert(
            id,
            EnumerateRecord {
                refcount: 1,
                ctx_id,
                filters: EnumerateFilters::default(),
                list_head: None,
                owned_entries: Vec::new(),
            },
        );
        Ok(id)
    }

    /// Increments `udev_enumerate` refcount.
    pub fn enumerate_ref(&mut self, id: usize) -> Result<usize, UdevAbiError> {
        let e = self
            .enumerates
            .get_mut(&id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        e.refcount = e
            .refcount
            .checked_add(1)
            .ok_or(UdevAbiError::RefcountOverflow)?;
        Ok(id)
    }

    /// Decrements `udev_enumerate` refcount.
    pub fn enumerate_unref(&mut self, id: usize) -> bool {
        let Some(e) = self.enumerates.get_mut(&id) else {
            return false;
        };
        e.refcount = e.refcount.saturating_sub(1);
        if e.refcount == 0 {
            if let Some(removed) = self.enumerates.remove(&id) {
                self.release_entries(removed.owned_entries);
            }
            true
        } else {
            false
        }
    }

    /// Returns owning `udev` context ID for `enum_id`.
    pub fn enumerate_get_udev(&self, enum_id: usize) -> Option<usize> {
        self.enumerates.get(&enum_id).map(|e| e.ctx_id)
    }

    /// Adds a filter criterion on `enum_id`.
    pub fn enumerate_add_filter(
        &mut self,
        enum_id: usize,
        kind: &str,
        key: &str,
        val: Option<&str>,
    ) -> Result<(), UdevAbiError> {
        let e = self
            .enumerates
            .get_mut(&enum_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        match kind {
            "match_subsystem" => e.filters.match_subsystem.push(key.to_string()),
            "nomatch_subsystem" => e.filters.nomatch_subsystem.push(key.to_string()),
            "match_sysattr" => e
                .filters
                .match_sysattr
                .push((key.to_string(), val.map(str::to_string))),
            "nomatch_sysattr" => e
                .filters
                .nomatch_sysattr
                .push((key.to_string(), val.map(str::to_string))),
            "match_property" => {
                let v = val.ok_or(UdevAbiError::InvalidArgument)?;
                e.filters
                    .match_property
                    .push((key.to_string(), v.to_string()));
            }
            "match_sysname" => e.filters.match_sysname.push(key.to_string()),
            "match_tag" => e.filters.match_tag.push(key.to_string()),
            "match_parent" => e.filters.match_parent_devpath = Some(key.to_string()),
            "match_is_initialized" => e.filters.match_initialized = Some(true),
            "add_syspath" => {
                validate_syspath(key).map_err(|_| UdevAbiError::InvalidArgument)?;
                e.filters.explicit_syspaths.push(key.to_string());
            }
            _ => return Err(UdevAbiError::InvalidArgument),
        }
        Ok(())
    }

    fn device_matches_enum(dev: &SysfsDevice, f: &EnumerateFilters) -> bool {
        if !f.match_subsystem.is_empty()
            && !f
                .match_subsystem
                .iter()
                .any(|p| glob_match_bounded(p, &dev.subsystem, MAX_GLOB_STEPS).unwrap_or(false))
        {
            return false;
        }
        if f.nomatch_subsystem
            .iter()
            .any(|p| glob_match_bounded(p, &dev.subsystem, MAX_GLOB_STEPS).unwrap_or(false))
        {
            return false;
        }
        if !f.match_sysname.is_empty()
            && !f
                .match_sysname
                .iter()
                .any(|p| glob_match_bounded(p, dev.sysname(), MAX_GLOB_STEPS).unwrap_or(false))
        {
            return false;
        }
        for (k, want) in &f.match_sysattr {
            let Some(actual) = dev.sysattrs.get(k) else {
                return false;
            };
            if let Some(pat) = want
                && !glob_match_bounded(pat, actual, MAX_GLOB_STEPS).unwrap_or(false)
            {
                return false;
            }
        }
        for (k, want) in &f.nomatch_sysattr {
            if let Some(actual) = dev.sysattrs.get(k) {
                match want {
                    None => return false,
                    Some(pat)
                        if glob_match_bounded(pat, actual, MAX_GLOB_STEPS).unwrap_or(false) =>
                    {
                        return false;
                    }
                    _ => {}
                }
            }
        }
        for (k, pat) in &f.match_property {
            let Some(actual) = dev.properties.get(k) else {
                return false;
            };
            if !glob_match_bounded(pat, actual, MAX_GLOB_STEPS).unwrap_or(false) {
                return false;
            }
        }
        for tag in &f.match_tag {
            if !dev.tags.iter().any(|t| t == tag) {
                return false;
            }
        }
        if let Some(parent_dp) = &f.match_parent_devpath {
            let is_self_or_desc = dev.devpath == *parent_dp
                || dev
                    .devpath
                    .strip_prefix(parent_dp.as_str())
                    .is_some_and(|rest| rest.starts_with('/'));
            if !is_self_or_desc {
                return false;
            }
        }
        if let Some(req_init) = f.match_initialized
            && dev.initialized != req_init
        {
            return false;
        }
        true
    }

    /// Scans matching devices and materializes the result list.
    pub fn enumerate_scan_devices(&mut self, enum_id: usize) -> Result<(), UdevAbiError> {
        let (ctx_id, filters, old_entries) = {
            let e = self
                .enumerates
                .get_mut(&enum_id)
                .ok_or(UdevAbiError::InvalidHandle)?;
            (
                e.ctx_id,
                e.filters.clone(),
                core::mem::take(&mut e.owned_entries),
            )
        };
        self.release_entries(old_entries);
        let ctx = self
            .contexts
            .get(&ctx_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        let mut pairs: Vec<(String, String)> = Vec::new();
        let mut seen = BTreeSet::new();
        for sp in &filters.explicit_syspaths {
            if seen.insert(sp.clone()) {
                pairs.push((sp.clone(), String::new()));
            }
        }
        for (sp, dev) in &ctx.devices {
            if Self::device_matches_enum(dev, &filters) && seen.insert(sp.clone()) {
                pairs.push((sp.clone(), String::new()));
            }
        }
        let (head, owned) = self.build_list_chain(enum_id, pairs)?;
        let e = self
            .enumerates
            .get_mut(&enum_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        e.list_head = head;
        e.owned_entries = owned;
        Ok(())
    }

    /// Scans unique subsystems and materializes the result list.
    pub fn enumerate_scan_subsystems(&mut self, enum_id: usize) -> Result<(), UdevAbiError> {
        let (ctx_id, filters, old_entries) = {
            let e = self
                .enumerates
                .get_mut(&enum_id)
                .ok_or(UdevAbiError::InvalidHandle)?;
            (
                e.ctx_id,
                e.filters.clone(),
                core::mem::take(&mut e.owned_entries),
            )
        };
        self.release_entries(old_entries);
        let ctx = self
            .contexts
            .get(&ctx_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        let mut subs = BTreeSet::new();
        for dev in ctx.devices.values() {
            if Self::device_matches_enum(dev, &filters) {
                subs.insert(dev.subsystem.clone());
            }
        }
        let pairs = subs
            .into_iter()
            .map(|s| (format!("/sys/class/{s}"), String::new()))
            .collect();
        let (head, owned) = self.build_list_chain(enum_id, pairs)?;
        let e = self
            .enumerates
            .get_mut(&enum_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        e.list_head = head;
        e.owned_entries = owned;
        Ok(())
    }

    /// Returns the materialized list-entry head for `enum_id`.
    pub fn enumerate_get_list_entry(&self, enum_id: usize) -> Option<usize> {
        self.enumerates.get(&enum_id).and_then(|e| e.list_head)
    }

    /// Allocates a new `udev_monitor` subscribed to `ctx_id`.
    pub fn monitor_new(&mut self, ctx_id: usize, name: &str) -> Result<usize, UdevAbiError> {
        if !matches!(name, "udev" | "kernel") {
            return Err(UdevAbiError::InvalidArgument);
        }
        self.check_capacity()?;
        let sub_id = self
            .contexts
            .get_mut(&ctx_id)
            .ok_or(UdevAbiError::InvalidHandle)?
            .hub
            .subscribe(MonitorFilter::default())
            .map_err(|e| UdevAbiError::Backend(e.to_string()))?;
        let id = self.alloc_id()?;
        self.monitors.insert(
            id,
            MonitorRecord {
                refcount: 1,
                ctx_id,
                sub_id,
                filter: MonitorFilter::default(),
                receiving: false,
                recv_buf_bytes: 0,
            },
        );
        Ok(id)
    }

    /// Increments `udev_monitor` refcount.
    pub fn monitor_ref(&mut self, id: usize) -> Result<usize, UdevAbiError> {
        let m = self
            .monitors
            .get_mut(&id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        m.refcount = m
            .refcount
            .checked_add(1)
            .ok_or(UdevAbiError::RefcountOverflow)?;
        Ok(id)
    }

    /// Decrements `udev_monitor` refcount and unsubscribes when 0.
    pub fn monitor_unref(&mut self, id: usize) -> bool {
        let Some(m) = self.monitors.get_mut(&id) else {
            return false;
        };
        m.refcount = m.refcount.saturating_sub(1);
        if m.refcount == 0 {
            if let Some(removed) = self.monitors.remove(&id)
                && let Some(ctx) = self.contexts.get_mut(&removed.ctx_id)
            {
                let _ = ctx.hub.unsubscribe(removed.sub_id);
            }
            true
        } else {
            false
        }
    }

    /// Returns owning `udev` context ID for `mon_id`.
    pub fn monitor_get_udev(&self, mon_id: usize) -> Option<usize> {
        self.monitors.get(&mon_id).map(|m| m.ctx_id)
    }

    /// Enables receiving on `mon_id`.
    pub fn monitor_enable_receiving(&mut self, mon_id: usize) -> Result<(), UdevAbiError> {
        let m = self
            .monitors
            .get_mut(&mon_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        m.receiving = true;
        Ok(())
    }

    /// Sets the advisory receive buffer size on `mon_id`.
    pub fn monitor_set_recv_buf(&mut self, mon_id: usize, size: usize) -> Result<(), UdevAbiError> {
        let m = self
            .monitors
            .get_mut(&mon_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        m.recv_buf_bytes = size;
        Ok(())
    }

    /// Adds a `(subsystem, optional devtype)` filter match.
    pub fn monitor_filter_add_sub(
        &mut self,
        mon_id: usize,
        subsystem: &str,
        devtype: Option<&str>,
    ) -> Result<(), UdevAbiError> {
        let m = self
            .monitors
            .get_mut(&mon_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        m.filter
            .subsystem_devtype
            .push((subsystem.to_string(), devtype.map(str::to_string)));
        Ok(())
    }

    /// Adds a tag filter match.
    pub fn monitor_filter_add_tag(&mut self, mon_id: usize, tag: &str) -> Result<(), UdevAbiError> {
        let m = self
            .monitors
            .get_mut(&mon_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        m.filter.tags.push(tag.to_string());
        Ok(())
    }

    /// Pushes accumulated filter changes to the hub subscription.
    pub fn monitor_filter_update(&mut self, mon_id: usize) -> Result<(), UdevAbiError> {
        let (ctx_id, sub_id, filter) = {
            let m = self
                .monitors
                .get(&mon_id)
                .ok_or(UdevAbiError::InvalidHandle)?;
            (m.ctx_id, m.sub_id, m.filter.clone())
        };
        let ctx = self
            .contexts
            .get_mut(&ctx_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        ctx.hub
            .set_filter(sub_id, filter)
            .map_err(|e| UdevAbiError::Backend(e.to_string()))
    }

    /// Clears all filters on `mon_id` and updates the hub subscription.
    pub fn monitor_filter_remove(&mut self, mon_id: usize) -> Result<(), UdevAbiError> {
        let m = self
            .monitors
            .get_mut(&mon_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        m.filter.clear();
        self.monitor_filter_update(mon_id)
    }

    /// Pops the next matching event and returns a fresh `udev_device` handle.
    pub fn monitor_receive_device(&mut self, mon_id: usize) -> Option<usize> {
        let (ctx_id, sub_id) = {
            let m = self.monitors.get(&mon_id)?;
            if !m.receiving {
                return None;
            }
            (m.ctx_id, m.sub_id)
        };
        let ev = self.contexts.get_mut(&ctx_id)?.hub.recv(sub_id).ok()??;
        let mut dev = SysfsDevice::new(&ev.devpath, &ev.subsystem).ok()?;
        dev.devtype = ev.devtype;
        dev.properties = ev.properties;
        dev.tags = ev.tags;
        dev.initialized = true;
        self.alloc_device_record(ctx_id, dev, Some(ev.action), ev.seqnum)
            .ok()
    }

    /// Allocates a new `udev_hwdb` handle bound to `ctx_id`.
    pub fn hwdb_new(&mut self, ctx_id: usize) -> Result<usize, UdevAbiError> {
        if !self.contexts.contains_key(&ctx_id) {
            return Err(UdevAbiError::InvalidHandle);
        }
        self.check_capacity()?;
        let id = self.alloc_id()?;
        self.hwdbs.insert(
            id,
            HwdbRecord {
                refcount: 1,
                ctx_id,
                list_head: None,
                owned_entries: Vec::new(),
            },
        );
        Ok(id)
    }

    /// Increments `udev_hwdb` refcount.
    pub fn hwdb_ref(&mut self, id: usize) -> Result<usize, UdevAbiError> {
        let h = self.hwdbs.get_mut(&id).ok_or(UdevAbiError::InvalidHandle)?;
        h.refcount = h
            .refcount
            .checked_add(1)
            .ok_or(UdevAbiError::RefcountOverflow)?;
        Ok(id)
    }

    /// Decrements `udev_hwdb` refcount.
    pub fn hwdb_unref(&mut self, id: usize) -> bool {
        let Some(h) = self.hwdbs.get_mut(&id) else {
            return false;
        };
        h.refcount = h.refcount.saturating_sub(1);
        if h.refcount == 0 {
            if let Some(removed) = self.hwdbs.remove(&id) {
                self.release_entries(removed.owned_entries);
            }
            true
        } else {
            false
        }
    }

    /// Looks up `modalias` in the context's HWDB and returns a list-entry head.
    pub fn hwdb_get_properties(&mut self, hwdb_id: usize, modalias: &str) -> Option<usize> {
        let (ctx_id, old_entries) = {
            let h = self.hwdbs.get_mut(&hwdb_id)?;
            (h.ctx_id, core::mem::take(&mut h.owned_entries))
        };
        self.release_entries(old_entries);
        let props = self.contexts.get(&ctx_id)?.hwdb.lookup(modalias).ok()?;
        if props.is_empty() {
            if let Some(h) = self.hwdbs.get_mut(&hwdb_id) {
                h.list_head = None;
            }
            return None;
        }
        let pairs: Vec<(String, String)> = props.into_iter().collect();
        let (head, owned) = self.build_list_chain(hwdb_id, pairs).ok()?;
        let h = self.hwdbs.get_mut(&hwdb_id)?;
        h.list_head = head;
        h.owned_entries = owned;
        head
    }

    /// Allocates a new `udev_queue` handle bound to `ctx_id`.
    pub fn queue_new(&mut self, ctx_id: usize) -> Result<usize, UdevAbiError> {
        if !self.contexts.contains_key(&ctx_id) {
            return Err(UdevAbiError::InvalidHandle);
        }
        self.check_capacity()?;
        let id = self.alloc_id()?;
        self.queues.insert(
            id,
            QueueRecord {
                refcount: 1,
                ctx_id,
                list_head: None,
                owned_entries: Vec::new(),
            },
        );
        Ok(id)
    }

    /// Increments `udev_queue` refcount.
    pub fn queue_ref(&mut self, id: usize) -> Result<usize, UdevAbiError> {
        let q = self
            .queues
            .get_mut(&id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        q.refcount = q
            .refcount
            .checked_add(1)
            .ok_or(UdevAbiError::RefcountOverflow)?;
        Ok(id)
    }

    /// Decrements `udev_queue` refcount.
    pub fn queue_unref(&mut self, id: usize) -> bool {
        let Some(q) = self.queues.get_mut(&id) else {
            return false;
        };
        q.refcount = q.refcount.saturating_sub(1);
        if q.refcount == 0 {
            if let Some(removed) = self.queues.remove(&id) {
                self.release_entries(removed.owned_entries);
            }
            true
        } else {
            false
        }
    }

    /// Returns owning `udev` context ID for `queue_id`.
    pub fn queue_get_udev(&self, queue_id: usize) -> Option<usize> {
        self.queues.get(&queue_id).map(|q| q.ctx_id)
    }

    /// Returns `1` if the daemon context is active.
    pub fn queue_is_active(&self, queue_id: usize) -> i32 {
        let Some(q) = self.queues.get(&queue_id) else {
            return 0;
        };
        self.contexts
            .get(&q.ctx_id)
            .map(|c| i32::from(c.active))
            .unwrap_or(0)
    }

    /// Returns `1` if the event queue is empty.
    pub fn queue_is_empty(&self, queue_id: usize) -> i32 {
        let Some(q) = self.queues.get(&queue_id) else {
            return 1;
        };
        self.contexts
            .get(&q.ctx_id)
            .map(|c| i32::from(c.queued_events == 0))
            .unwrap_or(1)
    }

    /// Flushes queued state for `queue_id`.
    pub fn queue_flush(&mut self, queue_id: usize) -> Result<(), UdevAbiError> {
        let ctx_id = self
            .queues
            .get(&queue_id)
            .ok_or(UdevAbiError::InvalidHandle)?
            .ctx_id;
        let ctx = self
            .contexts
            .get_mut(&ctx_id)
            .ok_or(UdevAbiError::InvalidHandle)?;
        ctx.queued_events = 0;
        Ok(())
    }

    /// Returns the list entry head of currently queued events.
    pub fn queue_get_queued_list_entry(&self, queue_id: usize) -> Option<usize> {
        self.queues.get(&queue_id).and_then(|q| q.list_head)
    }

    /// Returns the latest kernel event sequence number tracked by `queue_id`.
    pub fn queue_get_kernel_seqnum(&self, queue_id: usize) -> u64 {
        let Some(q) = self.queues.get(&queue_id) else {
            return 0;
        };
        self.contexts
            .get(&q.ctx_id)
            .map(|c| c.kernel_seqnum)
            .unwrap_or(0)
    }

    /// Returns the latest processed udev event sequence number tracked by `queue_id`.
    pub fn queue_get_udev_seqnum(&self, queue_id: usize) -> u64 {
        let Some(q) = self.queues.get(&queue_id) else {
            return 0;
        };
        self.contexts
            .get(&q.ctx_id)
            .map(|c| c.udev_seqnum)
            .unwrap_or(0)
    }

    /// Returns `1` if `seqnum` has finished processing (`seqnum <= udev_seqnum`).
    pub fn queue_seqnum_is_finished(&self, queue_id: usize, seqnum: u64) -> i32 {
        let Some(q) = self.queues.get(&queue_id) else {
            return 0;
        };
        self.contexts
            .get(&q.ctx_id)
            .map(|c| i32::from(seqnum <= c.udev_seqnum))
            .unwrap_or(0)
    }

    /// Returns `1` if every sequence number in `[start, end]` has finished processing.
    pub fn queue_seqnum_sequence_is_finished(&self, queue_id: usize, start: u64, end: u64) -> i32 {
        if start > end {
            return 0;
        }
        let Some(q) = self.queues.get(&queue_id) else {
            return 0;
        };
        self.contexts
            .get(&q.ctx_id)
            .map(|c| i32::from(end <= c.udev_seqnum))
            .unwrap_or(0)
    }
}

/// Global process-wide runtime protected by a `Mutex`.
pub static GLOBAL_RUNTIME: OnceLock<Mutex<UdevAbiRuntime>> = OnceLock::new();

/// Returns a reference to the lazily initialized global runtime.
pub fn global_runtime() -> &'static Mutex<UdevAbiRuntime> {
    GLOBAL_RUNTIME.get_or_init(|| Mutex::new(UdevAbiRuntime::new()))
}
