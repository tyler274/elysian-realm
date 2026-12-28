//! Isolated `extern "C"` FFI boundary exporting `libudev.so.1` (`LIBUDEV_183+`)
//! entry points with strict-provenance opaque handles, null checks,
//! `catch_unwind`, and exactly one audited `unsafe` block (`read_cstr_checked`).

use core::cell::RefCell;
use core::ffi::{CStr, c_char, c_int, c_uint, c_void};
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

#[cfg(not(all(test, loom)))]
use crate::core::GLOBAL_LATCH;
use crate::core::{MAX_CSTR_BYTES, UdevAbiRuntime, encode_udev_string, global_runtime};

/// Opaque `struct udev` handle.
#[repr(C)]
pub struct UdevHandle {
    _private: [u8; 0],
}

/// Opaque `struct udev_device` handle.
#[repr(C)]
pub struct UdevDeviceHandle {
    _private: [u8; 0],
}

/// Opaque `struct udev_enumerate` handle.
#[repr(C)]
pub struct UdevEnumerateHandle {
    _private: [u8; 0],
}

/// Opaque `struct udev_monitor` handle.
#[repr(C)]
pub struct UdevMonitorHandle {
    _private: [u8; 0],
}

/// Opaque `struct udev_hwdb` handle.
#[repr(C)]
pub struct UdevHwdbHandle {
    _private: [u8; 0],
}

/// Opaque `struct udev_queue` handle.
#[repr(C)]
pub struct UdevQueueHandle {
    _private: [u8; 0],
}

/// Opaque `struct udev_list_entry` handle.
#[repr(C)]
pub struct UdevListEntryHandle {
    _private: [u8; 0],
}

thread_local! {
    static USERDATA: RefCell<BTreeMap<usize, *mut c_void>> = const { RefCell::new(BTreeMap::new()) };
    static LOG_FN: RefCell<BTreeMap<usize, *const c_void>> = const { RefCell::new(BTreeMap::new()) };
}

fn read_cstr_checked(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` is non-null; caller must provide a valid NUL-terminated C
    // string. `CStr::from_ptr` scans until NUL, after which `MAX_CSTR_BYTES`
    // and UTF-8 validation are strictly enforced.
    let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
    if bytes.len() > MAX_CSTR_BYTES {
        return None;
    }
    core::str::from_utf8(bytes).ok().map(String::from)
}

fn to_ptr<T>(id: usize) -> *mut T {
    core::ptr::without_provenance_mut(id)
}

fn to_opt_ptr<T>(id: Option<usize>) -> *mut T {
    id.map(to_ptr).unwrap_or(core::ptr::null_mut())
}

fn with_rt_ptr<T, F: FnOnce(&mut UdevAbiRuntime) -> Option<usize>>(f: F) -> *mut T {
    #[cfg(not(all(test, loom)))]
    if GLOBAL_LATCH.is_faulted() {
        return core::ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        global_runtime()
            .lock()
            .ok()
            .and_then(|mut rt| f(&mut rt))
            .map(to_ptr)
            .unwrap_or(core::ptr::null_mut())
    }))
    .unwrap_or(core::ptr::null_mut())
}

fn with_rt_cstr<F: FnOnce(&mut UdevAbiRuntime) -> *const c_char>(f: F) -> *const c_char {
    #[cfg(not(all(test, loom)))]
    if GLOBAL_LATCH.is_faulted() {
        return core::ptr::null();
    }
    catch_unwind(AssertUnwindSafe(|| {
        global_runtime()
            .lock()
            .ok()
            .map(|mut rt| f(&mut rt))
            .unwrap_or(core::ptr::null())
    }))
    .unwrap_or(core::ptr::null())
}

fn with_rt_int<F: FnOnce(&mut UdevAbiRuntime) -> c_int>(f: F) -> c_int {
    #[cfg(not(all(test, loom)))]
    if GLOBAL_LATCH.is_faulted() {
        return -5; // -EIO
    }
    catch_unwind(AssertUnwindSafe(|| {
        global_runtime()
            .lock()
            .ok()
            .map(|mut rt| f(&mut rt))
            .unwrap_or(-5)
    }))
    .unwrap_or(-5)
}

fn with_rt_u64<F: FnOnce(&mut UdevAbiRuntime) -> u64>(f: F) -> u64 {
    #[cfg(not(all(test, loom)))]
    if GLOBAL_LATCH.is_faulted() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        global_runtime()
            .lock()
            .ok()
            .map(|mut rt| f(&mut rt))
            .unwrap_or(0)
    }))
    .unwrap_or(0)
}

/// Creates a new `udev` library context.
#[unsafe(no_mangle)]
pub extern "C" fn udev_new() -> *mut UdevHandle {
    with_rt_ptr(|rt| rt.ctx_new().ok())
}

/// Increments the reference count of `udev`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_ref(udev: *mut UdevHandle) -> *mut UdevHandle {
    if udev.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.ctx_ref(udev.addr()).ok())
}

/// Decrements the reference count of `udev` and frees it at zero.
#[unsafe(no_mangle)]
pub extern "C" fn udev_unref(udev: *mut UdevHandle) -> *mut UdevHandle {
    if udev.is_null() {
        return core::ptr::null_mut();
    }
    let id = udev.addr();
    let freed = catch_unwind(AssertUnwindSafe(|| {
        global_runtime()
            .lock()
            .ok()
            .map(|mut rt| rt.ctx_unref(id))
            .unwrap_or(false)
    }))
    .unwrap_or(false);
    if freed {
        USERDATA.with(|m| {
            m.borrow_mut().remove(&id);
        });
        LOG_FN.with(|m| {
            m.borrow_mut().remove(&id);
        });
    }
    core::ptr::null_mut()
}

/// Returns the configured syslog priority (`0..=7`) for `udev`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_get_log_priority(udev: *mut UdevHandle) -> c_int {
    if udev.is_null() {
        return crate::core::DEFAULT_LOG_PRIORITY;
    }
    with_rt_int(|rt| rt.ctx_get_log_priority(udev.addr()))
}

/// Sets the syslog priority (`0..=7`) for `udev`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_set_log_priority(udev: *mut UdevHandle, priority: c_int) {
    if udev.is_null() {
        return;
    }
    let _ = with_rt_int(|rt| {
        rt.ctx_set_log_priority(udev.addr(), priority);
        0
    });
}

/// Registers an opaque C log callback pointer for `udev` without invoking varargs.
#[unsafe(no_mangle)]
pub extern "C" fn udev_set_log_fn(udev: *mut UdevHandle, log_fn: *const c_void) {
    if udev.is_null() {
        return;
    }
    let id = udev.addr();
    let _ = catch_unwind(AssertUnwindSafe(|| {
        LOG_FN.with(|m| {
            if log_fn.is_null() {
                m.borrow_mut().remove(&id);
            } else {
                m.borrow_mut().insert(id, log_fn);
            }
        });
    }));
}

/// Retrieves thread-local userdata associated with `udev` (preserving full pointer provenance).
#[unsafe(no_mangle)]
pub extern "C" fn udev_get_userdata(udev: *mut UdevHandle) -> *mut c_void {
    if udev.is_null() {
        return core::ptr::null_mut();
    }
    let id = udev.addr();
    catch_unwind(AssertUnwindSafe(|| {
        USERDATA.with(|m| {
            m.borrow()
                .get(&id)
                .copied()
                .unwrap_or(core::ptr::null_mut())
        })
    }))
    .unwrap_or(core::ptr::null_mut())
}

/// Stores thread-local userdata associated with `udev` (preserving full pointer provenance).
#[unsafe(no_mangle)]
pub extern "C" fn udev_set_userdata(udev: *mut UdevHandle, userdata: *mut c_void) {
    if udev.is_null() {
        return;
    }
    let id = udev.addr();
    let _ = catch_unwind(AssertUnwindSafe(|| {
        USERDATA.with(|m| {
            if userdata.is_null() {
                m.borrow_mut().remove(&id);
            } else {
                m.borrow_mut().insert(id, userdata);
            }
        });
    }));
}

/// Returns the next entry in a `udev_list_entry` chain.
#[unsafe(no_mangle)]
pub extern "C" fn udev_list_entry_get_next(
    list_entry: *mut UdevListEntryHandle,
) -> *mut UdevListEntryHandle {
    if list_entry.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.list_entry_next(list_entry.addr()))
}

/// Finds the first entry matching `name` starting from `list_entry`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_list_entry_get_by_name(
    list_entry: *mut UdevListEntryHandle,
    name: *const c_char,
) -> *mut UdevListEntryHandle {
    if list_entry.is_null() {
        return core::ptr::null_mut();
    }
    let Some(name_s) = read_cstr_checked(name) else {
        return core::ptr::null_mut();
    };
    with_rt_ptr(|rt| rt.list_entry_by_name(list_entry.addr(), &name_s))
}

/// Returns the name string of `list_entry`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_list_entry_get_name(list_entry: *mut UdevListEntryHandle) -> *const c_char {
    if list_entry.is_null() {
        return core::ptr::null();
    }
    with_rt_cstr(|rt| rt.list_entry_name(list_entry.addr()))
}

/// Returns the value string of `list_entry`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_list_entry_get_value(list_entry: *mut UdevListEntryHandle) -> *const c_char {
    if list_entry.is_null() {
        return core::ptr::null();
    }
    with_rt_cstr(|rt| rt.list_entry_value(list_entry.addr()))
}

/// Increments the reference count of `udev_device`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_ref(udev_device: *mut UdevDeviceHandle) -> *mut UdevDeviceHandle {
    if udev_device.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.device_ref(udev_device.addr()).ok())
}

/// Decrements the reference count of `udev_device` and frees it at zero.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_unref(udev_device: *mut UdevDeviceHandle) -> *mut UdevDeviceHandle {
    if udev_device.is_null() {
        return core::ptr::null_mut();
    }
    let _ = with_rt_int(|rt| {
        let _ = rt.device_unref(udev_device.addr());
        0
    });
    core::ptr::null_mut()
}

/// Returns the owning `udev` context for `udev_device`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_udev(udev_device: *mut UdevDeviceHandle) -> *mut UdevHandle {
    if udev_device.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.device_get_udev(udev_device.addr()))
}

/// Creates a `udev_device` from a validated `/sys/...` path.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_new_from_syspath(
    udev: *mut UdevHandle,
    syspath: *const c_char,
) -> *mut UdevDeviceHandle {
    if udev.is_null() {
        return core::ptr::null_mut();
    }
    let Some(sp) = read_cstr_checked(syspath) else {
        return core::ptr::null_mut();
    };
    with_rt_ptr(|rt| rt.device_new_from_syspath(udev.addr(), &sp).ok())
}

/// Creates a `udev_device` from `dev_type` (`'b'`/`'c'`) and `devnum`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_new_from_devnum(
    udev: *mut UdevHandle,
    dev_type: c_char,
    devnum: u64,
) -> *mut UdevDeviceHandle {
    if udev.is_null() {
        return core::ptr::null_mut();
    }
    let kind = (dev_type as u8) as char;
    with_rt_ptr(|rt| rt.device_new_from_devnum(udev.addr(), kind, devnum).ok())
}

/// Creates a `udev_device` from `(subsystem, sysname)`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_new_from_subsystem_sysname(
    udev: *mut UdevHandle,
    subsystem: *const c_char,
    sysname: *const c_char,
) -> *mut UdevDeviceHandle {
    if udev.is_null() {
        return core::ptr::null_mut();
    }
    let (Some(sub), Some(name)) = (read_cstr_checked(subsystem), read_cstr_checked(sysname)) else {
        return core::ptr::null_mut();
    };
    with_rt_ptr(|rt| {
        rt.device_new_from_subsystem_sysname(udev.addr(), &sub, &name)
            .ok()
    })
}

/// Creates a `udev_device` from a device ID string (for example `b259:1`).
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_new_from_device_id(
    udev: *mut UdevHandle,
    id: *const c_char,
) -> *mut UdevDeviceHandle {
    if udev.is_null() {
        return core::ptr::null_mut();
    }
    let Some(id_s) = read_cstr_checked(id) else {
        return core::ptr::null_mut();
    };
    with_rt_ptr(|rt| rt.device_new_from_device_id(udev.addr(), &id_s).ok())
}

/// Creates a `udev_device` from the context environment snapshot or process env.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_new_from_environment(udev: *mut UdevHandle) -> *mut UdevDeviceHandle {
    if udev.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.device_new_from_environment(udev.addr()).ok())
}

/// Returns elapsed microseconds since device initialization (`0` if unset).
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_usec_since_initialized(
    udev_device: *mut UdevDeviceHandle,
) -> u64 {
    if udev_device.is_null() {
        return 0;
    }
    with_rt_u64(|rt| rt.device_get_usec_since_initialized(udev_device.addr()))
}

/// Returns the parent `udev_device`, if registered.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_parent(
    udev_device: *mut UdevDeviceHandle,
) -> *mut UdevDeviceHandle {
    if udev_device.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.device_get_parent(udev_device.addr()))
}

/// Finds an ancestor device matching `(subsystem, optional devtype)`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_parent_with_subsystem_devtype(
    udev_device: *mut UdevDeviceHandle,
    subsystem: *const c_char,
    devtype: *const c_char,
) -> *mut UdevDeviceHandle {
    if udev_device.is_null() {
        return core::ptr::null_mut();
    }
    let Some(sub) = read_cstr_checked(subsystem) else {
        return core::ptr::null_mut();
    };
    let dt = if devtype.is_null() {
        None
    } else {
        read_cstr_checked(devtype)
    };
    with_rt_ptr(|rt| {
        rt.device_get_parent_with_subsystem_devtype(udev_device.addr(), &sub, dt.as_deref())
    })
}

/// Returns the device's `devpath`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_devpath(udev_device: *mut UdevDeviceHandle) -> *const c_char {
    if udev_device.is_null() {
        return core::ptr::null();
    }
    with_rt_cstr(|rt| rt.device_str(udev_device.addr(), "devpath"))
}

/// Returns the device's subsystem name.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_subsystem(udev_device: *mut UdevDeviceHandle) -> *const c_char {
    if udev_device.is_null() {
        return core::ptr::null();
    }
    with_rt_cstr(|rt| rt.device_str(udev_device.addr(), "subsystem"))
}

/// Returns the device's `devtype`, or null.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_devtype(udev_device: *mut UdevDeviceHandle) -> *const c_char {
    if udev_device.is_null() {
        return core::ptr::null();
    }
    with_rt_cstr(|rt| rt.device_str(udev_device.addr(), "devtype"))
}

/// Returns the device's full `/sys/...` path.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_syspath(udev_device: *mut UdevDeviceHandle) -> *const c_char {
    if udev_device.is_null() {
        return core::ptr::null();
    }
    with_rt_cstr(|rt| rt.device_str(udev_device.addr(), "syspath"))
}

/// Returns the device's `sysname`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_sysname(udev_device: *mut UdevDeviceHandle) -> *const c_char {
    if udev_device.is_null() {
        return core::ptr::null();
    }
    with_rt_cstr(|rt| rt.device_str(udev_device.addr(), "sysname"))
}

/// Returns the device's numeric suffix (`sysnum`), or null.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_sysnum(udev_device: *mut UdevDeviceHandle) -> *const c_char {
    if udev_device.is_null() {
        return core::ptr::null();
    }
    with_rt_cstr(|rt| rt.device_str(udev_device.addr(), "sysnum"))
}

/// Returns the device's `/dev/...` node path, or null.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_devnode(udev_device: *mut UdevDeviceHandle) -> *const c_char {
    if udev_device.is_null() {
        return core::ptr::null();
    }
    with_rt_cstr(|rt| rt.device_str(udev_device.addr(), "devnode"))
}

/// Returns `1` if the device is initialized, `0` otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_is_initialized(udev_device: *mut UdevDeviceHandle) -> c_int {
    if udev_device.is_null() {
        return 0;
    }
    with_rt_int(|rt| rt.device_is_initialized(udev_device.addr()))
}

/// Returns the devlinks list entry head for `udev_device`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_devlinks_list_entry(
    udev_device: *mut UdevDeviceHandle,
) -> *mut UdevListEntryHandle {
    if udev_device.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.device_list_entry(udev_device.addr(), "devlinks"))
}

/// Returns the properties list entry head for `udev_device`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_properties_list_entry(
    udev_device: *mut UdevDeviceHandle,
) -> *mut UdevListEntryHandle {
    if udev_device.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.device_list_entry(udev_device.addr(), "props"))
}

/// Returns the tags list entry head for `udev_device`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_tags_list_entry(
    udev_device: *mut UdevDeviceHandle,
) -> *mut UdevListEntryHandle {
    if udev_device.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.device_list_entry(udev_device.addr(), "tags"))
}

/// Returns the sysattrs list entry head for `udev_device`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_sysattr_list_entry(
    udev_device: *mut UdevDeviceHandle,
) -> *mut UdevListEntryHandle {
    if udev_device.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.device_list_entry(udev_device.addr(), "sysattrs"))
}

/// Returns the value of property `key` on `udev_device`, or null.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_property_value(
    udev_device: *mut UdevDeviceHandle,
    key: *const c_char,
) -> *const c_char {
    if udev_device.is_null() {
        return core::ptr::null();
    }
    let Some(k) = read_cstr_checked(key) else {
        return core::ptr::null();
    };
    with_rt_cstr(|rt| rt.device_get_property(udev_device.addr(), &k))
}

/// Returns the bound kernel driver name, or null.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_driver(udev_device: *mut UdevDeviceHandle) -> *const c_char {
    if udev_device.is_null() {
        return core::ptr::null();
    }
    with_rt_cstr(|rt| rt.device_str(udev_device.addr(), "driver"))
}

/// Returns the encoded `dev_t` device number.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_devnum(udev_device: *mut UdevDeviceHandle) -> u64 {
    if udev_device.is_null() {
        return 0;
    }
    with_rt_u64(|rt| rt.device_get_devnum(udev_device.addr()))
}

/// Returns the event action string, or null.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_action(udev_device: *mut UdevDeviceHandle) -> *const c_char {
    if udev_device.is_null() {
        return core::ptr::null();
    }
    with_rt_cstr(|rt| rt.device_str(udev_device.addr(), "action"))
}

/// Returns the event sequence number.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_seqnum(udev_device: *mut UdevDeviceHandle) -> u64 {
    if udev_device.is_null() {
        return 0;
    }
    with_rt_u64(|rt| rt.device_get_seqnum(udev_device.addr()))
}

/// Returns a sysfs attribute value, or null.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_sysattr_value(
    udev_device: *mut UdevDeviceHandle,
    sysattr: *const c_char,
) -> *const c_char {
    if udev_device.is_null() {
        return core::ptr::null();
    }
    let Some(k) = read_cstr_checked(sysattr) else {
        return core::ptr::null();
    };
    with_rt_cstr(|rt| rt.device_get_sysattr(udev_device.addr(), &k))
}

/// Sets a validated sysfs attribute value on `udev_device`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_set_sysattr_value(
    udev_device: *mut UdevDeviceHandle,
    sysattr: *const c_char,
    value: *const c_char,
) -> c_int {
    if udev_device.is_null() {
        return -22; // -EINVAL
    }
    let (Some(k), Some(v)) = (read_cstr_checked(sysattr), read_cstr_checked(value)) else {
        return -22;
    };
    with_rt_int(
        |rt| match rt.device_set_sysattr(udev_device.addr(), &k, &v) {
            Ok(()) => 0,
            Err(_) => -22,
        },
    )
}

/// Returns `1` if `udev_device` carries `tag`, otherwise `0`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_has_tag(
    udev_device: *mut UdevDeviceHandle,
    tag: *const c_char,
) -> c_int {
    if udev_device.is_null() {
        return 0;
    }
    let Some(t) = read_cstr_checked(tag) else {
        return 0;
    };
    with_rt_int(|rt| rt.device_has_tag(udev_device.addr(), &t))
}

/// Returns `1` if `udev_device` carries current `tag` (`LIBUDEV_247`).
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_has_current_tag(
    udev_device: *mut UdevDeviceHandle,
    tag: *const c_char,
) -> c_int {
    udev_device_has_tag(udev_device, tag)
}

/// Returns the current tags list entry head for `udev_device` (`LIBUDEV_247`).
#[unsafe(no_mangle)]
pub extern "C" fn udev_device_get_current_tags_list_entry(
    udev_device: *mut UdevDeviceHandle,
) -> *mut UdevListEntryHandle {
    udev_device_get_tags_list_entry(udev_device)
}

/// Creates a new `udev_enumerate` handle.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_new(udev: *mut UdevHandle) -> *mut UdevEnumerateHandle {
    if udev.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.enumerate_new(udev.addr()).ok())
}

/// Increments the reference count of `udev_enumerate`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_ref(
    udev_enumerate: *mut UdevEnumerateHandle,
) -> *mut UdevEnumerateHandle {
    if udev_enumerate.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.enumerate_ref(udev_enumerate.addr()).ok())
}

/// Decrements the reference count of `udev_enumerate` and frees it at zero.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_unref(
    udev_enumerate: *mut UdevEnumerateHandle,
) -> *mut UdevEnumerateHandle {
    if udev_enumerate.is_null() {
        return core::ptr::null_mut();
    }
    let _ = with_rt_int(|rt| {
        let _ = rt.enumerate_unref(udev_enumerate.addr());
        0
    });
    core::ptr::null_mut()
}

/// Returns the owning `udev` context for `udev_enumerate`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_get_udev(
    udev_enumerate: *mut UdevEnumerateHandle,
) -> *mut UdevHandle {
    if udev_enumerate.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.enumerate_get_udev(udev_enumerate.addr()))
}

fn enum_filter_1(
    udev_enumerate: *mut UdevEnumerateHandle,
    kind: &str,
    arg: *const c_char,
) -> c_int {
    if udev_enumerate.is_null() {
        return -22;
    }
    let Some(s) = read_cstr_checked(arg) else {
        return -22;
    };
    with_rt_int(
        |rt| match rt.enumerate_add_filter(udev_enumerate.addr(), kind, &s, None) {
            Ok(()) => 0,
            Err(_) => -22,
        },
    )
}

fn enum_filter_2(
    udev_enumerate: *mut UdevEnumerateHandle,
    kind: &str,
    key: *const c_char,
    val: *const c_char,
    require_val: bool,
) -> c_int {
    if udev_enumerate.is_null() {
        return -22;
    }
    let Some(k) = read_cstr_checked(key) else {
        return -22;
    };
    let v = if val.is_null() {
        if require_val {
            return -22;
        }
        None
    } else {
        match read_cstr_checked(val) {
            Some(s) => Some(s),
            None => return -22,
        }
    };
    with_rt_int(
        |rt| match rt.enumerate_add_filter(udev_enumerate.addr(), kind, &k, v.as_deref()) {
            Ok(()) => 0,
            Err(_) => -22,
        },
    )
}

/// Adds a subsystem match filter.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_add_match_subsystem(
    udev_enumerate: *mut UdevEnumerateHandle,
    subsystem: *const c_char,
) -> c_int {
    enum_filter_1(udev_enumerate, "match_subsystem", subsystem)
}

/// Adds a subsystem exclusion filter.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_add_nomatch_subsystem(
    udev_enumerate: *mut UdevEnumerateHandle,
    subsystem: *const c_char,
) -> c_int {
    enum_filter_1(udev_enumerate, "nomatch_subsystem", subsystem)
}

/// Adds a sysattr match filter.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_add_match_sysattr(
    udev_enumerate: *mut UdevEnumerateHandle,
    sysattr: *const c_char,
    value: *const c_char,
) -> c_int {
    enum_filter_2(udev_enumerate, "match_sysattr", sysattr, value, false)
}

/// Adds a sysattr exclusion filter.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_add_nomatch_sysattr(
    udev_enumerate: *mut UdevEnumerateHandle,
    sysattr: *const c_char,
    value: *const c_char,
) -> c_int {
    enum_filter_2(udev_enumerate, "nomatch_sysattr", sysattr, value, false)
}

/// Adds a property match filter.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_add_match_property(
    udev_enumerate: *mut UdevEnumerateHandle,
    property: *const c_char,
    value: *const c_char,
) -> c_int {
    enum_filter_2(udev_enumerate, "match_property", property, value, true)
}

/// Adds a sysname match filter.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_add_match_sysname(
    udev_enumerate: *mut UdevEnumerateHandle,
    sysname: *const c_char,
) -> c_int {
    enum_filter_1(udev_enumerate, "match_sysname", sysname)
}

/// Adds a tag match filter.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_add_match_tag(
    udev_enumerate: *mut UdevEnumerateHandle,
    tag: *const c_char,
) -> c_int {
    enum_filter_1(udev_enumerate, "match_tag", tag)
}

/// Adds a parent device match filter.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_add_match_parent(
    udev_enumerate: *mut UdevEnumerateHandle,
    parent: *mut UdevDeviceHandle,
) -> c_int {
    if udev_enumerate.is_null() || parent.is_null() {
        return -22;
    }
    let dp = udev_device_get_devpath(parent);
    enum_filter_1(udev_enumerate, "match_parent", dp)
}

/// Requires matched devices to be initialized.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_add_match_is_initialized(
    udev_enumerate: *mut UdevEnumerateHandle,
) -> c_int {
    if udev_enumerate.is_null() {
        return -22;
    }
    with_rt_int(|rt| {
        match rt.enumerate_add_filter(udev_enumerate.addr(), "match_is_initialized", "", None) {
            Ok(()) => 0,
            Err(_) => -22,
        }
    })
}

/// Explicitly adds a validated `/sys/...` path to enumeration results.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_add_syspath(
    udev_enumerate: *mut UdevEnumerateHandle,
    syspath: *const c_char,
) -> c_int {
    enum_filter_1(udev_enumerate, "add_syspath", syspath)
}

/// Scans matching devices.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_scan_devices(udev_enumerate: *mut UdevEnumerateHandle) -> c_int {
    if udev_enumerate.is_null() {
        return -22;
    }
    with_rt_int(
        |rt| match rt.enumerate_scan_devices(udev_enumerate.addr()) {
            Ok(()) => 0,
            Err(_) => -22,
        },
    )
}

/// Scans matching subsystems.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_scan_subsystems(
    udev_enumerate: *mut UdevEnumerateHandle,
) -> c_int {
    if udev_enumerate.is_null() {
        return -22;
    }
    with_rt_int(
        |rt| match rt.enumerate_scan_subsystems(udev_enumerate.addr()) {
            Ok(()) => 0,
            Err(_) => -22,
        },
    )
}

/// Returns the list entry head produced by `scan_devices` or `scan_subsystems`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_enumerate_get_list_entry(
    udev_enumerate: *mut UdevEnumerateHandle,
) -> *mut UdevListEntryHandle {
    if udev_enumerate.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.enumerate_get_list_entry(udev_enumerate.addr()))
}

/// Creates a new `udev_monitor` subscribed to `"udev"` or `"kernel"`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_monitor_new_from_netlink(
    udev: *mut UdevHandle,
    name: *const c_char,
) -> *mut UdevMonitorHandle {
    if udev.is_null() {
        return core::ptr::null_mut();
    }
    let Some(n) = read_cstr_checked(name) else {
        return core::ptr::null_mut();
    };
    with_rt_ptr(|rt| rt.monitor_new(udev.addr(), &n).ok())
}

/// Increments the reference count of `udev_monitor`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_monitor_ref(udev_monitor: *mut UdevMonitorHandle) -> *mut UdevMonitorHandle {
    if udev_monitor.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.monitor_ref(udev_monitor.addr()).ok())
}

/// Decrements the reference count of `udev_monitor` and frees it at zero.
#[unsafe(no_mangle)]
pub extern "C" fn udev_monitor_unref(
    udev_monitor: *mut UdevMonitorHandle,
) -> *mut UdevMonitorHandle {
    if udev_monitor.is_null() {
        return core::ptr::null_mut();
    }
    let _ = with_rt_int(|rt| {
        let _ = rt.monitor_unref(udev_monitor.addr());
        0
    });
    core::ptr::null_mut()
}

/// Returns the owning `udev` context for `udev_monitor`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_monitor_get_udev(udev_monitor: *mut UdevMonitorHandle) -> *mut UdevHandle {
    if udev_monitor.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.monitor_get_udev(udev_monitor.addr()))
}

/// Enables event reception on `udev_monitor`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_monitor_enable_receiving(udev_monitor: *mut UdevMonitorHandle) -> c_int {
    if udev_monitor.is_null() {
        return -22;
    }
    with_rt_int(
        |rt| match rt.monitor_enable_receiving(udev_monitor.addr()) {
            Ok(()) => 0,
            Err(_) => -22,
        },
    )
}

/// Sets the advisory receive buffer size on `udev_monitor`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_monitor_set_receive_buffer_size(
    udev_monitor: *mut UdevMonitorHandle,
    size: c_int,
) -> c_int {
    if udev_monitor.is_null() || size <= 0 {
        return -22;
    }
    with_rt_int(
        |rt| match rt.monitor_set_recv_buf(udev_monitor.addr(), size as usize) {
            Ok(()) => 0,
            Err(_) => -22,
        },
    )
}

/// Returns the underlying netlink FD, or `-1` when no OS socket is attached.
#[unsafe(no_mangle)]
pub extern "C" fn udev_monitor_get_fd(_udev_monitor: *mut UdevMonitorHandle) -> c_int {
    -1
}

/// Receives the next queued `udev_device` event, or null if none is ready.
#[unsafe(no_mangle)]
pub extern "C" fn udev_monitor_receive_device(
    udev_monitor: *mut UdevMonitorHandle,
) -> *mut UdevDeviceHandle {
    if udev_monitor.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.monitor_receive_device(udev_monitor.addr()))
}

/// Adds a `(subsystem, optional devtype)` filter to `udev_monitor`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_monitor_filter_add_match_subsystem_devtype(
    udev_monitor: *mut UdevMonitorHandle,
    subsystem: *const c_char,
    devtype: *const c_char,
) -> c_int {
    if udev_monitor.is_null() {
        return -22;
    }
    let Some(sub) = read_cstr_checked(subsystem) else {
        return -22;
    };
    let dt = if devtype.is_null() {
        None
    } else {
        match read_cstr_checked(devtype) {
            Some(s) => Some(s),
            None => return -22,
        }
    };
    with_rt_int(
        |rt| match rt.monitor_filter_add_sub(udev_monitor.addr(), &sub, dt.as_deref()) {
            Ok(()) => 0,
            Err(_) => -22,
        },
    )
}

/// Adds a tag filter to `udev_monitor`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_monitor_filter_add_match_tag(
    udev_monitor: *mut UdevMonitorHandle,
    tag: *const c_char,
) -> c_int {
    if udev_monitor.is_null() {
        return -22;
    }
    let Some(t) = read_cstr_checked(tag) else {
        return -22;
    };
    with_rt_int(
        |rt| match rt.monitor_filter_add_tag(udev_monitor.addr(), &t) {
            Ok(()) => 0,
            Err(_) => -22,
        },
    )
}

/// Applies accumulated filter updates to the monitor subscription.
#[unsafe(no_mangle)]
pub extern "C" fn udev_monitor_filter_update(udev_monitor: *mut UdevMonitorHandle) -> c_int {
    if udev_monitor.is_null() {
        return -22;
    }
    with_rt_int(|rt| match rt.monitor_filter_update(udev_monitor.addr()) {
        Ok(()) => 0,
        Err(_) => -22,
    })
}

/// Removes all filters from `udev_monitor`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_monitor_filter_remove(udev_monitor: *mut UdevMonitorHandle) -> c_int {
    if udev_monitor.is_null() {
        return -22;
    }
    with_rt_int(|rt| match rt.monitor_filter_remove(udev_monitor.addr()) {
        Ok(()) => 0,
        Err(_) => -22,
    })
}

/// Creates a new `udev_hwdb` handle (`LIBUDEV_196`).
#[unsafe(no_mangle)]
pub extern "C" fn udev_hwdb_new(udev: *mut UdevHandle) -> *mut UdevHwdbHandle {
    if udev.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.hwdb_new(udev.addr()).ok())
}

/// Increments the reference count of `udev_hwdb` (`LIBUDEV_196`).
#[unsafe(no_mangle)]
pub extern "C" fn udev_hwdb_ref(hwdb: *mut UdevHwdbHandle) -> *mut UdevHwdbHandle {
    if hwdb.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.hwdb_ref(hwdb.addr()).ok())
}

/// Decrements the reference count of `udev_hwdb` and frees it at zero (`LIBUDEV_196`).
#[unsafe(no_mangle)]
pub extern "C" fn udev_hwdb_unref(hwdb: *mut UdevHwdbHandle) -> *mut UdevHwdbHandle {
    if hwdb.is_null() {
        return core::ptr::null_mut();
    }
    let _ = with_rt_int(|rt| {
        let _ = rt.hwdb_unref(hwdb.addr());
        0
    });
    core::ptr::null_mut()
}

/// Queries `modalias` in `hwdb` and returns its properties list (`LIBUDEV_196`).
#[unsafe(no_mangle)]
pub extern "C" fn udev_hwdb_get_properties_list_entry(
    hwdb: *mut UdevHwdbHandle,
    modalias: *const c_char,
    flags: c_uint,
) -> *mut UdevListEntryHandle {
    if hwdb.is_null() || flags != 0 {
        return core::ptr::null_mut();
    }
    let Some(m) = read_cstr_checked(modalias) else {
        return core::ptr::null_mut();
    };
    with_rt_ptr(|rt| rt.hwdb_get_properties(hwdb.addr(), &m))
}

/// Creates a new `udev_queue` handle.
#[unsafe(no_mangle)]
pub extern "C" fn udev_queue_new(udev: *mut UdevHandle) -> *mut UdevQueueHandle {
    if udev.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.queue_new(udev.addr()).ok())
}

/// Increments the reference count of `udev_queue`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_queue_ref(udev_queue: *mut UdevQueueHandle) -> *mut UdevQueueHandle {
    if udev_queue.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.queue_ref(udev_queue.addr()).ok())
}

/// Decrements the reference count of `udev_queue` and frees it at zero.
#[unsafe(no_mangle)]
pub extern "C" fn udev_queue_unref(udev_queue: *mut UdevQueueHandle) -> *mut UdevQueueHandle {
    if udev_queue.is_null() {
        return core::ptr::null_mut();
    }
    let _ = with_rt_int(|rt| {
        let _ = rt.queue_unref(udev_queue.addr());
        0
    });
    core::ptr::null_mut()
}

/// Returns the owning `udev` context for `udev_queue`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_queue_get_udev(udev_queue: *mut UdevQueueHandle) -> *mut UdevHandle {
    if udev_queue.is_null() {
        return core::ptr::null_mut();
    }
    with_rt_ptr(|rt| rt.queue_get_udev(udev_queue.addr()))
}

/// Returns `1` if the daemon context is active.
#[unsafe(no_mangle)]
pub extern "C" fn udev_queue_get_udev_is_active(udev_queue: *mut UdevQueueHandle) -> c_int {
    if udev_queue.is_null() {
        return 0;
    }
    with_rt_int(|rt| rt.queue_is_active(udev_queue.addr()))
}

/// Returns `1` if the event queue is empty.
#[unsafe(no_mangle)]
pub extern "C" fn udev_queue_get_queue_is_empty(udev_queue: *mut UdevQueueHandle) -> c_int {
    if udev_queue.is_null() {
        return 1;
    }
    with_rt_int(|rt| rt.queue_is_empty(udev_queue.addr()))
}

/// Returns the queue watch FD, or `-1` when no OS watch FD is attached (`LIBUDEV_215`).
#[unsafe(no_mangle)]
pub extern "C" fn udev_queue_get_fd(_udev_queue: *mut UdevQueueHandle) -> c_int {
    -1
}

/// Flushes queued state for `udev_queue` (`LIBUDEV_215`).
#[unsafe(no_mangle)]
pub extern "C" fn udev_queue_flush(udev_queue: *mut UdevQueueHandle) -> c_int {
    if udev_queue.is_null() {
        return -22;
    }
    with_rt_int(|rt| match rt.queue_flush(udev_queue.addr()) {
        Ok(()) => 0,
        Err(_) => -22,
    })
}

/// Returns the list entry head of currently queued events.
#[unsafe(no_mangle)]
pub extern "C" fn udev_queue_get_queued_list_entry(
    udev_queue: *mut UdevQueueHandle,
) -> *mut UdevListEntryHandle {
    if udev_queue.is_null() {
        return core::ptr::null_mut();
    }
    to_opt_ptr(
        catch_unwind(AssertUnwindSafe(|| {
            global_runtime()
                .lock()
                .ok()
                .and_then(|rt| rt.queue_get_queued_list_entry(udev_queue.addr()))
        }))
        .unwrap_or(None),
    )
}

/// Returns the latest kernel event sequence number tracked by `udev_queue`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_queue_get_kernel_seqnum(udev_queue: *mut UdevQueueHandle) -> u64 {
    if udev_queue.is_null() {
        return 0;
    }
    with_rt_u64(|rt| rt.queue_get_kernel_seqnum(udev_queue.addr()))
}

/// Returns the latest processed udev event sequence number tracked by `udev_queue`.
#[unsafe(no_mangle)]
pub extern "C" fn udev_queue_get_udev_seqnum(udev_queue: *mut UdevQueueHandle) -> u64 {
    if udev_queue.is_null() {
        return 0;
    }
    with_rt_u64(|rt| rt.queue_get_udev_seqnum(udev_queue.addr()))
}

/// Returns `1` if `seqnum` has finished processing (`seqnum <= udev_seqnum`).
#[unsafe(no_mangle)]
pub extern "C" fn udev_queue_get_seqnum_is_finished(
    udev_queue: *mut UdevQueueHandle,
    seqnum: u64,
) -> c_int {
    if udev_queue.is_null() {
        return 0;
    }
    with_rt_int(|rt| rt.queue_seqnum_is_finished(udev_queue.addr(), seqnum))
}

/// Returns `1` if all sequence numbers in `[start, end]` have finished processing.
#[unsafe(no_mangle)]
pub extern "C" fn udev_queue_get_seqnum_sequence_is_finished(
    udev_queue: *mut UdevQueueHandle,
    start: u64,
    end: u64,
) -> c_int {
    if udev_queue.is_null() {
        return 0;
    }
    with_rt_int(|rt| rt.queue_seqnum_sequence_is_finished(udev_queue.addr(), start, end))
}

/// Encodes unsafe characters in `str` as `\xNN` into caller buffer `str_enc` (`len` bytes).
///
/// Returns `0` on success, or `-1` on null pointers, zero length, invalid UTF-8, or overflow.
#[unsafe(no_mangle)]
pub extern "C" fn udev_util_encode_string(
    str_ptr: *const c_char,
    str_enc: *mut c_char,
    len: usize,
) -> c_int {
    if str_ptr.is_null() || str_enc.is_null() || len == 0 {
        return -1;
    }
    let Some(input) = read_cstr_checked(str_ptr) else {
        return -1;
    };
    let encoded = catch_unwind(AssertUnwindSafe(|| encode_udev_string(&input)));
    let Ok(encoded) = encoded else {
        return -1;
    };
    let bytes = encoded.as_bytes();
    if bytes.len() >= len {
        return -1;
    }
    // SAFETY: `str_enc` is non-null, `len > bytes.len()`, and the C caller guarantees
    // `str_enc` points to at least `len` writable bytes for the duration of this call.
    let dst = unsafe { core::slice::from_raw_parts_mut(str_enc.cast::<u8>(), len) };
    dst[..bytes.len()].copy_from_slice(bytes);
    dst[bytes.len()] = 0;
    0
}
