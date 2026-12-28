//! Integration tests exercising the `libudev.so.1` C-ABI shim (Miri-safe).

use core::ffi::{CStr, c_void};
use std::collections::BTreeMap;
use std::ffi::CString;

use elysian_libudev_abi::{LIBUDEV_SONAME, core::global_runtime, ffi};
use elysian_udevd::{SysfsDevice, Uevent, UeventAction, makedev};

fn read_out(ptr: *const core::ffi::c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: pointer returned by `elysian-libudev-abi` points to a valid
    // NUL-terminated `CString` retained by the live owning handle.
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(str::to_string)
}

#[test]
fn libudev_ffi_full_lifecycle_and_null_guards() {
    assert_eq!(LIBUDEV_SONAME, "libudev.so.1");

    // NULL guards across all groups.
    assert!(ffi::udev_ref(core::ptr::null_mut()).is_null());
    assert!(ffi::udev_unref(core::ptr::null_mut()).is_null());
    assert!(ffi::udev_get_userdata(core::ptr::null_mut()).is_null());
    ffi::udev_set_userdata(core::ptr::null_mut(), core::ptr::null_mut());
    assert!(ffi::udev_device_new_from_syspath(core::ptr::null_mut(), core::ptr::null()).is_null());
    assert!(ffi::udev_device_get_syspath(core::ptr::null_mut()).is_null());
    assert_eq!(
        ffi::udev_device_get_is_initialized(core::ptr::null_mut()),
        0
    );
    assert_eq!(ffi::udev_device_get_devnum(core::ptr::null_mut()), 0);
    assert_eq!(
        ffi::udev_device_has_tag(core::ptr::null_mut(), core::ptr::null()),
        0
    );
    assert_eq!(ffi::udev_enumerate_scan_devices(core::ptr::null_mut()), -22);
    assert_eq!(ffi::udev_monitor_get_fd(core::ptr::null_mut()), -1);
    assert_eq!(ffi::udev_queue_get_fd(core::ptr::null_mut()), -1);
    assert_eq!(ffi::udev_queue_get_queue_is_empty(core::ptr::null_mut()), 1);
    assert!(ffi::udev_hwdb_new(core::ptr::null_mut()).is_null());

    // Create context + userdata round-trip preserving pointer provenance.
    let ctx = ffi::udev_new();
    assert!(!ctx.is_null());
    let mut marker: u64 = 0x1234_5678;
    let marker_ptr = core::ptr::addr_of_mut!(marker).cast::<c_void>();
    ffi::udev_set_userdata(ctx, marker_ptr);
    assert_eq!(ffi::udev_get_userdata(ctx), marker_ptr);
    assert_eq!(ffi::udev_ref(ctx), ctx);

    // Populate synthetic parent + child device + HWDB entry via safe core API.
    let devt = makedev(259, 1);
    {
        let mut rt = global_runtime().lock().unwrap();
        let mut parent = SysfsDevice::new("/devices/pci0000:00", "pci").unwrap();
        parent.initialized = true;
        rt.register_device(ctx.addr(), parent).unwrap();

        let mut child = SysfsDevice::new("/devices/pci0000:00/nvme0n1", "block").unwrap();
        child.devtype = Some("disk".to_string());
        child.driver = Some("nvme".to_string());
        child.devnode = Some("nvme0n1".to_string());
        child.devnum = devt;
        child.initialized = true;
        child.tags.push("systemd".to_string());
        child.devlinks.push("disk/by-label/root".to_string());
        child
            .properties
            .insert("ID_BUS".to_string(), "nvme".to_string());
        child.set_sysattr("removable", "0").unwrap();
        rt.register_device(ctx.addr(), child).unwrap();

        let mut hw = BTreeMap::new();
        hw.insert("ID_VENDOR_FROM_DATABASE".to_string(), "Elysia".to_string());
        rt.register_hwdb(ctx.addr(), "pci:v00001234*", hw).unwrap();
    }

    // Device lookup by syspath, devnum, subsystem/sysname, device_id.
    let syspath = CString::new("/devices/pci0000:00/nvme0n1").unwrap();
    assert!(ffi::udev_device_new_from_syspath(ctx, syspath.as_ptr()).is_null());
    let full_sys = CString::new("/sys/devices/pci0000:00/nvme0n1").unwrap();
    let dev = ffi::udev_device_new_from_syspath(ctx, full_sys.as_ptr());
    assert!(!dev.is_null());
    assert_eq!(ffi::udev_device_get_udev(dev), ctx);
    assert_eq!(
        read_out(ffi::udev_device_get_subsystem(dev)).as_deref(),
        Some("block")
    );
    assert_eq!(
        read_out(ffi::udev_device_get_devtype(dev)).as_deref(),
        Some("disk")
    );
    assert_eq!(
        read_out(ffi::udev_device_get_sysname(dev)).as_deref(),
        Some("nvme0n1")
    );
    assert_eq!(
        read_out(ffi::udev_device_get_sysnum(dev)).as_deref(),
        Some("1")
    );
    assert_eq!(
        read_out(ffi::udev_device_get_devnode(dev)).as_deref(),
        Some("/dev/nvme0n1")
    );
    assert_eq!(
        read_out(ffi::udev_device_get_driver(dev)).as_deref(),
        Some("nvme")
    );
    assert_eq!(ffi::udev_device_get_devnum(dev), devt);
    assert_eq!(ffi::udev_device_get_is_initialized(dev), 1);

    let key_bus = CString::new("ID_BUS").unwrap();
    assert_eq!(
        read_out(ffi::udev_device_get_property_value(dev, key_bus.as_ptr())).as_deref(),
        Some("nvme")
    );
    let attr_rem = CString::new("removable").unwrap();
    assert_eq!(
        read_out(ffi::udev_device_get_sysattr_value(dev, attr_rem.as_ptr())).as_deref(),
        Some("0")
    );
    let attr_val = CString::new("1").unwrap();
    assert_eq!(
        ffi::udev_device_set_sysattr_value(dev, attr_rem.as_ptr(), attr_val.as_ptr()),
        0
    );
    assert_eq!(
        read_out(ffi::udev_device_get_sysattr_value(dev, attr_rem.as_ptr())).as_deref(),
        Some("1")
    );

    let tag = CString::new("systemd").unwrap();
    assert_eq!(ffi::udev_device_has_tag(dev, tag.as_ptr()), 1);
    assert_eq!(ffi::udev_device_has_current_tag(dev, tag.as_ptr()), 1);

    let props_head = ffi::udev_device_get_properties_list_entry(dev);
    let bus_entry = ffi::udev_list_entry_get_by_name(props_head, key_bus.as_ptr());
    assert!(!bus_entry.is_null());
    assert_eq!(
        read_out(ffi::udev_list_entry_get_value(bus_entry)).as_deref(),
        Some("nvme")
    );

    let parent = ffi::udev_device_get_parent(dev);
    assert!(!parent.is_null());
    assert_eq!(
        read_out(ffi::udev_device_get_subsystem(parent)).as_deref(),
        Some("pci")
    );
    let sub_pci = CString::new("pci").unwrap();
    let parent2 = ffi::udev_device_get_parent_with_subsystem_devtype(
        dev,
        sub_pci.as_ptr(),
        core::ptr::null(),
    );
    assert!(!parent2.is_null());
    ffi::udev_device_unref(parent2);
    ffi::udev_device_unref(parent);

    let dev_by_num = ffi::udev_device_new_from_devnum(ctx, b'b' as core::ffi::c_char, devt);
    assert!(!dev_by_num.is_null());
    ffi::udev_device_unref(dev_by_num);

    let sub_blk = CString::new("block").unwrap();
    let sn = CString::new("nvme0n1").unwrap();
    let dev_by_sub =
        ffi::udev_device_new_from_subsystem_sysname(ctx, sub_blk.as_ptr(), sn.as_ptr());
    assert!(!dev_by_sub.is_null());
    ffi::udev_device_unref(dev_by_sub);

    let dev_id = CString::new("b259:1").unwrap();
    let dev_by_id = ffi::udev_device_new_from_device_id(ctx, dev_id.as_ptr());
    assert!(!dev_by_id.is_null());
    ffi::udev_device_unref(dev_by_id);

    // Enumerate.
    let en = ffi::udev_enumerate_new(ctx);
    assert!(!en.is_null());
    assert_eq!(
        ffi::udev_enumerate_add_match_subsystem(en, sub_blk.as_ptr()),
        0
    );
    assert_eq!(ffi::udev_enumerate_add_match_is_initialized(en), 0);
    assert_eq!(ffi::udev_enumerate_scan_devices(en), 0);
    let e_head = ffi::udev_enumerate_get_list_entry(en);
    assert!(!e_head.is_null());
    assert_eq!(
        read_out(ffi::udev_list_entry_get_name(e_head)).as_deref(),
        Some("/sys/devices/pci0000:00/nvme0n1")
    );
    assert!(ffi::udev_list_entry_get_next(e_head).is_null());
    ffi::udev_enumerate_unref(en);

    // Monitor.
    let mon_name = CString::new("udev").unwrap();
    let mon = ffi::udev_monitor_new_from_netlink(ctx, mon_name.as_ptr());
    assert!(!mon.is_null());
    assert_eq!(
        ffi::udev_monitor_filter_add_match_subsystem_devtype(
            mon,
            sub_blk.as_ptr(),
            core::ptr::null()
        ),
        0
    );
    assert_eq!(ffi::udev_monitor_filter_update(mon), 0);
    assert_eq!(ffi::udev_monitor_set_receive_buffer_size(mon, 4096), 0);
    assert_eq!(ffi::udev_monitor_enable_receiving(mon), 0);
    {
        let mut rt = global_runtime().lock().unwrap();
        let ev = Uevent::new(
            UeventAction::Change,
            "/devices/pci0000:00/nvme0n1",
            "block",
            99,
        )
        .unwrap();
        let (delivered, dropped) = rt.publish_uevent(ctx.addr(), &ev).unwrap();
        assert_eq!((delivered, dropped), (1, 0));
    }
    let rx = ffi::udev_monitor_receive_device(mon);
    assert!(!rx.is_null());
    assert_eq!(
        read_out(ffi::udev_device_get_action(rx)).as_deref(),
        Some("change")
    );
    assert_eq!(ffi::udev_device_get_seqnum(rx), 99);
    ffi::udev_device_unref(rx);
    ffi::udev_monitor_unref(mon);

    // HWDB (`LIBUDEV_196`).
    let hwdb = ffi::udev_hwdb_new(ctx);
    assert!(!hwdb.is_null());
    let modalias = CString::new("pci:v00001234d00005678").unwrap();
    assert!(ffi::udev_hwdb_get_properties_list_entry(hwdb, modalias.as_ptr(), 1).is_null());
    let hw_head = ffi::udev_hwdb_get_properties_list_entry(hwdb, modalias.as_ptr(), 0);
    assert!(!hw_head.is_null());
    let hw_k = CString::new("ID_VENDOR_FROM_DATABASE").unwrap();
    let hw_e = ffi::udev_list_entry_get_by_name(hw_head, hw_k.as_ptr());
    assert_eq!(
        read_out(ffi::udev_list_entry_get_value(hw_e)).as_deref(),
        Some("Elysia")
    );
    ffi::udev_hwdb_unref(hwdb);

    // Queue (`LIBUDEV_183` + `LIBUDEV_215`).
    let q = ffi::udev_queue_new(ctx);
    assert!(!q.is_null());
    assert_eq!(ffi::udev_queue_get_udev(q), ctx);
    assert_eq!(ffi::udev_queue_get_udev_is_active(q), 1);
    assert_eq!(ffi::udev_queue_get_queue_is_empty(q), 1);
    assert_eq!(ffi::udev_queue_flush(q), 0);
    assert!(ffi::udev_queue_get_queued_list_entry(q).is_null());
    ffi::udev_queue_unref(q);

    // Cleanup + double-unref safety.
    ffi::udev_device_unref(dev);
    ffi::udev_device_unref(dev);
    ffi::udev_unref(ctx);
    ffi::udev_unref(ctx);
}

#[test]
fn libudev_ffi_m49_1_full_parity_exports() {
    let ctx = ffi::udev_new();
    assert!(!ctx.is_null());

    // Log priority and opaque log_fn callback registration.
    assert_eq!(ffi::udev_get_log_priority(ctx), 3);
    ffi::udev_set_log_priority(ctx, 6);
    assert_eq!(ffi::udev_get_log_priority(ctx), 6);
    ffi::udev_set_log_priority(ctx, 99);
    assert_eq!(ffi::udev_get_log_priority(ctx), 7);
    ffi::udev_set_log_fn(ctx, core::ptr::null());
    let dummy_fn = core::ptr::without_provenance(0x10);
    ffi::udev_set_log_fn(ctx, dummy_fn);
    ffi::udev_set_log_fn(ctx, core::ptr::null());

    // Environment device, current tags list entry, and usec_since_initialized.
    {
        let mut rt = global_runtime().lock().unwrap();
        let mut env_dev = SysfsDevice::new("/devices/virtual/tty/tty0", "tty").unwrap();
        env_dev.initialized = true;
        env_dev.tags.push("seat".to_string());
        rt.set_env_device(ctx.addr(), Some(env_dev)).unwrap();
        rt.set_queue_seqnums(ctx.addr(), 120, 100).unwrap();
    }
    let env_h = ffi::udev_device_new_from_environment(ctx);
    assert!(!env_h.is_null());
    let ctags = ffi::udev_device_get_current_tags_list_entry(env_h);
    assert!(!ctags.is_null());
    assert_eq!(
        read_out(ffi::udev_list_entry_get_name(ctags)).as_deref(),
        Some("seat")
    );
    {
        let mut rt = global_runtime().lock().unwrap();
        rt.set_device_usec_since_initialized(env_h.addr(), 42_000)
            .unwrap();
    }
    assert_eq!(ffi::udev_device_get_usec_since_initialized(env_h), 42_000);
    assert_eq!(
        ffi::udev_device_get_usec_since_initialized(core::ptr::null_mut()),
        0
    );
    ffi::udev_device_unref(env_h);

    // Queue seqnum queries.
    let q = ffi::udev_queue_new(ctx);
    assert!(!q.is_null());
    assert_eq!(ffi::udev_queue_get_kernel_seqnum(q), 120);
    assert_eq!(ffi::udev_queue_get_udev_seqnum(q), 100);
    assert_eq!(ffi::udev_queue_get_seqnum_is_finished(q, 100), 1);
    assert_eq!(ffi::udev_queue_get_seqnum_is_finished(q, 101), 0);
    assert_eq!(
        ffi::udev_queue_get_seqnum_sequence_is_finished(q, 10, 100),
        1
    );
    assert_eq!(
        ffi::udev_queue_get_seqnum_sequence_is_finished(q, 10, 101),
        0
    );
    assert_eq!(
        ffi::udev_queue_get_seqnum_sequence_is_finished(q, 50, 10),
        0
    );
    ffi::udev_queue_unref(q);

    // udev_util_encode_string escaping, truncation refusal, and NULL guards.
    let raw = CString::new("a/b c").unwrap();
    let mut buf = [0u8; 32];
    assert_eq!(
        ffi::udev_util_encode_string(
            raw.as_ptr(),
            buf.as_mut_ptr().cast::<core::ffi::c_char>(),
            buf.len()
        ),
        0
    );
    assert_eq!(
        read_out(buf.as_ptr().cast::<core::ffi::c_char>()).as_deref(),
        Some("a\\x2fb\\x20c")
    );
    let mut tiny = [0u8; 4];
    assert_eq!(
        ffi::udev_util_encode_string(
            raw.as_ptr(),
            tiny.as_mut_ptr().cast::<core::ffi::c_char>(),
            tiny.len()
        ),
        -1
    );
    assert_eq!(
        ffi::udev_util_encode_string(core::ptr::null(), buf.as_mut_ptr().cast(), buf.len()),
        -1
    );

    ffi::udev_unref(ctx);
}

#[test]
fn libudev_ffi_rejects_invalid_utf8_and_oversized_strings() {
    let ctx = ffi::udev_new();
    let bad_utf8: [u8; 3] = [0xff, 0xfe, 0x00];
    assert!(
        ffi::udev_device_new_from_syspath(ctx, bad_utf8.as_ptr().cast::<core::ffi::c_char>())
            .is_null()
    );
    let oversized = CString::new("a".repeat(elysian_libudev_abi::MAX_CSTR_BYTES + 1)).unwrap();
    assert!(ffi::udev_device_new_from_syspath(ctx, oversized.as_ptr()).is_null());
    let bad_traversal = CString::new("/sys/../etc/passwd").unwrap();
    assert!(ffi::udev_device_new_from_syspath(ctx, bad_traversal.as_ptr()).is_null());
    ffi::udev_unref(ctx);
}
