//! Integration tests for `elysian-libpipewire-abi`.

use core::mem::{align_of, offset_of, size_of};
use std::ffi::CString;

use elysian_libpipewire_abi::{
    AtomicAbiLatch, LIBPIPEWIRE_SONAME, LIBSPA_ABI_VERSION, PwAbiError, PwAbiRuntime, PwProperties,
    SpaHook, SpaInterface, SpaPodHeader, core::HandleKind, ffi,
};

#[test]
fn spa_struct_layouts_match_libspa_0_2() {
    assert_eq!(LIBPIPEWIRE_SONAME, "libpipewire-0.3.so.0");
    assert_eq!(LIBSPA_ABI_VERSION, 2);

    assert_eq!(size_of::<SpaPodHeader>(), 8);
    assert_eq!(align_of::<SpaPodHeader>(), 4);
    assert_eq!(offset_of!(SpaPodHeader, size), 0);
    assert_eq!(offset_of!(SpaPodHeader, pod_type), 4);

    assert_eq!(size_of::<SpaInterface>(), 32);
    assert_eq!(offset_of!(SpaInterface, iface_type), 0);
    assert_eq!(offset_of!(SpaInterface, version), 8);

    assert_eq!(size_of::<SpaHook>(), 48);
    assert_eq!(offset_of!(SpaHook, link_next), 0);
    assert_eq!(offset_of!(SpaHook, link_prev), 8);
    assert_eq!(offset_of!(SpaHook, priv_data), 40);
}

#[test]
fn core_runtime_and_properties_roundtrip() {
    let mut rt = PwAbiRuntime::new();
    let p = rt.alloc(HandleKind::Properties).unwrap();
    rt.prop_set(p, "media.class", "Audio/Sink").unwrap();
    assert!(rt.prop_get(p, "media.class").is_some());
    assert_eq!(
        rt.destroy(p, HandleKind::Stream),
        Err(PwAbiError::InvalidHandle)
    );
    rt.destroy(p, HandleKind::Properties).unwrap();
    assert_eq!(rt.live_count(), 0);

    let mut props = PwProperties::new();
    props.set("node.name", "elysia-out").unwrap();
    assert_eq!(props.len(), 1);
    assert_eq!(props.set("", "x"), Err(PwAbiError::PropertyLimit));
}

#[test]
fn abi_latch_absorbing_fault() {
    let latch = AtomicAbiLatch::new();
    assert_eq!(latch.init().unwrap(), 1);
    assert_eq!(latch.deinit(), 2);
    assert_eq!(latch.fault(), 3);
    assert!(latch.is_faulted());
    assert_eq!(latch.init(), Err(PwAbiError::Faulted));
}

#[test]
fn ffi_lifecycle_and_null_guards() {
    ffi::pw_init(core::ptr::null_mut(), core::ptr::null_mut());
    assert_eq!(ffi::pw_main_loop_run(core::ptr::null_mut()), -22);
    assert_eq!(ffi::pw_core_disconnect(core::ptr::null_mut()), -22);
    assert!(ffi::pw_context_connect(core::ptr::null_mut(), core::ptr::null_mut(), 0).is_null());
    assert!(
        ffi::pw_stream_new(
            core::ptr::null_mut(),
            core::ptr::null(),
            core::ptr::null_mut()
        )
        .is_null()
    );

    let ml = ffi::pw_main_loop_new(core::ptr::null());
    assert!(!ml.is_null());
    assert_eq!(ffi::pw_main_loop_run(ml), 0);
    assert_eq!(ffi::pw_main_loop_quit(ml), 0);
    ffi::pw_main_loop_destroy(ml);

    let ctx = ffi::pw_context_new(core::ptr::null_mut(), core::ptr::null_mut(), 0);
    let core_h = ffi::pw_context_connect(ctx, core::ptr::null_mut(), 0);
    let s = ffi::pw_stream_new(core_h, core::ptr::null(), core::ptr::null_mut());
    assert_eq!(ffi::pw_stream_connect(s, 0, 0, 0, core::ptr::null(), 0), 0);
    assert_eq!(ffi::pw_stream_disconnect(s), 0);
    ffi::pw_stream_destroy(s);
    assert_eq!(ffi::pw_core_disconnect(core_h), 0);
    ffi::pw_context_destroy(ctx);

    let props = ffi::pw_properties_new(core::ptr::null(), core::ptr::null());
    let k = CString::new("app.name").unwrap();
    let v = CString::new("elysia-test").unwrap();
    assert_eq!(ffi::pw_properties_set(props, k.as_ptr(), v.as_ptr()), 0);
    assert!(!ffi::pw_properties_get(props, k.as_ptr()).is_null());
    ffi::pw_properties_free(props);
    ffi::pw_deinit();
}
