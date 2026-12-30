//! Integration tests for `elysian-libpipewire-abi`.

use core::mem::{align_of, offset_of, size_of};
use std::ffi::CString;

use elysian_libpipewire_abi::{
    AtomicAbiLatch, LIBPIPEWIRE_SONAME, LIBSPA_ABI_VERSION, MAX_STREAM_BUFFERS, NegotiatedFormat,
    PW_DIRECTION_INPUT, PW_DIRECTION_OUTPUT, PW_STREAM_FLAG_AUTOCONNECT, PwAbiError, PwAbiRuntime,
    PwBuffer, PwProperties, PwStreamState, SPA_FORMAT_AUDIO_CHANNELS, SPA_FORMAT_AUDIO_RATE,
    SPA_FORMAT_MEDIA_TYPE, SPA_MEDIA_TYPE_AUDIO, SPA_PARAM_ENUM_FORMAT, SPA_TYPE_OBJECT_FORMAT,
    SpaBuffer, SpaChunk, SpaData, SpaFraction, SpaHook, SpaInterface, SpaPodHeader, SpaRectangle,
    core::HandleKind, ffi, validate_format_pod, validate_ring_spec, validate_spa_data_span,
};
use elysian_pipewire_proto::pod::{SpaPod, encode_pod};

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

    assert_eq!(size_of::<SpaFraction>(), 8);
    assert_eq!(size_of::<SpaRectangle>(), 8);
    assert_eq!(size_of::<SpaChunk>(), 16);
    assert_eq!(offset_of!(SpaChunk, stride), 8);
    assert_eq!(size_of::<SpaData>(), 40);
    assert_eq!(offset_of!(SpaData, fd), 8);
    assert_eq!(offset_of!(SpaData, mapoffset), 16);
    assert_eq!(offset_of!(SpaData, maxsize), 20);
    assert_eq!(offset_of!(SpaData, data), 24);
    assert_eq!(offset_of!(SpaData, chunk), 32);
    assert_eq!(size_of::<SpaBuffer>(), 24);
    assert_eq!(offset_of!(SpaBuffer, metas), 8);
    assert_eq!(offset_of!(SpaBuffer, datas), 16);
    assert_eq!(size_of::<PwBuffer>(), 32);
    assert_eq!(offset_of!(PwBuffer, size), 16);
    assert_eq!(offset_of!(PwBuffer, requested), 24);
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

#[test]
fn spa_format_pod_and_zero_copy_ring_validation() {
    let pod = SpaPod::Object {
        object_type: SPA_TYPE_OBJECT_FORMAT,
        object_id: SPA_PARAM_ENUM_FORMAT,
        props: vec![
            (SPA_FORMAT_MEDIA_TYPE, 0, SpaPod::Id(SPA_MEDIA_TYPE_AUDIO)),
            (SPA_FORMAT_AUDIO_RATE, 0, SpaPod::Int(48_000)),
            (SPA_FORMAT_AUDIO_CHANNELS, 0, SpaPod::Int(2)),
        ],
    };
    let wire = encode_pod(&pod).unwrap();
    assert_eq!(
        validate_format_pod(&wire),
        Ok(NegotiatedFormat {
            media_type: SPA_MEDIA_TYPE_AUDIO,
            sample_rate: 48_000,
            channels: 2,
        })
    );

    let bad_rate = SpaPod::Object {
        object_type: SPA_TYPE_OBJECT_FORMAT,
        object_id: SPA_PARAM_ENUM_FORMAT,
        props: vec![
            (SPA_FORMAT_MEDIA_TYPE, 0, SpaPod::Id(SPA_MEDIA_TYPE_AUDIO)),
            (SPA_FORMAT_AUDIO_RATE, 0, SpaPod::Int(0)),
            (SPA_FORMAT_AUDIO_CHANNELS, 0, SpaPod::Int(2)),
        ],
    };
    assert_eq!(
        validate_format_pod(&encode_pod(&bad_rate).unwrap()),
        Err(PwAbiError::InvalidParam)
    );

    assert!(validate_ring_spec(16_384, 4, 4_096).is_ok());
    assert_eq!(
        validate_ring_spec(16_384, MAX_STREAM_BUFFERS + 1, 16),
        Err(PwAbiError::BufferOutOfBounds)
    );
    assert_eq!(
        validate_ring_spec(4_096, usize::MAX, 2),
        Err(PwAbiError::BufferOutOfBounds)
    );

    let chunk = SpaChunk {
        offset: 0,
        size: 1_024,
        stride: 8,
        flags: 0,
    };
    assert!(validate_spa_data_span(8_192, 4_096, 4_096, &chunk).is_ok());
    assert_eq!(
        validate_spa_data_span(8_192, 4_096, 4_097, &chunk),
        Err(PwAbiError::BufferOutOfBounds)
    );
    let neg_stride = SpaChunk {
        stride: -1,
        ..chunk
    };
    assert_eq!(
        validate_spa_data_span(8_192, 0, 4_096, &neg_stride),
        Err(PwAbiError::BufferOutOfBounds)
    );
}

#[test]
fn ffi_extended_lifecycle_listeners_ring_and_properties() {
    assert!(!ffi::pw_get_library_version().is_null());

    // Bogus non-null core handle must fail closed.
    let bogus_core: *mut ffi::PwCore = core::ptr::without_provenance_mut(0xdead_beef);
    assert!(ffi::pw_stream_new(bogus_core, core::ptr::null(), core::ptr::null_mut()).is_null());
    assert!(ffi::pw_core_get_registry(bogus_core, 3, 0).is_null());
    assert_eq!(ffi::pw_core_sync(bogus_core, 0, 1), -22);

    let tl = ffi::pw_thread_loop_new(core::ptr::null(), core::ptr::null());
    assert!(!tl.is_null());
    ffi::pw_thread_loop_lock(tl);
    assert_eq!(ffi::pw_thread_loop_wait(tl), 0);
    ffi::pw_thread_loop_signal(tl, false);
    ffi::pw_thread_loop_accept(tl);
    ffi::pw_thread_loop_unlock(tl);
    ffi::pw_thread_loop_unlock(tl); // extra unlock must not panic/underflow
    ffi::pw_thread_loop_destroy(tl);

    let ctx = ffi::pw_context_new(core::ptr::null_mut(), core::ptr::null_mut(), 0);
    let core_h = ffi::pw_context_connect(ctx, core::ptr::null_mut(), 0);
    assert!(!core_h.is_null());
    assert!(ffi::pw_core_sync(core_h, 0, 1) >= 1);
    assert!(ffi::pw_core_sync(core_h, 0, 1) >= 2);

    let mut listener = 0u64;
    let events = 0u64;
    assert_eq!(
        ffi::pw_core_add_listener(
            core_h,
            (&raw mut listener).cast(),
            (&raw const events).cast(),
            core::ptr::null_mut()
        ),
        0
    );
    assert!(ffi::pw_core_get_registry(core_h, 0, 0).is_null());
    let reg = ffi::pw_core_get_registry(core_h, 3, 0);
    assert!(!reg.is_null());
    assert_eq!(
        ffi::pw_registry_add_listener(
            reg,
            (&raw mut listener).cast(),
            (&raw const events).cast(),
            core::ptr::null_mut()
        ),
        0
    );
    let iface = CString::new("PipeWire:Interface:Node").unwrap();
    let proxy = ffi::pw_registry_bind(reg, 1, iface.as_ptr(), 3, 0);
    assert!(!proxy.is_null());
    ffi::pw_proxy_destroy(proxy.cast());
    ffi::pw_registry_destroy(reg);

    let s = ffi::pw_stream_new(core_h, core::ptr::null(), core::ptr::null_mut());
    assert_eq!(
        ffi::pw_stream_get_state(s, core::ptr::null_mut()),
        PwStreamState::Unconnected as i32
    );
    assert_eq!(
        ffi::pw_stream_connect(s, -1, 0, 0, core::ptr::null(), 0),
        -22
    );
    assert_eq!(
        ffi::pw_stream_connect(s, PW_DIRECTION_INPUT as i32, 0, 0, core::ptr::null(), 1),
        -22
    );
    assert_eq!(
        ffi::pw_stream_connect(
            s,
            PW_DIRECTION_OUTPUT as i32,
            0,
            PW_STREAM_FLAG_AUTOCONNECT as i32,
            core::ptr::null(),
            0
        ),
        0
    );
    assert_eq!(
        ffi::pw_stream_get_state(s, core::ptr::null_mut()),
        PwStreamState::Streaming as i32
    );
    assert_eq!(ffi::pw_stream_configure_ring(s, 8_192, 2, 4_096), 0);
    let slot0 = ffi::pw_stream_dequeue_buffer_slot(s);
    let slot1 = ffi::pw_stream_dequeue_buffer_slot(s);
    assert_eq!((slot0, slot1), (0, 1));
    assert_eq!(ffi::pw_stream_dequeue_buffer_slot(s), -11);
    assert_eq!(ffi::pw_stream_queue_buffer_slot(s, 0), 0);
    assert_eq!(ffi::pw_stream_queue_buffer_slot(s, 0), -22);
    assert_eq!(ffi::pw_stream_queue_buffer_slot(s, 99), -22);

    ffi::pw_stream_destroy(s);
    assert_eq!(ffi::pw_core_disconnect(core_h), 0);
    ffi::pw_context_destroy(ctx);

    let k = CString::new("node.name").unwrap();
    let v = CString::new("elysia-audio").unwrap();
    let p = ffi::pw_properties_new(k.as_ptr(), v.as_ptr());
    assert!(!p.is_null());
    assert!(!ffi::pw_properties_get(p, k.as_ptr()).is_null());
    assert_eq!(ffi::pw_properties_set(p, k.as_ptr(), core::ptr::null()), 0);
    assert!(ffi::pw_properties_get(p, k.as_ptr()).is_null());
    ffi::pw_properties_free(p);
}
