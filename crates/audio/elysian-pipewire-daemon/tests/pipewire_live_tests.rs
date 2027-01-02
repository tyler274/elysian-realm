//! Integration tests for `elysian-pipewire-daemon`.

use elysian_pipewire_daemon::{
    AtomicDaemonLatch, BtAudioConfig, BtAudioProfile, ClientId, ClientState,
    DEFAULT_LOW_LATENCY_RATE_HZ, DEFAULT_RUNTIME_DIR, DaemonError, DaemonSession, DmaBufFormat,
    DmaBufVideoDesc, LOW_LATENCY_MAX_FRAMES, LOW_LATENCY_MIN_FRAMES, MAX_SOCKET_PATH_BYTES,
    PW_MANAGER_SOCKET_NAME, PW_SOCKET_NAME, PipeWireTransport, ScreenCastRequest, V4l2CameraPolicy,
    WirePlumberRule, is_valid_socket_name, validate_bt_audio_config, validate_control_frame,
    validate_dmabuf_video, validate_low_latency_quantum, validate_screencast_request,
    validate_socket_path, validate_ump_packet, validate_v4l2_camera_policy,
};
use elysian_pipewire_graph::{EdgeDesc, NodeDesc, NodeKind};

#[test]
fn dmabuf_screencast_and_v4l2_validation() {
    let ok_buf = DmaBufVideoDesc {
        width: 1920,
        height: 1080,
        planes: 1,
        fd_count: 1,
        stride_bytes: 7680,
        format: DmaBufFormat::Bgra8888,
        modifier: 0,
    };
    assert_eq!(validate_dmabuf_video(&ok_buf), Ok(7680 * 1080));
    assert_eq!(
        validate_dmabuf_video(&DmaBufVideoDesc {
            fd_count: 2,
            ..ok_buf
        }),
        Err(DaemonError::InvalidDmaBuf)
    );
    assert_eq!(
        validate_dmabuf_video(&DmaBufVideoDesc {
            width: 8000,
            ..ok_buf
        }),
        Err(DaemonError::InvalidDmaBuf)
    );
    // Stride must cover width * min_bytes_per_pixel for packed 32-bit and 10-bit formats.
    assert_eq!(DmaBufFormat::Bgra8888.min_bytes_per_pixel(), 4);
    assert_eq!(DmaBufFormat::Rgba8888.min_bytes_per_pixel(), 4);
    assert_eq!(DmaBufFormat::Xrgb8888.min_bytes_per_pixel(), 4);
    assert_eq!(DmaBufFormat::P010.min_bytes_per_pixel(), 2);
    assert_eq!(DmaBufFormat::Nv12.min_bytes_per_pixel(), 1);
    assert_eq!(
        validate_dmabuf_video(&DmaBufVideoDesc {
            stride_bytes: 1920,
            format: DmaBufFormat::Bgra8888,
            ..ok_buf
        }),
        Err(DaemonError::InvalidDmaBuf)
    );
    assert_eq!(
        validate_dmabuf_video(&DmaBufVideoDesc {
            stride_bytes: 7679,
            format: DmaBufFormat::Rgba8888,
            ..ok_buf
        }),
        Err(DaemonError::InvalidDmaBuf)
    );
    assert_eq!(
        validate_dmabuf_video(&DmaBufVideoDesc {
            stride_bytes: 3839,
            format: DmaBufFormat::P010,
            ..ok_buf
        }),
        Err(DaemonError::InvalidDmaBuf)
    );
    assert_eq!(
        validate_dmabuf_video(&DmaBufVideoDesc {
            stride_bytes: 3840,
            format: DmaBufFormat::P010,
            ..ok_buf
        }),
        Ok(3840 * 1080)
    );
    assert_eq!(
        validate_dmabuf_video(&DmaBufVideoDesc {
            stride_bytes: u32::MAX,
            height: 2,
            planes: 1,
            fd_count: 1,
            format: DmaBufFormat::Nv12,
            ..ok_buf
        }),
        Err(DaemonError::InvalidDmaBuf)
    );

    let ok_sc = ScreenCastRequest {
        user_gesture: true,
        source_types: 3,
        persist_mode: 1,
        cursor_mode: 2,
    };
    assert!(validate_screencast_request(&ok_sc).is_ok());
    assert_eq!(
        validate_screencast_request(&ScreenCastRequest {
            user_gesture: false,
            ..ok_sc
        }),
        Err(DaemonError::ScreenCastDenied)
    );

    let ok_cam = V4l2CameraPolicy {
        device_index: 0,
        width: 1280,
        height: 720,
        fps: 60,
        allow_capture: true,
        user_consent: true,
    };
    assert!(validate_v4l2_camera_policy(&ok_cam).is_ok());
    assert_eq!(
        validate_v4l2_camera_policy(&V4l2CameraPolicy {
            user_consent: false,
            ..ok_cam
        }),
        Err(DaemonError::CameraDenied)
    );
}

#[test]
fn midi2_ump_and_bt_audio_validation() {
    // Type 0x2 (MIDI 1.0 channel voice in UMP) = 1 word, group 3.
    assert_eq!(validate_ump_packet(&[0x2390_3C7F]), Ok((0x2, 3)));
    // Type 0x4 (MIDI 2.0 channel voice) = 2 words, group 0.
    assert_eq!(
        validate_ump_packet(&[0x4090_3C00, 0xFFFF_0000]),
        Ok((0x4, 0))
    );
    // Wrong word count fails closed.
    assert_eq!(
        validate_ump_packet(&[0x4090_3C00]),
        Err(DaemonError::InvalidUmpPacket)
    );
    // Reserved message type 0x6 fails closed.
    assert_eq!(
        validate_ump_packet(&[0x6000_0000]),
        Err(DaemonError::InvalidUmpPacket)
    );

    let ok_bt = BtAudioConfig {
        profile: BtAudioProfile::LeAudioLc3,
        sample_rate_hz: 48_000,
        bitrate_kbps: 192,
        mtu_bytes: 512,
    };
    assert!(validate_bt_audio_config(&ok_bt).is_ok());
    assert_eq!(
        validate_bt_audio_config(&BtAudioConfig {
            profile: BtAudioProfile::A2dpSbc,
            sample_rate_hz: 96_000,
            ..ok_bt
        }),
        Err(DaemonError::InvalidBtConfig)
    );
}

#[test]
fn session_low_latency_quantum_and_latch() {
    assert!(
        validate_low_latency_quantum(DEFAULT_LOW_LATENCY_RATE_HZ, LOW_LATENCY_MIN_FRAMES).is_ok()
    );
    assert!(
        validate_low_latency_quantum(DEFAULT_LOW_LATENCY_RATE_HZ, LOW_LATENCY_MAX_FRAMES).is_ok()
    );
    assert_eq!(
        validate_low_latency_quantum(DEFAULT_LOW_LATENCY_RATE_HZ, 16),
        Err(DaemonError::InvalidQuantum)
    );
    assert_eq!(
        validate_low_latency_quantum(DEFAULT_LOW_LATENCY_RATE_HZ, 128),
        Err(DaemonError::InvalidQuantum)
    );

    let mut session = DaemonSession::new(WirePlumberRule {
        priority: 100,
        target_rate_hz: 48_000,
        quantum_frames: 64,
        auto_connect: true,
    })
    .unwrap();
    let nodes = [
        NodeDesc {
            id: 1,
            kind: NodeKind::Uac2Source,
            sample_rate_hz: 48_000,
            channels: 2,
            latency_frames: 64,
        },
        NodeDesc {
            id: 2,
            kind: NodeKind::HdaSink,
            sample_rate_hz: 48_000,
            channels: 2,
            latency_frames: 64,
        },
    ];
    let slot = session
        .commit_graph(&nodes, &[EdgeDesc { src: 1, dst: 2 }])
        .unwrap();
    assert_eq!(slot, 1);
    assert_eq!(session.status(), (false, true, 0));
    session.record_xrun();
    session.fault();
    assert_eq!(session.status(), (true, false, 1));

    let latch = AtomicDaemonLatch::new();
    latch.set_active(true);
    latch.latch_fault();
    latch.set_active(true);
    assert_eq!(latch.snapshot(), (true, false, 0));
}

#[test]
fn socket_path_and_control_frame_validation() {
    assert_eq!(
        validate_socket_path(DEFAULT_RUNTIME_DIR, PW_SOCKET_NAME).as_deref(),
        Ok("/run/elysian-pipewire/pipewire-0")
    );
    assert_eq!(
        validate_socket_path(DEFAULT_RUNTIME_DIR, PW_MANAGER_SOCKET_NAME).as_deref(),
        Ok("/run/elysian-pipewire/pipewire-0-manager")
    );
    for bad_dir in [
        "",
        "/",
        "relative/dir",
        "/run/../etc",
        "/run//pw",
        "/run/./pw",
        "/run/pw/.",
        "/run/pw/",
        "/etc",
        "/ETC/pw",
        "/dev/shm",
        "/DEV",
        "/boot/efi",
        "/proc/self",
        "/sys/fs",
        "/var/lib/sbctl/keys",
        "/tmp",
        "/TMP/pw",
        "/tmp/pw",
        "/var/tmp",
        "/var/tmp/pw",
        "/home",
        "/home/user/pw",
        "/root",
        "/ROOT/pw",
        "/nix/store",
        "/nix/store/abc-pw",
        "/run/pw bad",
    ] {
        assert_eq!(
            validate_socket_path(bad_dir, PW_SOCKET_NAME),
            Err(DaemonError::InvalidSocketPath),
            "expected rejection for dir={bad_dir:?}"
        );
    }
    for bad_name in ["", ".hidden", "-dash", "a/b", "pipe wire"] {
        assert!(!is_valid_socket_name(bad_name));
        assert_eq!(
            validate_socket_path(DEFAULT_RUNTIME_DIR, bad_name),
            Err(DaemonError::InvalidSocketPath)
        );
    }
    let exact_dir = format!(
        "/{}",
        "a".repeat(MAX_SOCKET_PATH_BYTES - 2 - PW_SOCKET_NAME.len())
    );
    assert_eq!(
        validate_socket_path(&exact_dir, PW_SOCKET_NAME)
            .unwrap()
            .len(),
        MAX_SOCKET_PATH_BYTES
    );
    let too_long_dir = format!("{exact_dir}b");
    assert_eq!(
        validate_socket_path(&too_long_dir, PW_SOCKET_NAME),
        Err(DaemonError::InvalidSocketPath)
    );

    // Truncated header fails closed.
    assert_eq!(
        validate_control_frame(&[0u8; 15]),
        Err(DaemonError::InvalidSocketPath)
    );
    // Valid 16-byte header claiming 0-byte payload succeeds; claiming 8-byte payload with 0 present fails.
    let zero_hdr = [0u8; 16];
    let hdr = validate_control_frame(&zero_hdr).expect("valid empty header");
    assert_eq!(hdr.size, 0);
    let mut short_hdr = [0u8; 16];
    short_hdr[4] = 8; // payload size = 8 bytes (LE)
    assert_eq!(
        validate_control_frame(&short_hdr),
        Err(DaemonError::InvalidSocketPath)
    );
    let mut full_frame = [0u8; 24];
    full_frame[4] = 8;
    assert_eq!(validate_control_frame(&full_frame).unwrap().size, 8);
}

#[test]
fn loopback_transport_xruns_disconnect_and_limits() {
    assert_eq!(
        PipeWireTransport::new(DEFAULT_RUNTIME_DIR, PW_SOCKET_NAME, 12, 4).err(),
        Some(DaemonError::InvalidQuantum)
    );
    assert_eq!(
        PipeWireTransport::new(DEFAULT_RUNTIME_DIR, PW_SOCKET_NAME, 16, 0).err(),
        Some(DaemonError::ClientLimitReached)
    );

    let session = DaemonSession::new(WirePlumberRule {
        priority: 50,
        target_rate_hz: 48_000,
        quantum_frames: 64,
        auto_connect: true,
    })
    .unwrap();

    let mut tr = PipeWireTransport::new(DEFAULT_RUNTIME_DIR, PW_SOCKET_NAME, 8, 2).unwrap();
    assert_eq!(tr.socket_path(), "/run/elysian-pipewire/pipewire-0");

    let c1 = tr.connect_client().unwrap();
    let c2 = tr.connect_client().unwrap();
    assert_eq!(tr.live_client_count(), 2);
    assert_eq!(tr.connect_client(), Err(DaemonError::ClientLimitReached));
    assert_eq!(tr.client_stats(c1).unwrap().state, ClientState::Connected);

    tr.begin_stream(c1).unwrap();
    tr.begin_stream(c2).unwrap();
    assert_eq!(tr.client_stats(c1).unwrap().state, ClientState::Streaming);

    // Self-loopback rejected.
    let mut scratch = [0i32; 4];
    assert_eq!(
        tr.loopback_cycle(c1, c1, &mut scratch, Some(&session)),
        Err(DaemonError::GraphError)
    );

    // Push 4 samples into c1, then attempt loopback to unknown dst: c1 must stay intact.
    assert_eq!(
        tr.push_client_frames(c1, &[10, 20, 30, 40], Some(&session)),
        Ok(4)
    );
    assert_eq!(
        tr.loopback_cycle(c1, ClientId(999), &mut scratch, Some(&session)),
        Err(DaemonError::UnknownClient)
    );
    assert_eq!(tr.client_stats(c1).unwrap().queued_samples, 4);
    assert_eq!(tr.total_xruns(), 0);

    // Clean loopback transfer fidelity.
    assert_eq!(
        tr.loopback_cycle(c1, c2, &mut scratch, Some(&session)),
        Ok(4)
    );
    assert_eq!(tr.client_stats(c1).unwrap().queued_samples, 0);
    assert_eq!(tr.client_stats(c2).unwrap().queued_samples, 4);
    assert_eq!(tr.total_xruns(), 0);

    let mut out = [0i32; 4];
    assert_eq!(tr.pop_client_frames(c2, &mut out, Some(&session)), Ok(4));
    assert_eq!(out, [10, 20, 30, 40]);

    // Underrun xrun on empty source.
    assert_eq!(tr.push_client_frames(c1, &[1, 2], Some(&session)), Ok(2));
    assert_eq!(
        tr.loopback_cycle(c1, c2, &mut scratch, Some(&session)),
        Ok(2)
    );
    assert_eq!(tr.client_stats(c1).unwrap().xruns, 1);
    assert_eq!(tr.total_xruns(), 1);
    assert_eq!(session.status().2, 1);

    // Overrun xrun on full destination.
    assert_eq!(
        tr.push_client_frames(c2, &[3, 4, 5, 6, 7, 8, 9, 10], Some(&session)),
        Ok(6)
    );
    assert_eq!(tr.client_stats(c2).unwrap().xruns, 1);
    assert_eq!(tr.total_xruns(), 2);
    assert_eq!(session.status().2, 2);

    // Disconnect frees slot, drains ring, and fails closed on subsequent ops.
    tr.disconnect_client(c1).unwrap();
    assert_eq!(tr.live_client_count(), 1);
    assert!(tr.client_stats(c1).is_none());
    assert_eq!(tr.begin_stream(c1), Err(DaemonError::UnknownClient));
    assert_eq!(
        tr.push_client_frames(c1, &[1], Some(&session)),
        Err(DaemonError::UnknownClient)
    );
    assert_eq!(
        tr.pop_client_frames(c1, &mut out, Some(&session)),
        Err(DaemonError::UnknownClient)
    );
    assert_eq!(tr.disconnect_client(c1), Err(DaemonError::UnknownClient));

    // Slot reuse after disconnect.
    let c3 = tr.connect_client().unwrap();
    assert_ne!(c3, c1);
    assert_eq!(tr.live_client_count(), 2);
}
