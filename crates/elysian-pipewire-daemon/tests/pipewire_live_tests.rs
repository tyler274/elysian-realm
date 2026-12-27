//! Integration tests for `elysian-pipewire-daemon`.

use elysian_pipewire_daemon::{
    AtomicDaemonLatch, BtAudioConfig, BtAudioProfile, DEFAULT_LOW_LATENCY_RATE_HZ, DaemonError,
    DaemonSession, DmaBufFormat, DmaBufVideoDesc, LOW_LATENCY_MAX_FRAMES, LOW_LATENCY_MIN_FRAMES,
    ScreenCastRequest, V4l2CameraPolicy, WirePlumberRule, validate_bt_audio_config,
    validate_dmabuf_video, validate_low_latency_quantum, validate_screencast_request,
    validate_ump_packet, validate_v4l2_camera_policy,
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
