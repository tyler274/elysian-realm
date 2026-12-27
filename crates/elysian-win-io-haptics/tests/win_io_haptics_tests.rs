// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for `elysian-win-io-haptics`.

use elysian_win_io_haptics::IoHapticsError;
use elysian_win_io_haptics::audio_haptics::{
    AUDIO_MAX_QUANTUM_NS, AUDIO_RATE_48K, AUDIO_RATE_96K, AUDIO_RATE_192K, AudioSampleFormat,
    DUALSENSE_HAPTIC_CHANNELS, WasapiStreamDesc, sanitize_haptic_sample,
    validate_dualsense_haptic_frame, validate_wasapi_stream,
};
use elysian_win_io_haptics::directstorage::{
    DirectStorageCaps, DirectStorageRead, MAX_DS_BATCH_REQUESTS, MAX_DS_READ_BYTES, StorageRoute,
    is_nvme_pci_allowed, select_storage_route, validate_ds_batch_len, validate_ds_read,
    validate_wine_prefix_path,
};
use elysian_win_io_haptics::hid_input::{
    HID_REPORT_BT_MAX_BYTES, HID_REPORT_USB_MAX_BYTES, HID_TRIGGER_MODE_CONTINUOUS,
    HID_TRIGGER_MODE_SECTION, HID_TRIGGER_MODE_VIBRATION, HidTransport, TriggerEffect,
    clamp_rumble_duty, validate_hid_report_len, validate_rumble_seq, validate_trigger_effect,
};
use elysian_win_io_haptics::latch::{AtomicIoHapticsLatch, pack_io_latch, unpack_io_latch};
use elysian_win_io_haptics::wayland_portal::{
    PORTAL_MAX_FILTER_BYTES, PORTAL_MAX_FILTERS, PointerLockRequest, PortalPickerRequest,
    WAYLAND_MAX_TITLE_BYTES, is_portal_label_safe, validate_pointer_lock, validate_portal_picker,
};

#[test]
fn directstorage_routing_and_denylist() {
    assert!(!is_nvme_pci_allowed("144d:a80a"));
    assert!(!is_nvme_pci_allowed("144D:A80C"));
    assert!(!is_nvme_pci_allowed(""));
    assert!(is_nvme_pci_allowed("0bda:9210"));

    assert_eq!(
        select_storage_route(DirectStorageCaps {
            has_dmabuf_nvme_p2p: true,
            has_io_uring: true,
            device_is_denylisted: true,
        }),
        Err(IoHapticsError::HostStorageDenied)
    );
    assert_eq!(
        select_storage_route(DirectStorageCaps {
            has_dmabuf_nvme_p2p: true,
            has_io_uring: true,
            device_is_denylisted: false,
        }),
        Ok(StorageRoute::DmabufNvmeP2p)
    );
    assert_eq!(
        select_storage_route(DirectStorageCaps {
            has_dmabuf_nvme_p2p: false,
            has_io_uring: true,
            device_is_denylisted: false,
        }),
        Ok(StorageRoute::IoUringFallback)
    );
    assert_eq!(
        select_storage_route(DirectStorageCaps {
            has_dmabuf_nvme_p2p: false,
            has_io_uring: false,
            device_is_denylisted: false,
        }),
        Err(IoHapticsError::NoStorageBackend)
    );

    assert!(
        validate_ds_read(DirectStorageRead {
            offset: 4096,
            len: 4096,
            dest_aligned: true,
            gpu_dest_valid: true,
        })
        .is_ok()
    );
    assert!(
        validate_ds_read(DirectStorageRead {
            offset: 4096,
            len: MAX_DS_READ_BYTES + 4096,
            dest_aligned: true,
            gpu_dest_valid: true,
        })
        .is_err()
    );
    assert!(
        validate_ds_read(DirectStorageRead {
            offset: 100,
            len: 4096,
            dest_aligned: true,
            gpu_dest_valid: true,
        })
        .is_err()
    );
    assert!(
        validate_ds_read(DirectStorageRead {
            offset: u64::MAX - 4095,
            len: 8192,
            dest_aligned: true,
            gpu_dest_valid: true,
        })
        .is_err()
    );
    assert!(validate_ds_batch_len(1).is_ok());
    assert!(validate_ds_batch_len(MAX_DS_BATCH_REQUESTS).is_ok());
    assert!(validate_ds_batch_len(0).is_err());
    assert!(validate_ds_batch_len(MAX_DS_BATCH_REQUESTS + 1).is_err());

    assert!(validate_wine_prefix_path("/agents/elysian/wine/pfx0", true).is_ok());
    assert!(validate_wine_prefix_path("/agents/elysian/wine/pfx0", false).is_err());
    assert_eq!(
        validate_wine_prefix_path("/RPOOL/wine", true),
        Err(IoHapticsError::HostStorageDenied)
    );
    assert_eq!(
        validate_wine_prefix_path("/BOOT/efi", true),
        Err(IoHapticsError::HostStorageDenied)
    );
    assert_eq!(
        validate_wine_prefix_path("/dev/shm/pfx", true),
        Err(IoHapticsError::HostStorageDenied)
    );
    assert!(validate_wine_prefix_path("//boot/efi", true).is_err());
    assert!(validate_wine_prefix_path("//dev/sdd", true).is_err());
    assert!(validate_wine_prefix_path("//games/ok", true).is_err());
    assert_eq!(
        validate_wine_prefix_path("/ETC/foo", true),
        Err(IoHapticsError::HostStorageDenied)
    );
    assert_eq!(
        validate_wine_prefix_path("/proc/self", true),
        Err(IoHapticsError::HostStorageDenied)
    );
    assert_eq!(
        validate_wine_prefix_path("/sys/firmware", true),
        Err(IoHapticsError::HostStorageDenied)
    );
    assert_eq!(
        validate_wine_prefix_path("/VAR/LIB/SBCTL/keys", true),
        Err(IoHapticsError::HostStorageDenied)
    );
    assert!(validate_wine_prefix_path("/agents/bad\x7fpfx", true).is_err());
    assert!(validate_wine_prefix_path("/agents/../rpool/pfx", true).is_err());
    assert!(validate_wine_prefix_path("/agents\\wine", true).is_err());
}

#[test]
fn wasapi_and_dualsense_haptic_audio() {
    for (rate, frames) in [
        (AUDIO_RATE_48K, 96),
        (AUDIO_RATE_96K, 192),
        (AUDIO_RATE_192K, 384),
    ] {
        let ns = validate_wasapi_stream(WasapiStreamDesc {
            sample_rate_hz: rate,
            channels: 2,
            frames_per_quantum: frames,
            format: AudioSampleFormat::F32,
            shared_mode: true,
            pipewire_ready: true,
        })
        .unwrap();
        assert_eq!(ns, AUDIO_MAX_QUANTUM_NS);
    }
    assert_eq!(
        validate_wasapi_stream(WasapiStreamDesc {
            sample_rate_hz: AUDIO_RATE_48K,
            channels: 2,
            frames_per_quantum: 96,
            format: AudioSampleFormat::S24,
            shared_mode: false,
            pipewire_ready: false,
        }),
        Err(IoHapticsError::AudioBackendUnavailable)
    );
    assert!(
        validate_wasapi_stream(WasapiStreamDesc {
            sample_rate_hz: AUDIO_RATE_48K,
            channels: 2,
            frames_per_quantum: 256,
            format: AudioSampleFormat::F32,
            shared_mode: true,
            pipewire_ready: true,
        })
        .is_err()
    );
    assert!(validate_dualsense_haptic_frame(DUALSENSE_HAPTIC_CHANNELS, 800, true).is_ok());
    assert!(validate_dualsense_haptic_frame(2, 800, true).is_err());
    assert!(validate_dualsense_haptic_frame(DUALSENSE_HAPTIC_CHANNELS, 1001, true).is_err());
    assert!(validate_dualsense_haptic_frame(DUALSENSE_HAPTIC_CHANNELS, 500, false).is_err());

    assert_eq!(sanitize_haptic_sample(f32::NAN, 500), 0.0);
    assert_eq!(sanitize_haptic_sample(f32::INFINITY, 500), 0.0);
    assert_eq!(sanitize_haptic_sample(2.0, 2000), 1.0);
    assert_eq!(sanitize_haptic_sample(-2.0, 2000), -1.0);
    assert!((sanitize_haptic_sample(0.5, 500) - 0.25).abs() < 1e-6);
}

#[test]
fn hidraw_triggers_rumble_and_latch() {
    assert!(validate_hid_report_len(HidTransport::Usb, HID_REPORT_USB_MAX_BYTES).is_ok());
    assert!(validate_hid_report_len(HidTransport::Usb, HID_REPORT_USB_MAX_BYTES + 1).is_err());
    assert!(validate_hid_report_len(HidTransport::Bluetooth, HID_REPORT_BT_MAX_BYTES).is_ok());
    assert!(validate_hid_report_len(HidTransport::Bluetooth, HID_REPORT_BT_MAX_BYTES + 1).is_err());
    assert!(validate_hid_report_len(HidTransport::Usb, 0).is_err());

    assert!(
        validate_trigger_effect(TriggerEffect {
            mode: HID_TRIGGER_MODE_CONTINUOUS,
            start_pos: 20,
            end_pos: 0,
            force: 200,
            frequency_hz: 0,
        })
        .is_ok()
    );
    assert!(
        validate_trigger_effect(TriggerEffect {
            mode: HID_TRIGGER_MODE_SECTION,
            start_pos: 100,
            end_pos: 50,
            force: 200,
            frequency_hz: 0,
        })
        .is_err()
    );
    assert!(
        validate_trigger_effect(TriggerEffect {
            mode: HID_TRIGGER_MODE_VIBRATION,
            start_pos: 10,
            end_pos: 80,
            force: 180,
            frequency_hz: 0,
        })
        .is_err()
    );
    assert_eq!(clamp_rumble_duty(220, 180), 180);
    assert!(validate_rumble_seq(4, 5).is_ok());
    assert!(validate_rumble_seq(5, 5).is_err());

    let (f, e) = unpack_io_latch(pack_io_latch(true, 42));
    assert!(f);
    assert_eq!(e, 42);
    let latch = AtomicIoHapticsLatch::new();
    assert_eq!(latch.snapshot(), (false, 0));
    assert_eq!(latch.bump_epoch(), 1);
    latch.latch_fault();
    assert!(latch.snapshot().0);
    latch.bump_epoch();
    assert!(latch.snapshot().0);
}

#[test]
fn wayland_pointer_lock_and_portal_checks() {
    assert!(
        validate_pointer_lock(PointerLockRequest {
            surface_id: 7,
            relative_supported: true,
            focused: true,
        })
        .is_ok()
    );
    assert!(
        validate_pointer_lock(PointerLockRequest {
            surface_id: 0,
            relative_supported: true,
            focused: true,
        })
        .is_err()
    );
    assert!(
        validate_pointer_lock(PointerLockRequest {
            surface_id: 7,
            relative_supported: true,
            focused: false,
        })
        .is_err()
    );

    assert!(
        validate_portal_picker(PortalPickerRequest {
            user_gesture: true,
            title_len: WAYLAND_MAX_TITLE_BYTES,
            filter_count: PORTAL_MAX_FILTERS,
            max_filter_len: PORTAL_MAX_FILTER_BYTES,
            has_traversal_or_shell_meta: false,
        })
        .is_ok()
    );
    assert!(
        validate_portal_picker(PortalPickerRequest {
            user_gesture: false,
            title_len: 10,
            filter_count: 1,
            max_filter_len: 8,
            has_traversal_or_shell_meta: false,
        })
        .is_err()
    );
    assert!(
        validate_portal_picker(PortalPickerRequest {
            user_gesture: true,
            title_len: 10,
            filter_count: 1,
            max_filter_len: 8,
            has_traversal_or_shell_meta: true,
        })
        .is_err()
    );

    assert!(is_portal_label_safe("Save Files (*.sav)"));
    assert!(!is_portal_label_safe(""));
    assert!(!is_portal_label_safe("../etc"));
    assert!(!is_portal_label_safe("foo;rm"));
    assert!(!is_portal_label_safe("a/b"));
}
