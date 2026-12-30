// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-assumption Kani harnesses for `elysian-win-io-haptics`.

use crate::audio_haptics::{
    AUDIO_MAX_QUANTUM_NS, DUALSENSE_HAPTIC_CHANNELS, HAPTIC_MAX_GAIN_PERMILLE, WASAPI_MAX_CHANNELS,
    WasapiStreamDesc, is_supported_wasapi_rate, validate_dualsense_haptic_frame,
    validate_wasapi_stream,
};
use crate::directstorage::{
    DS_ALIGN_BYTES, DirectStorageCaps, DirectStorageRead, MAX_DS_BATCH_REQUESTS, MAX_DS_READ_BYTES,
    StorageRoute, select_storage_route, validate_ds_batch_len, validate_ds_read,
};
use crate::hid_input::{
    HID_REPORT_BT_MAX_BYTES, HID_REPORT_USB_MAX_BYTES, HID_TRIGGER_MODE_SECTION,
    HID_TRIGGER_MODE_VIBRATION, HidTransport, MAX_TRIGGER_MODE, TriggerEffect, clamp_rumble_duty,
    validate_hid_report_len, validate_rumble_seq, validate_trigger_effect,
};
use crate::latch::{MAX_IO_EPOCH, pack_io_latch, unpack_io_latch};
use crate::wayland_portal::{
    PORTAL_MAX_FILTER_BYTES, PORTAL_MAX_FILTERS, PointerLockRequest, PortalPickerRequest,
    WAYLAND_MAX_TITLE_BYTES, validate_pointer_lock, validate_portal_picker,
};

#[kani::proof]
fn kani_io_latch_roundtrip() {
    let faulted: bool = kani::any();
    let epoch: u64 = kani::any();
    let clamped = if epoch > MAX_IO_EPOCH {
        MAX_IO_EPOCH
    } else {
        epoch
    };
    let word = pack_io_latch(faulted, epoch);
    let (f2, e2) = unpack_io_latch(word);
    assert_eq!(f2, faulted);
    assert_eq!(e2, clamped);
}

#[kani::proof]
fn kani_directstorage_route_and_bounds() {
    let caps = DirectStorageCaps {
        has_dmabuf_nvme_p2p: kani::any(),
        has_io_uring: kani::any(),
        device_is_denylisted: kani::any(),
    };
    let route = select_storage_route(caps);
    if caps.device_is_denylisted {
        assert!(route.is_err());
    } else if caps.has_dmabuf_nvme_p2p {
        assert_eq!(route, Ok(StorageRoute::DmabufNvmeP2p));
    } else if caps.has_io_uring {
        assert_eq!(route, Ok(StorageRoute::IoUringFallback));
    } else {
        assert!(route.is_err());
    }

    let req = DirectStorageRead {
        offset: kani::any(),
        len: kani::any(),
        dest_aligned: kani::any(),
        gpu_dest_valid: kani::any(),
    };
    if validate_ds_read(req).is_ok() {
        assert!(req.len > 0 && req.len <= MAX_DS_READ_BYTES);
        assert!(req.offset % DS_ALIGN_BYTES == 0 && req.len % DS_ALIGN_BYTES == 0);
        assert!(req.offset.checked_add(req.len).is_some());
        assert!(req.dest_aligned && req.gpu_dest_valid);
    }

    let count: usize = kani::any();
    if validate_ds_batch_len(count).is_ok() {
        assert!(count > 0 && count <= MAX_DS_BATCH_REQUESTS);
    }
}

#[kani::proof]
fn kani_wasapi_quantum_and_haptics() {
    let format = if kani::any() {
        crate::audio_haptics::AudioSampleFormat::F32
    } else {
        crate::audio_haptics::AudioSampleFormat::S24
    };
    let desc = WasapiStreamDesc {
        sample_rate_hz: kani::any(),
        channels: kani::any(),
        frames_per_quantum: kani::any(),
        format,
        shared_mode: kani::any(),
        pipewire_ready: kani::any(),
    };
    if let Ok(ns) = validate_wasapi_stream(desc) {
        assert!(desc.pipewire_ready);
        assert!(is_supported_wasapi_rate(desc.sample_rate_hz));
        assert!(desc.channels > 0 && desc.channels <= WASAPI_MAX_CHANNELS);
        assert!(ns > 0 && ns <= AUDIO_MAX_QUANTUM_NS);
    }

    let ch: u8 = kani::any();
    let gain: u16 = kani::any();
    let fin: bool = kani::any();
    if validate_dualsense_haptic_frame(ch, gain, fin).is_ok() {
        assert_eq!(ch, DUALSENSE_HAPTIC_CHANNELS);
        assert!(gain <= HAPTIC_MAX_GAIN_PERMILLE);
        assert!(fin);
    }
}

#[kani::proof]
fn kani_hid_report_and_trigger_bounds() {
    let transport = if kani::any() {
        HidTransport::Usb
    } else {
        HidTransport::Bluetooth
    };
    let len: usize = kani::any();
    if validate_hid_report_len(transport, len).is_ok() {
        assert!(len > 0);
        match transport {
            HidTransport::Usb => {
                assert!(len <= HID_REPORT_USB_MAX_BYTES);
            }
            HidTransport::Bluetooth => {
                assert!(len <= HID_REPORT_BT_MAX_BYTES);
            }
        }
    }

    let eff = TriggerEffect {
        mode: kani::any(),
        start_pos: kani::any(),
        end_pos: kani::any(),
        force: kani::any(),
        frequency_hz: kani::any(),
    };
    if validate_trigger_effect(eff).is_ok() {
        assert!(eff.mode <= MAX_TRIGGER_MODE);
        if eff.mode == HID_TRIGGER_MODE_SECTION {
            assert!(eff.start_pos <= eff.end_pos);
        }
        if eff.mode == HID_TRIGGER_MODE_VIBRATION {
            assert!(eff.frequency_hz > 0);
        }
    }

    let raw: u8 = kani::any();
    let cap: u8 = kani::any();
    assert!(clamp_rumble_duty(raw, cap) <= cap);

    let prev: u32 = kani::any();
    let next: u32 = kani::any();
    if validate_rumble_seq(prev, next).is_ok() {
        assert!(next > prev);
    }
}

#[kani::proof]
fn kani_pointer_lock_and_portal_bounds() {
    let lock = PointerLockRequest {
        surface_id: kani::any(),
        relative_supported: kani::any(),
        focused: kani::any(),
    };
    if validate_pointer_lock(lock).is_ok() {
        assert!(lock.surface_id != 0 && lock.relative_supported && lock.focused);
    }

    let picker = PortalPickerRequest {
        user_gesture: kani::any(),
        title_len: kani::any(),
        filter_count: kani::any(),
        max_filter_len: kani::any(),
        has_traversal_or_shell_meta: kani::any(),
    };
    if validate_portal_picker(picker).is_ok() {
        assert!(picker.user_gesture);
        assert!(picker.title_len <= WAYLAND_MAX_TITLE_BYTES);
        assert!(picker.filter_count <= PORTAL_MAX_FILTERS);
        assert!(picker.max_filter_len <= PORTAL_MAX_FILTER_BYTES);
        assert!(!picker.has_traversal_or_shell_meta);
    }
}
