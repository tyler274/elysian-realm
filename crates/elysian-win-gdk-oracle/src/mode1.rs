//! Always-run Mode-1 deterministic synthetic oracle exercising
//! `elysian-win-abi`, `elysian-dx12-runtime`, and `elysian-win-io-haptics`.

use alloc::vec::Vec;

use elysian_dx12_runtime::{
    ColorSpace, HdrEotf, PAGE_SIZE_BYTES, VkHdrMetadataExt, VrrPacingRange, WpColorMgmtSurface,
    WriteWatchHeapConfig, WriteWatchTracker, compute_frame_budget_ns, validate_cache_key,
    validate_color_mgmt_surface, validate_hdr_metadata, validate_vrr_pacing,
};
use elysian_win_abi::{
    ALL_NATIVE_CAPS, HostKernelKind, MAX_HIDRAW_QUEUE_DEPTH, MAX_VEH_NESTING_DEPTH, WIN_ABI_MAGIC,
    WIN_ABI_VERSION, WinAbiDescriptor, negotiate_descriptor,
};
use elysian_win_io_haptics::audio_haptics::{
    AudioSampleFormat, WasapiStreamDesc, sanitize_haptic_sample, validate_dualsense_haptic_frame,
    validate_wasapi_stream,
};
use elysian_win_io_haptics::directstorage::{
    DirectStorageCaps, DirectStorageRead, StorageRoute, is_nvme_pci_allowed, select_storage_route,
    validate_ds_read,
};
use elysian_win_io_haptics::hid_input::{
    HidTransport, TriggerEffect, clamp_rumble_duty, validate_hid_report_len, validate_rumble_seq,
    validate_trigger_effect,
};
use elysian_win_io_haptics::wayland_portal::{
    PointerLockRequest, PortalPickerRequest, is_portal_label_safe, validate_pointer_lock,
    validate_portal_picker,
};

use crate::OracleError;
use crate::pe64::{build_synthetic_pe64, parse_pe64_header};

/// Number of deterministic Mode-1 checks executed by [`run_mode1_synthetic_oracle`].
pub const MODE1_CHECK_COUNT: u32 = 8;

/// Structured result summary from [`run_mode1_synthetic_oracle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode1Summary {
    /// Total checks executed (`MODE1_CHECK_COUNT`).
    pub total_checks: u32,
    /// Number of checks that passed.
    pub passed_checks: u32,
    /// Number of checks that failed.
    pub failed_checks: u32,
    /// `true` iff every Mode-1 check passed.
    pub all_passed: bool,
}

fn check_pe64() -> bool {
    let img = build_synthetic_pe64(4, 0x1000, 0x0001_4000_0000);
    let Ok(hdr) = parse_pe64_header(&img) else {
        return false;
    };
    hdr.section_count == 4 && hdr.entry_rva == 0x1000 && parse_pe64_header(&[0u8; 32]).is_err()
}

fn check_win_abi() -> bool {
    let desc = WinAbiDescriptor {
        magic: WIN_ABI_MAGIC,
        abi_version: WIN_ABI_VERSION,
        native_caps: ALL_NATIVE_CAPS,
        fallback_caps: ALL_NATIVE_CAPS,
        max_veh_depth: MAX_VEH_NESTING_DEPTH,
        max_hidraw_depth: MAX_HIDRAW_QUEUE_DEPTH,
    };
    let ok = negotiate_descriptor(&desc, HostKernelKind::Elysia).is_ok();
    let bad = negotiate_descriptor(
        &WinAbiDescriptor { magic: 0, ..desc },
        HostKernelKind::Elysia,
    )
    .is_err();
    ok && bad
}

fn check_dx12_display_and_cache() -> bool {
    let vrr = VrrPacingRange {
        min_hz: 48,
        max_hz: 240,
        target_hz: 120,
        enabled: true,
    };
    let hdr = VkHdrMetadataExt {
        primaries: [(34000, 16000), (13250, 34500), (7500, 3000)],
        white_point: (15635, 16450),
        max_luminance_nits: 1000,
        min_luminance_millinits: 1,
        max_cll_nits: 1000,
        max_fall_nits: 400,
        eotf: HdrEotf::St2084Pq,
    };
    let surf = WpColorMgmtSurface {
        color_space: ColorSpace::Bt2020Pq,
        eotf: HdrEotf::St2084Pq,
        sdr_white_nits: 203,
        max_luminance_nits: 1000,
    };
    let good_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    validate_vrr_pacing(vrr).is_ok()
        && compute_frame_budget_ns(120).is_ok()
        && validate_hdr_metadata(hdr).is_ok()
        && validate_color_mgmt_surface(surf).is_ok()
        && validate_cache_key(good_key).is_ok()
        && validate_cache_key("BAD").is_err()
}

fn check_write_watch() -> bool {
    let cfg = WriteWatchHeapConfig {
        base_addr: 0x0010_0000,
        total_pages: 64,
    };
    let Ok(mut tracker) = WriteWatchTracker::new(cfg) else {
        return false;
    };
    if tracker.mark_dirty_range(0, PAGE_SIZE_BYTES * 3).is_err() {
        return false;
    }
    let mut out = Vec::new();
    matches!(tracker.collect_dirty_pages(&mut out, 8, true), Ok(3))
}

fn check_directstorage() -> bool {
    let route = select_storage_route(DirectStorageCaps {
        has_dmabuf_nvme_p2p: false,
        has_io_uring: true,
        device_is_denylisted: false,
    });
    let read_ok = validate_ds_read(DirectStorageRead {
        offset: 0,
        len: 4096,
        dest_aligned: true,
        gpu_dest_valid: true,
    })
    .is_ok();
    let deny_ok = !is_nvme_pci_allowed("144d:a80a") && !is_nvme_pci_allowed("144d:a80c");
    let block_route = select_storage_route(DirectStorageCaps {
        has_dmabuf_nvme_p2p: true,
        has_io_uring: true,
        device_is_denylisted: true,
    })
    .is_err();
    matches!(route, Ok(StorageRoute::IoUringFallback)) && read_ok && deny_ok && block_route
}

fn check_wasapi_dualsense() -> bool {
    let stream_ok = validate_wasapi_stream(WasapiStreamDesc {
        sample_rate_hz: 48_000,
        channels: 4,
        frames_per_quantum: 64,
        format: AudioSampleFormat::F32,
        shared_mode: false,
        pipewire_ready: true,
    })
    .is_ok();
    let frame_ok = validate_dualsense_haptic_frame(4, 500, true).is_ok();
    let sample_ok = sanitize_haptic_sample(f32::NAN, 500) == 0.0;
    stream_ok && frame_ok && sample_ok
}

fn check_hidraw_input() -> bool {
    validate_hid_report_len(HidTransport::Usb, 64).is_ok()
        && validate_trigger_effect(TriggerEffect {
            mode: 1,
            start_pos: 1,
            end_pos: 8,
            force: 4,
            frequency_hz: 0,
        })
        .is_ok()
        && clamp_rumble_duty(250, 200) == 200
        && validate_rumble_seq(1, 2).is_ok()
        && validate_rumble_seq(2, 2).is_err()
}

fn check_wayland_portal() -> bool {
    validate_pointer_lock(PointerLockRequest {
        surface_id: 1,
        relative_supported: true,
        focused: true,
    })
    .is_ok()
        && validate_portal_picker(PortalPickerRequest {
            user_gesture: true,
            title_len: 9,
            filter_count: 1,
            max_filter_len: 16,
            has_traversal_or_shell_meta: false,
        })
        .is_ok()
        && is_portal_label_safe("Save Game")
        && !is_portal_label_safe("bad\nlabel")
}

/// Executes all [`MODE1_CHECK_COUNT`] deterministic synthetic oracle checks.
pub fn run_mode1_synthetic_oracle() -> Result<Mode1Summary, OracleError> {
    let results = [
        check_pe64(),
        check_win_abi(),
        check_dx12_display_and_cache(),
        check_write_watch(),
        check_directstorage(),
        check_wasapi_dualsense(),
        check_hidraw_input(),
        check_wayland_portal(),
    ];
    let passed_checks = results.iter().filter(|&&ok| ok).count() as u32;
    let failed_checks = MODE1_CHECK_COUNT - passed_checks;
    let summary = Mode1Summary {
        total_checks: MODE1_CHECK_COUNT,
        passed_checks,
        failed_checks,
        all_passed: failed_checks == 0,
    };
    if summary.all_passed {
        Ok(summary)
    } else {
        Err(OracleError::Mode1Failure)
    }
}
