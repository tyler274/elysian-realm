//! Pure-safe `#![no_std]` (`+ alloc`) pre-cutover readiness gate, fail-closed
//! host-storage VFIO/USB denylist, 3-device stub simulation matrix, baseline
//! non-regression checker, and GPU restore-trap latch (`DAB-1480`, `M28.6`).
//!
//! Composes [`elysian_nested_virt_oracle`] for nested virtualization capability
//! negotiation, MMIO poison rejection, and `L0`/`L1`/`L2` DMA isolation.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod baseline;
pub mod latch;
pub mod matrix;
pub mod policy;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use baseline::{
    BASELINE_SCHEMA, BaselineCounts, BaselineError, ReadinessBaseline,
    check_baseline_non_regression, parse_readiness_baseline,
};
pub use elysian_nested_virt_oracle::{
    HypervisorBackend, MMIO_POISON_32, MMIO_POISON_64, NestedCaps, OracleError, PhysRange,
    check_l1_l2_dma_isolation, check_nested_mmio_read_u32, check_nested_mmio_read_u64,
    negotiate_l2_caps,
};
pub use latch::{AtomicCutoverLatch, CutoverLatchError, RestoreLatchState};
pub use matrix::{
    CYRENE_X86_64_MATRIX, DeviceMatrixProfile, DeviceMatrixReport, DeviceTarget, FirmwareMode,
    LAPTOP_X86_64_MATRIX, STUB_CHECK_COUNT, StubCheckKind, StubCheckResult, TABLET_AARCH64_MATRIX,
    TargetArch, VerificationTier, canonical_matrix_profiles, run_3device_stub_matrix,
    run_device_stub_matrix,
};
pub use policy::{
    BusTransport, DENY_SAMSUNG_980_PRO_DEVICE, DENY_SAMSUNG_980_PRO_VENDOR,
    DENY_SAMSUNG_990_PRO_DEVICE, DENY_SAMSUNG_990_PRO_VENDOR, DeviceClass, OPTIN_HID_KBD_DEVICE,
    OPTIN_HID_KBD_VENDOR, OPTIN_HID_MOUSE_DEVICE, OPTIN_HID_MOUSE_VENDOR, OPTIN_RTL9210_DEVICE,
    OPTIN_RTL9210_VENDOR, OPTIN_RTX4090_AUDIO_DEVICE, OPTIN_RTX4090_AUDIO_VENDOR,
    OPTIN_RTX4090_DEVICE, OPTIN_RTX4090_VENDOR, OPTIN_SCARLETT_DEVICE, OPTIN_SCARLETT_VENDOR,
    OPTIN_UPS_DEVICE, OPTIN_UPS_VENDOR, OPTIN_USB_AUDIO_ALT_DEVICE, OPTIN_USB_AUDIO_ALT_VENDOR,
    OPTIN_WEBCAM_DEVICE, OPTIN_WEBCAM_VENDOR, OPTIN_WIFI_BT_DEVICE, OPTIN_WIFI_BT_VENDOR,
    PassthroughCandidate, PciBdf, PciId, PolicyError, StorageBackingRole, evaluate_gpu_vfio_pair,
    evaluate_host_storage_denylist, evaluate_passthrough_candidate, is_allowlisted_optin_id,
    is_denied_host_storage_id, is_gpu_vfio_id,
};
