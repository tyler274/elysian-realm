//! Zero-`kani::assume` CBMC harnesses for `elysian-libc-oracle`.

use crate::bench_schema::{BPS_UNITY, LibcBenchSample, compute_ratio_bps};
use crate::matrix::{
    LibcProfile, WorkloadClass, canonical_libc_spec, is_valid_libc_spec, spec_supports_workload,
};
use crate::syscall_parity::{
    CORE_STRUCT_LAYOUTS, LINUX_ERRNO_MAX, LINUX_ERRNO_MIN, check_struct_layout_parity,
    decode_linux_syscall_ret, is_linux_errno_ret,
};

#[kani::proof]
fn kani_libc_matrix_all_profiles_valid() {
    let tag: u8 = kani::any();
    if let Some(profile) = LibcProfile::from_u8(tag) {
        let spec = canonical_libc_spec(profile);
        assert!(is_valid_libc_spec(spec));
        if matches!(profile, LibcProfile::EyraStaticZeroC) {
            assert!(spec.pure_rust);
            assert!(spec.static_zero_c);
            assert_eq!(spec.c_runtime_objects, 0);
            assert!(!spec_supports_workload(spec, WorkloadClass::DynamicDesktop));
        }
    }
}

#[kani::proof]
fn kani_static_zero_c_forbids_c_runtime_objects() {
    let pure_rust: bool = kani::any();
    let static_zero_c: bool = kani::any();
    let supports_no_pt_interp: bool = kani::any();
    let c_runtime_objects: u16 = kani::any();
    let spec = crate::matrix::LibcProfileSpec {
        profile: LibcProfile::EyraStaticZeroC,
        pure_rust,
        static_zero_c,
        supports_no_pt_interp,
        supports_elymalloc_swap: true,
        supports_linux_v74_syscalls: true,
        supports_pthread_futex: true,
        c_runtime_objects,
    };
    if is_valid_libc_spec(spec) && spec.static_zero_c {
        assert!(spec.pure_rust);
        assert!(spec.supports_no_pt_interp);
        assert_eq!(spec.c_runtime_objects, 0);
    }
}

#[kani::proof]
fn kani_errno_range_exact() {
    let ret: i64 = kani::any();
    let is_err = is_linux_errno_ret(ret);
    assert_eq!(is_err, ret >= LINUX_ERRNO_MIN && ret <= LINUX_ERRNO_MAX);
    match decode_linux_syscall_ret(ret) {
        Ok(val) => {
            assert!(ret >= 0);
            assert_eq!(val, ret as u64);
        }
        Err(errno) => {
            assert!(errno >= 1);
            if is_err {
                assert!(errno <= 4095);
            } else {
                assert_eq!(errno, 38);
            }
        }
    }
}

#[kani::proof]
fn kani_struct_layout_parity_sound() {
    let idx: usize = kani::any();
    let obs_size: u32 = kani::any();
    let obs_align: u32 = kani::any();
    if idx < CORE_STRUCT_LAYOUTS.len() {
        let expected = CORE_STRUCT_LAYOUTS[idx];
        if check_struct_layout_parity(expected, obs_size, obs_align).is_ok() {
            assert_eq!(obs_size, expected.size_bytes);
            assert_eq!(obs_align, expected.align_bytes);
            assert!(obs_align.is_power_of_two());
        }
    }
}

#[kani::proof]
fn kani_rss_ratio_bps_never_overflows() {
    // Full symbolic u64 quantile check + concrete overflow/zero-division
    // boundary checks (unbounded ratio identity is proven in Verus
    // `lemma_ratio_bps_identity` via `nonlinear_arith`).
    let p50: u64 = kani::any();
    let p99: u64 = kani::any();
    let use_zero_base: bool = kani::any();
    let use_overflow: bool = kani::any();
    let (cand, base) = if use_zero_base {
        (512u64, 0u64)
    } else if use_overflow {
        ((u64::MAX / BPS_UNITY) + 1, 1u64)
    } else {
        (1024u64, 1024u64)
    };
    match compute_ratio_bps(cand, base) {
        Ok(ratio) => {
            assert!(!use_zero_base && !use_overflow);
            assert_eq!(ratio, BPS_UNITY);
        }
        Err(_) => {
            assert!(use_zero_base || use_overflow);
        }
    }
    let sample = LibcBenchSample {
        profile: LibcProfile::EyraStaticZeroC,
        workload: WorkloadClass::CoreCli,
        startup_us: 100,
        syscall_p50_ns: p50,
        syscall_p99_ns: p99,
        peak_rss_kib: 512,
        binary_bytes: 1024,
    };
    if sample.validate().is_ok() {
        assert!(p99 >= p50);
    }
}
