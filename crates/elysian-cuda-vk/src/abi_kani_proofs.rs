//! Zero-`kani::assume` bounded model-checking proofs for CUDA Driver/Runtime
//! C ABI helpers, PCI bus ID round-trips, occupancy bounds, and linker safety.

use crate::abi_types::{
    CU_GET_PROC_ADDRESS_SUCCESS, CU_GET_PROC_ADDRESS_VERSION_NOT_SUFFICIENT, CtxStack, LinkerState,
    MAX_CTX_STACK_DEPTH, compute_device_uuid, occupancy_max_active_blocks, parse_pci_bus_id,
    proc_version_status,
};

#[kani::proof]
#[kani::unwind(6)]
fn kani_ctx_stack_push_pop_bounds() {
    let mut stack = CtxStack::new();
    let v1: u64 = kani::any();
    let v2: u64 = kani::any();
    assert!(stack.is_empty());
    assert!(stack.push(v1).is_ok());
    assert!(stack.push(v2).is_ok());
    assert_eq!(stack.len(), 2);
    assert_eq!(stack.top(), Some(v2));
    assert_eq!(stack.pop(), Some(v2));
    assert_eq!(stack.pop(), Some(v1));
    assert_eq!(stack.pop(), None);
    assert!(MAX_CTX_STACK_DEPTH == 64);
}

#[kani::proof]
fn kani_occupancy_calculator_bounds() {
    let block_size: i32 = kani::any();
    let smem: usize = kani::any();
    let blocks = occupancy_max_active_blocks(block_size, smem);
    assert!(blocks >= 0);
    assert!(blocks <= 16);
    if block_size <= 0 || block_size > 1024 || smem > 65536 {
        assert_eq!(blocks, 0);
    } else {
        assert!((blocks as i64) * (block_size as i64) <= 2048);
    }
}

#[kani::proof]
fn kani_device_uuid_deterministic_and_tagged() {
    let ord: i32 = kani::any();
    let ven: u32 = kani::any();
    let u = compute_device_uuid(ord, ven);
    assert_eq!(u.bytes[0], b'E');
    assert_eq!(u.bytes[1], b'L');
    assert_eq!(u.bytes[2], b'Y');
    assert_eq!(u.bytes[3], b'S');
    assert_eq!(u, compute_device_uuid(ord, ven));
}

#[kani::proof]
fn kani_proc_address_version_monotonic() {
    let ver: i32 = kani::any();
    let min_ver: i32 = kani::any();
    let status = proc_version_status(ver, min_ver);
    if ver >= min_ver {
        assert_eq!(status, CU_GET_PROC_ADDRESS_SUCCESS);
    } else {
        assert_eq!(status, CU_GET_PROC_ADDRESS_VERSION_NOT_SUFFICIENT);
    }
}

#[kani::proof]
fn kani_pci_bus_id_rejects_invalid_zero_bus() {
    assert_eq!(parse_pci_bus_id("0000:00:00.0"), None);
    assert_eq!(parse_pci_bus_id("0000:01:00.0"), Some(0));
    assert_eq!(parse_pci_bus_id("0000:02:00.0"), Some(1));
    assert_eq!(parse_pci_bus_id("0000:01:01.0"), None);
    assert_eq!(parse_pci_bus_id("not-a-bus-id"), None);
}

#[kani::proof]
fn kani_linker_rejects_empty_and_nul_only() {
    let mut linker = LinkerState::new();
    assert!(linker.add_ptx_bytes(&[]).is_err());
    assert!(linker.add_ptx_bytes(&[0]).is_err());
    assert!(linker.complete().is_err());
}

#[kani::proof]
fn kani_select_abi_version_monotonic() {
    use crate::abi_version::{
        CUDA_DEVICE_PROP_COMMON_PREFIX_BYTES, CUDA_DEVICE_PROP_SIZE_V12, device_prop_size_for_abi,
        select_abi_version,
    };
    let v1: i32 = kani::any();
    let v2: i32 = kani::any();
    if v1 <= v2 {
        assert!(select_abi_version(v1) <= select_abi_version(v2));
    }
    let sz = device_prop_size_for_abi(select_abi_version(v1));
    assert!(sz >= CUDA_DEVICE_PROP_COMMON_PREFIX_BYTES);
    assert!(sz <= CUDA_DEVICE_PROP_SIZE_V12);
}

#[kani::proof]
fn kani_driver_version_override_clamped() {
    use crate::abi_version::{
        DEFAULT_REPORTED_DRIVER_VERSION, MAX_SUPPORTED_DRIVER_VERSION,
        MIN_SUPPORTED_DRIVER_VERSION, parse_driver_version_override,
    };
    let floor: i32 = kani::any();
    let out = parse_driver_version_override(None, floor, DEFAULT_REPORTED_DRIVER_VERSION);
    assert!(out >= MIN_SUPPORTED_DRIVER_VERSION);
    assert!(out <= MAX_SUPPORTED_DRIVER_VERSION);
}
