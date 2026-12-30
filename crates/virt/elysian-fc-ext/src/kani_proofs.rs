//! Assume-free Kani bounded model-checking proofs for `elysian-fc-ext`.

use crate::cpuid::{
    AMD_SVM_ECX_BIT, CpuVendor, INTEL_VMX_ECX_BIT, NestedVirtPolicy, allowed_nested_msrs,
    compute_cpuid_masks,
};
use crate::gdbstub::{GDB_PORT_MIN, is_valid_gdb_tcp};

#[kani::proof]
fn proof_gdb_tcp_requires_loopback_and_unpriv_port() {
    let ip: [u8; 4] = kani::any();
    let port: u16 = kani::any();
    let ok = is_valid_gdb_tcp(ip, port);
    assert!(ok == (ip == [127, 0, 0, 1] && port >= GDB_PORT_MIN));
}

#[kani::proof]
fn proof_disabled_nested_virt_clears_svm_and_vmx() {
    let v_idx: u8 = kani::any();
    let vendor = match v_idx % 3 {
        0 => CpuVendor::Amd,
        1 => CpuVendor::Intel,
        _ => CpuVendor::Unknown,
    };
    let policy = NestedVirtPolicy {
        enable_nested_virt: false,
        vendor,
        allow_amd_npt: kani::any(),
        allow_amd_nrip: kani::any(),
        allow_amd_flush_by_asid: kani::any(),
    };
    let masks = compute_cpuid_masks(&policy).unwrap();
    assert!(masks[0].ecx_and & AMD_SVM_ECX_BIT == 0);
    assert!(masks[0].ecx_or == 0);
    assert!(masks[1].ecx_and & INTEL_VMX_ECX_BIT == 0);
    assert!(masks[1].ecx_or == 0);
    assert!(allowed_nested_msrs(&policy).is_empty());
}
