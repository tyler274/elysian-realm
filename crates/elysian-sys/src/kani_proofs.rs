//! Kani bounded model-checking proofs for `elysian-sys`.

use crate::backend::KernelArch;
use crate::cap::{CAP_RIGHTS_ALL, CapRights};
use crate::error::ElysiaError;
use crate::latch::AtomicSysLatch;
use crate::linux74::{
    FUTEX_WAITV_MAX, IOURING_MAX_ENTRIES, build_futex_waitv, build_io_uring_setup, build_mseal,
};
use crate::rt::{
    ElfAuxv, MAX_TLS_BYTES, MIN_STACK_BYTES, StartupPlan, TlsBlockSpec, USER_VA_LIMIT_X86_64,
    validate_startup_plan,
};

#[kani::proof]
fn kani_cap_rights_attenuation_monotonic() {
    let a: u32 = kani::any();
    let b: u32 = kani::any();
    if let (Ok(ra), Ok(rb)) = (CapRights::new(a), CapRights::new(b)) {
        let att = ra.attenuate(rb);
        assert!(ra.contains(att.bits()));
        assert!(rb.contains(att.bits()));
        assert!((att.bits() & !CAP_RIGHTS_ALL) == 0);
    }
}

#[kani::proof]
fn kani_linux74_builders_bounded() {
    let entries: u32 = kani::any();
    if build_io_uring_setup(KernelArch::X86_64, entries, 0).is_ok() {
        assert!(entries > 0 && entries.is_power_of_two() && entries <= IOURING_MAX_ENTRIES);
    }
    let waiters: u64 = kani::any();
    let count: u32 = kani::any();
    if build_futex_waitv(KernelArch::Aarch64, waiters, count, 0).is_ok() {
        assert!(waiters != 0 && count > 0 && count <= FUTEX_WAITV_MAX);
    }
    let addr: u64 = kani::any();
    let len: u64 = kani::any();
    if build_mseal(KernelArch::X86_64, addr, len, 0).is_ok() {
        assert!(len > 0 && (addr & 4095) == 0 && (len & 4095) == 0);
        assert!(addr.checked_add(len).is_some());
    }
}

#[kani::proof]
fn kani_startup_plan_bounds_sound() {
    let plan = StartupPlan {
        auxv: ElfAuxv {
            page_size: kani::any(),
            entry_va: kani::any(),
            phdr_va: kani::any(),
            phnum: kani::any(),
        },
        tls: TlsBlockSpec {
            filesz: kani::any(),
            memsz: kani::any(),
            align: kani::any(),
        },
        stack_top_va: kani::any(),
        stack_bytes: kani::any(),
    };
    if validate_startup_plan(&plan).is_ok() {
        assert!(plan.auxv.entry_va > 0 && plan.auxv.entry_va < USER_VA_LIMIT_X86_64);
        assert!(plan.tls.filesz <= plan.tls.memsz && plan.tls.memsz <= MAX_TLS_BYTES);
        assert!(plan.stack_bytes >= MIN_STACK_BYTES && plan.stack_top_va >= plan.stack_bytes);
    }
}

#[kani::proof]
#[kani::unwind(2)]
fn kani_sys_latch_fault_absorbs() {
    let latch = AtomicSysLatch::new();
    let ready_first: bool = kani::any();
    if ready_first {
        assert!(latch.mark_ready().is_ok());
    }
    assert!(latch.fault() >= 1);
    assert!(latch.is_faulted());
    assert!(!latch.is_ready());
    assert_eq!(latch.mark_ready(), Err(ElysiaError::eio()));
}
