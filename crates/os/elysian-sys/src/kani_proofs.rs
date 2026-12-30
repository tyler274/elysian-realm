//! Kani bounded model-checking proofs for `elysian-sys`.

use crate::abi::{
    DirectSyscall, GRND_ALLOWED_FLAGS, MFD_ALLOWED_FLAGS, OPEN_ALLOWED_FLAGS, OpenHow,
    PIPE2_ALLOWED_FLAGS, RESOLVE_ALLOWED_FLAGS,
};
use crate::backend::KernelArch;
use crate::cap::{CAP_RIGHTS_ALL, CapRights};
use crate::core::{
    Fd, validate_getrandom_flags, validate_memfd_flags, validate_open_how, validate_pipe2_flags,
};
use crate::elysia_ext::{ElysiaNtsyncDesc, ElysiaVehDesc, MAX_NTSYNC_WAIT_OBJECTS, MAX_VEH_DEPTH};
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

#[kani::proof]
fn kani_open_how_validation_sound() {
    let how = OpenHow {
        flags: kani::any(),
        mode: kani::any(),
        resolve: kani::any(),
    };
    if validate_open_how(&how).is_ok() {
        assert!((how.flags & !OPEN_ALLOWED_FLAGS) == 0);
        assert!((how.resolve & !RESOLVE_ALLOWED_FLAGS) == 0);
        assert!((how.mode & !0o7777) == 0);
    }
    let p2: u32 = kani::any();
    if validate_pipe2_flags(p2).is_ok() {
        assert!((p2 & !PIPE2_ALLOWED_FLAGS) == 0);
    }
    let mfd: u32 = kani::any();
    if validate_memfd_flags(mfd).is_ok() {
        assert!((mfd & !MFD_ALLOWED_FLAGS) == 0);
    }
    let grnd: u32 = kani::any();
    if validate_getrandom_flags(grnd).is_ok() {
        assert!((grnd & !GRND_ALLOWED_FLAGS) == 0);
    }
}

#[kani::proof]
fn kani_fd_rejects_negative_and_closes_once() {
    let raw: i32 = kani::any();
    match Fd::new(raw) {
        Ok(fd) => {
            assert!(raw >= 0);
            assert_eq!(fd.as_raw(), raw);
            let mut closed_count = 0u32;
            let res: Result<(), ElysiaError> = fd.close_with(|v| {
                assert_eq!(v, raw);
                closed_count += 1;
                Ok(())
            });
            assert!(res.is_ok());
            assert_eq!(closed_count, 1);
        }
        Err(e) => {
            assert!(raw < 0);
            assert_eq!(e, ElysiaError::ebadf());
        }
    }
}

#[kani::proof]
fn kani_veh_and_ntsync_descs_bounded() {
    let depth: u32 = kani::any();
    let fs_base: u64 = kani::any();
    let gs_base: u64 = kani::any();
    if let Ok(desc) = ElysiaVehDesc::new(depth, fs_base, gs_base) {
        assert!(desc.max_depth >= 1 && desc.max_depth <= MAX_VEH_DEPTH);
    } else {
        assert!(depth == 0 || depth > MAX_VEH_DEPTH);
    }

    let count: usize = kani::any();
    let timeout_ns: u64 = kani::any();
    let wait_all: bool = kani::any();
    if let Ok(desc) = ElysiaNtsyncDesc::new(count, timeout_ns, wait_all) {
        assert!(desc.count >= 1 && desc.count <= MAX_NTSYNC_WAIT_OBJECTS);
    } else {
        assert!(count == 0 || count > MAX_NTSYNC_WAIT_OBJECTS);
    }
}

#[kani::proof]
fn kani_direct_syscall_nrs_nonzero_or_read() {
    let x86_read = DirectSyscall::Read.nr(KernelArch::X86_64);
    let arm_read = DirectSyscall::Read.nr(KernelArch::Aarch64);
    assert_eq!(x86_read, 0);
    assert_eq!(arm_read, 63);
    assert_eq!(
        DirectSyscall::IoUringSetup.nr(KernelArch::X86_64),
        DirectSyscall::IoUringSetup.nr(KernelArch::Aarch64)
    );
    assert_eq!(
        DirectSyscall::Openat2.nr(KernelArch::X86_64),
        DirectSyscall::Openat2.nr(KernelArch::Aarch64)
    );
    assert_eq!(
        DirectSyscall::FutexWaitv.nr(KernelArch::X86_64),
        DirectSyscall::FutexWaitv.nr(KernelArch::Aarch64)
    );
    assert!(DirectSyscall::Openat2.nr(KernelArch::X86_64) > 0);
    assert!(DirectSyscall::Getpid.nr(KernelArch::X86_64) > 0);
    assert!(DirectSyscall::Getpid.nr(KernelArch::Aarch64) > 0);
}
