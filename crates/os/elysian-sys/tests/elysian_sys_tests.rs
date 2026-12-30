//! Integration tests for `elysian-sys`.

use elysian_sys::{
    AtomicSysLatch, CAP_RIGHT_CLOSE, CAP_RIGHT_CTRL, CAP_RIGHT_MAP, CAP_RIGHT_READ, CAP_RIGHTS_ALL,
    CapKind, CapRights, EACCES, EBADF, EINVAL, EIO, ElfAuxv, ElysiaError,
    IORING_SETUP_DEFER_TASKRUN, KernelArch, LANDLOCK_ABI_V6, Linux74Syscall, MAX_NVME_P2P_BYTES,
    MIN_STACK_BYTES, MockKernelBackend, OwnedCap, RawKernelBackend, SYS_ELYSIA_DMABUF_NVME_P2P,
    SYS_ELYSIA_NTSYNC_IOCP, StartupPlan, TlsBlockSpec, USER_VA_LIMIT_X86_64, alsa_mmap_sync,
    build_futex_waitv, build_io_uring_setup, build_landlock_create, build_modern_frame,
    build_mseal, build_pidfd_open, configure_fast_veh_teb, ntsync_iocp_wait, query_write_watch,
    submit_dmabuf_nvme_p2p, validate_startup_plan, vgsp_slice_ctrl, zfs_dataset_op,
};

#[test]
fn error_model_no_tls_errno() {
    assert_eq!(ElysiaError::from_raw_result(42), Ok(42));
    assert_eq!(
        ElysiaError::from_raw_result(-(EINVAL as isize)),
        Err(ElysiaError::einval())
    );
    assert_eq!(
        ElysiaError::from_raw_result(-(EBADF as isize)),
        Err(ElysiaError::ebadf())
    );
    assert_eq!(
        ElysiaError::from_raw_result(isize::MIN),
        Err(ElysiaError::eio())
    );
    assert_eq!(ElysiaError::from_errno(0), None);
    assert_eq!(ElysiaError::from_errno(-1), None);
}

#[test]
fn linear_cap_lifecycle_and_rights_attenuation() {
    let mut backend = MockKernelBackend::new(KernelArch::X86_64);
    let full = CapRights::new(CAP_RIGHTS_ALL).unwrap();
    let id = backend.alloc_cap(CapKind::NtsyncIocp, full).unwrap();
    assert!(backend.is_open(id));

    let mut cap = OwnedCap::new(id, CapKind::NtsyncIocp, full);
    assert!(ntsync_iocp_wait(&mut backend, cap.borrow(), 1000).is_ok());

    // Attenuate to READ | CLOSE only; CTRL must now fail closed with EACCES.
    let ro = CapRights::new(CAP_RIGHT_READ | CAP_RIGHT_CLOSE).unwrap();
    cap.attenuate(ro);
    assert_eq!(
        ntsync_iocp_wait(&mut backend, cap.borrow(), 1000),
        Err(ElysiaError::from_errno(EACCES).unwrap())
    );
    assert!(cap.close(&mut backend).is_ok());
    assert!(!backend.is_open(id));
    // Direct backend double-close also fails closed with EBADF.
    assert_eq!(backend.close_cap(id), Err(ElysiaError::ebadf()));
}

#[test]
fn linux74_and_native_wrappers_dispatch_cleanly() {
    let mut backend = MockKernelBackend::new(KernelArch::X86_64);
    let u = build_io_uring_setup(KernelArch::X86_64, 128, IORING_SETUP_DEFER_TASKRUN).unwrap();
    assert_eq!(u.nr, Linux74Syscall::IoUringSetup.nr(KernelArch::X86_64));
    assert!(build_io_uring_setup(KernelArch::X86_64, 3, 0).is_err());
    assert!(build_futex_waitv(KernelArch::Aarch64, 0x1000, 4, 0).is_ok());
    assert!(build_futex_waitv(KernelArch::Aarch64, 0, 4, 0).is_err());
    assert!(build_mseal(KernelArch::X86_64, 0x1_0000, 4096, 0).is_ok());
    assert!(build_mseal(KernelArch::X86_64, u64::MAX - 4095, 8192, 0).is_err());
    assert!(build_pidfd_open(KernelArch::X86_64, 42, 0).is_ok());
    assert!(build_landlock_create(KernelArch::X86_64, LANDLOCK_ABI_V6, 0x2000, 16).is_ok());
    let rseq = build_modern_frame(KernelArch::Aarch64, Linux74Syscall::Rseq, [0; 6]);
    assert_eq!(rseq.nr, 293);

    let full = CapRights::new(CAP_RIGHT_CTRL | CAP_RIGHT_MAP | CAP_RIGHT_CLOSE).unwrap();
    let nvme_id = backend.alloc_cap(CapKind::DmabufNvme, full).unwrap();
    let nvme_cap = OwnedCap::new(nvme_id, CapKind::DmabufNvme, full);
    assert!(submit_dmabuf_nvme_p2p(&mut backend, nvme_cap.borrow(), 16, 4096).is_ok());
    assert!(
        submit_dmabuf_nvme_p2p(
            &mut backend,
            nvme_cap.borrow(),
            16,
            MAX_NVME_P2P_BYTES + 4096
        )
        .is_err()
    );
    assert!(configure_fast_veh_teb(&mut backend, 8, 0x1000, 0x2000).is_ok());
    assert!(query_write_watch(&mut backend, 0x1_0000, 8192).is_ok());
    assert!(vgsp_slice_ctrl(&mut backend, nvme_cap.borrow(), 1, 0).is_ok());
    assert!(alsa_mmap_sync(&mut backend, nvme_cap.borrow(), 64).is_ok());
    assert!(zfs_dataset_op(&mut backend, nvme_cap.borrow(), 2).is_ok());
    assert_eq!(
        backend.recorded_frames().last().unwrap().nr,
        SYS_ELYSIA_DMABUF_NVME_P2P + 3
    );
    assert_eq!(backend.recorded_frames()[0].nr, SYS_ELYSIA_DMABUF_NVME_P2P);
    let _ = SYS_ELYSIA_NTSYNC_IOCP;
    nvme_cap.close(&mut backend).unwrap();
}

#[test]
fn rt_startup_plan_and_absorbing_latch() {
    let valid = StartupPlan {
        auxv: ElfAuxv {
            page_size: 4096,
            entry_va: 0x40_1000,
            phdr_va: 0x40_0040,
            phnum: 4,
        },
        tls: TlsBlockSpec {
            filesz: 64,
            memsz: 128,
            align: 16,
        },
        stack_top_va: 0x7fff_0000,
        stack_bytes: MIN_STACK_BYTES,
    };
    assert!(validate_startup_plan(&valid).is_ok());
    let mut bad_entry = valid;
    bad_entry.auxv.entry_va = USER_VA_LIMIT_X86_64;
    assert_eq!(
        validate_startup_plan(&bad_entry),
        Err(ElysiaError::einval())
    );

    let latch = AtomicSysLatch::new();
    assert!(latch.mark_ready().is_ok());
    assert!(latch.is_ready());
    assert!(latch.fault() >= 2);
    assert!(latch.is_faulted());
    assert!(!latch.is_ready());
    assert_eq!(
        latch.mark_ready(),
        Err(ElysiaError::from_errno(EIO).unwrap())
    );
}
