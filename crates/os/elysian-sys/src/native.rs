//! First-class typed Elysia-native kernel wrappers (zero `libc`).

use crate::backend::{RawKernelBackend, SyscallFrame};
use crate::cap::{BorrowedCap, CAP_RIGHT_CTRL, CAP_RIGHT_MAP};
use crate::error::ElysiaError;

/// Base number for Elysia-native direct syscall namespace (`0xE175_0000`).
pub const ELYSIA_NATIVE_SYS_BASE: u64 = 0xE175_0000;
/// `elysia-ntsync` / IOCP completion port submit/wait.
pub const SYS_ELYSIA_NTSYNC_IOCP: u64 = ELYSIA_NATIVE_SYS_BASE + 1;
/// Fast-VEH and Dual-GS TEB configuration.
pub const SYS_ELYSIA_FAST_VEH_TEB: u64 = ELYSIA_NATIVE_SYS_BASE + 2;
/// `VirtualAlloc2` placeholders and `MEM_WRITE_WATCH` dirty queries.
pub const SYS_ELYSIA_WRITE_WATCH: u64 = ELYSIA_NATIVE_SYS_BASE + 3;
/// `elysia-dmabuf-nvme` NVMe-to-VRAM P2P submission.
pub const SYS_ELYSIA_DMABUF_NVME_P2P: u64 = ELYSIA_NATIVE_SYS_BASE + 4;
/// `elysia-vgsp` / `vfio-mdev` tenant vGPU slice control.
pub const SYS_ELYSIA_VGSP_SLICE: u64 = ELYSIA_NATIVE_SYS_BASE + 5;
/// ALSA zero-copy `mmap` PCM ring sync (`SYNC_PTR`).
pub const SYS_ELYSIA_ALSA_MMAP_SYNC: u64 = ELYSIA_NATIVE_SYS_BASE + 6;
/// `elysia-zfs` dataset/snapshot capability operation.
pub const SYS_ELYSIA_ZFS_DATASET_OP: u64 = ELYSIA_NATIVE_SYS_BASE + 7;

/// Maximum NVMe-to-VRAM P2P transfer size per request (64 MiB).
pub const MAX_NVME_P2P_BYTES: u64 = 67_108_864;

/// Dispatches an `elysia-ntsync`/IOCP completion wait requiring `CAP_RIGHT_CTRL`.
pub fn ntsync_iocp_wait<B: RawKernelBackend>(
    backend: &mut B,
    cap: BorrowedCap<'_>,
    timeout_ns: u64,
) -> Result<usize, ElysiaError> {
    cap.require_rights(CAP_RIGHT_CTRL)?;
    backend.dispatch_raw(SyscallFrame::new(
        SYS_ELYSIA_NTSYNC_IOCP,
        [cap.id().get() as u64, timeout_ns, 0, 0, 0, 0],
    ))
}

/// Configures Fast-VEH nesting depth and Dual-GS TEB state.
pub fn configure_fast_veh_teb<B: RawKernelBackend>(
    backend: &mut B,
    max_depth: u32,
    fs_base: u64,
    gs_base: u64,
) -> Result<usize, ElysiaError> {
    if max_depth == 0 || max_depth > 16 {
        return Err(ElysiaError::einval());
    }
    backend.dispatch_raw(SyscallFrame::new(
        SYS_ELYSIA_FAST_VEH_TEB,
        [max_depth as u64, fs_base, gs_base, 0, 0, 0],
    ))
}

/// Queries dirty pages in a `VirtualAlloc2`/`MEM_WRITE_WATCH` range.
pub fn query_write_watch<B: RawKernelBackend>(
    backend: &mut B,
    base_va: u64,
    byte_len: u64,
) -> Result<usize, ElysiaError> {
    if byte_len == 0 || (base_va & 4095) != 0 || (byte_len & 4095) != 0 {
        return Err(ElysiaError::einval());
    }
    if base_va.checked_add(byte_len).is_none() {
        return Err(ElysiaError::eoverflow());
    }
    backend.dispatch_raw(SyscallFrame::new(
        SYS_ELYSIA_WRITE_WATCH,
        [base_va, byte_len, 0, 0, 0, 0],
    ))
}

/// Submits a 4 KiB-aligned NVMe-to-VRAM P2P transfer capped at 64 MiB.
pub fn submit_dmabuf_nvme_p2p<B: RawKernelBackend>(
    backend: &mut B,
    cap: BorrowedCap<'_>,
    nvme_lba: u64,
    byte_len: u64,
) -> Result<usize, ElysiaError> {
    cap.require_rights(CAP_RIGHT_MAP)?;
    if byte_len == 0 || byte_len > MAX_NVME_P2P_BYTES || (byte_len & 4095) != 0 {
        return Err(ElysiaError::einval());
    }
    backend.dispatch_raw(SyscallFrame::new(
        SYS_ELYSIA_DMABUF_NVME_P2P,
        [cap.id().get() as u64, nvme_lba, byte_len, 0, 0, 0],
    ))
}

/// Sends a control operation to a `vgsp` / `vfio-mdev` tenant GPU slice.
pub fn vgsp_slice_ctrl<B: RawKernelBackend>(
    backend: &mut B,
    cap: BorrowedCap<'_>,
    opcode: u32,
    arg: u64,
) -> Result<usize, ElysiaError> {
    cap.require_rights(CAP_RIGHT_CTRL)?;
    backend.dispatch_raw(SyscallFrame::new(
        SYS_ELYSIA_VGSP_SLICE,
        [cap.id().get() as u64, opcode as u64, arg, 0, 0, 0],
    ))
}

/// Synchronizes an ALSA zero-copy mmap PCM ring pointer.
pub fn alsa_mmap_sync<B: RawKernelBackend>(
    backend: &mut B,
    cap: BorrowedCap<'_>,
    appl_ptr: u64,
) -> Result<usize, ElysiaError> {
    cap.require_rights(CAP_RIGHT_MAP)?;
    backend.dispatch_raw(SyscallFrame::new(
        SYS_ELYSIA_ALSA_MMAP_SYNC,
        [cap.id().get() as u64, appl_ptr, 0, 0, 0, 0],
    ))
}

/// Issues a dataset/snapshot capability operation against `elysia-zfs`.
pub fn zfs_dataset_op<B: RawKernelBackend>(
    backend: &mut B,
    cap: BorrowedCap<'_>,
    opcode: u32,
) -> Result<usize, ElysiaError> {
    cap.require_rights(CAP_RIGHT_CTRL)?;
    backend.dispatch_raw(SyscallFrame::new(
        SYS_ELYSIA_ZFS_DATASET_OP,
        [cap.id().get() as u64, opcode as u64, 0, 0, 0, 0],
    ))
}
