//! Direct-dispatch backend trait, bare-metal syscall frame contracts, and
//! host/Miri/Kani `MockKernelBackend`.

use alloc::vec::Vec;

use crate::cap::{CapId, CapKind, CapRights};
use crate::error::ElysiaError;

/// Maximum open capabilities tracked by [`MockKernelBackend`].
pub const MAX_MOCK_CAPS: usize = 256;

/// Target CPU architecture ABI for raw syscall numbering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelArch {
    /// `x86_64` Linux/Elysia `syscall` register ABI.
    X86_64,
    /// `aarch64` Linux/Elysia `svc #0` register ABI.
    Aarch64,
}

/// Pure-safe representation of a 6-argument direct-to-kernel syscall frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyscallFrame {
    /// Architecture-specific syscall number.
    pub nr: u64,
    /// Argument registers `a0..a5`.
    pub args: [u64; 6],
}

impl SyscallFrame {
    /// Constructs a syscall frame with zeroed unused arguments.
    pub const fn new(nr: u64, args: [u64; 6]) -> Self {
        Self { nr, args }
    }
}

/// Direct-to-kernel dispatch interface avoiding `libc` completely.
pub trait RawKernelBackend {
    /// Returns the ABI architecture served by this backend.
    fn arch(&self) -> KernelArch;

    /// Dispatches a validated syscall frame directly to the kernel boundary.
    fn dispatch_raw(&mut self, frame: SyscallFrame) -> Result<usize, ElysiaError>;

    /// Closes an owned capability handle exactly once.
    fn close_cap(&mut self, id: CapId) -> Result<(), ElysiaError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MockCapEntry {
    id: CapId,
    kind: CapKind,
    rights: CapRights,
    open: bool,
}

/// Pure-safe in-memory backend tracking capability ownership, double-closes,
/// and recorded syscall frames for host, Miri, and Kani testing.
#[derive(Clone, Debug)]
pub struct MockKernelBackend {
    arch: KernelArch,
    next_id: u32,
    caps: Vec<MockCapEntry>,
    frames: Vec<SyscallFrame>,
}

impl MockKernelBackend {
    /// Creates an empty mock backend for `arch`.
    pub const fn new(arch: KernelArch) -> Self {
        Self {
            arch,
            next_id: 1,
            caps: Vec::new(),
            frames: Vec::new(),
        }
    }

    /// Allocates a new live capability handle with `kind` and `rights`.
    pub fn alloc_cap(&mut self, kind: CapKind, rights: CapRights) -> Result<CapId, ElysiaError> {
        let open_count = self.caps.iter().filter(|c| c.open).count();
        if open_count >= MAX_MOCK_CAPS {
            return Err(ElysiaError::enomem());
        }
        let raw = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(ElysiaError::eoverflow)?;
        let id = CapId::new(raw).ok_or_else(ElysiaError::ebadf)?;
        self.caps.push(MockCapEntry {
            id,
            kind,
            rights,
            open: true,
        });
        Ok(id)
    }

    /// Returns whether `id` is currently open.
    pub fn is_open(&self, id: CapId) -> bool {
        self.caps.iter().any(|c| c.id == id && c.open)
    }

    /// Returns the number of currently open capabilities.
    pub fn open_count(&self) -> usize {
        self.caps.iter().filter(|c| c.open).count()
    }

    /// Returns the recorded syscall frames dispatched through this backend.
    pub fn recorded_frames(&self) -> &[SyscallFrame] {
        &self.frames
    }
}

impl RawKernelBackend for MockKernelBackend {
    fn arch(&self) -> KernelArch {
        self.arch
    }

    fn dispatch_raw(&mut self, frame: SyscallFrame) -> Result<usize, ElysiaError> {
        if frame.nr == 0 {
            return Err(ElysiaError::enosys());
        }
        self.frames.push(frame);
        Ok(self.frames.len())
    }

    fn close_cap(&mut self, id: CapId) -> Result<(), ElysiaError> {
        let entry = self
            .caps
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(ElysiaError::ebadf)?;
        if !entry.open {
            return Err(ElysiaError::ebadf());
        }
        entry.open = false;
        Ok(())
    }
}
