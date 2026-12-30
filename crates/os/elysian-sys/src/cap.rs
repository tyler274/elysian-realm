//! Linear RAII capability handles preventing double-close and use-after-close.

use core::num::NonZeroU32;

use crate::backend::RawKernelBackend;
use crate::error::ElysiaError;

/// Capability right bit: read operations permitted.
pub const CAP_RIGHT_READ: u32 = 1;
/// Capability right bit: write operations permitted.
pub const CAP_RIGHT_WRITE: u32 = 2;
/// Capability right bit: map/memory operations permitted.
pub const CAP_RIGHT_MAP: u32 = 4;
/// Capability right bit: control/ioctl operations permitted.
pub const CAP_RIGHT_CTRL: u32 = 8;
/// Capability right bit: close/drop permitted.
pub const CAP_RIGHT_CLOSE: u32 = 16;
/// Union of all defined capability rights bits.
pub const CAP_RIGHTS_ALL: u32 = 31;

/// Non-zero opaque kernel capability identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CapId(NonZeroU32);

impl CapId {
    /// Wraps a non-zero raw capability ID.
    pub const fn new(raw: u32) -> Option<Self> {
        match NonZeroU32::new(raw) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Returns the underlying non-zero handle value.
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

/// Bitmask of attenuated rights bound to a capability handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapRights(u32);

impl CapRights {
    /// Constructs a rights mask, rejecting unknown upper bits.
    pub const fn new(bits: u32) -> Result<Self, ElysiaError> {
        if (bits & !CAP_RIGHTS_ALL) != 0 {
            return Err(ElysiaError::einval());
        }
        Ok(Self(bits))
    }

    /// Returns the raw bitmask.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` when `required` is a subset of `self`.
    pub const fn contains(self, required: u32) -> bool {
        (self.0 & required) == required
    }

    /// Monotonically attenuates rights via bitwise intersection.
    pub const fn attenuate(self, mask: Self) -> Self {
        Self(self.0 & mask.0)
    }
}

/// Kernel object category for typed capability handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapKind {
    /// `io_uring` ring instance.
    IoUring,
    /// `pidfd` process capability.
    PidFd,
    /// `landlock` sandbox ruleset.
    Landlock,
    /// `userfaultfd` descriptor.
    UserfaultFd,
    /// `elysia-ntsync` / IOCP completion port.
    NtsyncIocp,
    /// `elysia-dmabuf-nvme` P2P DMA buffer.
    DmabufNvme,
    /// `elysia-vgsp` / `vfio-mdev` tenant GPU slice.
    VgspDevice,
    /// ALSA zero-copy mmap audio ring.
    AlsaMmapRing,
    /// `elysia-zfs` dataset or snapshot handle.
    ZfsDataset,
}

/// Non-owning borrowed view tied to the lifetime of an [`OwnedCap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BorrowedCap<'a> {
    id: CapId,
    kind: CapKind,
    rights: CapRights,
    _lifetime: core::marker::PhantomData<&'a ()>,
}

impl<'a> BorrowedCap<'a> {
    /// Returns the borrowed capability identifier.
    pub const fn id(&self) -> CapId {
        self.id
    }

    /// Returns the borrowed capability kind.
    pub const fn kind(&self) -> CapKind {
        self.kind
    }

    /// Returns the borrowed capability rights.
    pub const fn rights(&self) -> CapRights {
        self.rights
    }

    /// Verifies that `required` rights are held before dispatching an operation.
    pub const fn require_rights(&self, required: u32) -> Result<(), ElysiaError> {
        if self.rights.contains(required) {
            Ok(())
        } else {
            Err(ElysiaError::eacces())
        }
    }
}

/// Linear owned RAII capability handle (neither `Copy` nor `Clone`).
///
/// Must be explicitly closed via [`Self::close`]; closing consumes `self` so
/// double-close and use-after-close are unrepresentable in safe Rust.
#[must_use = "owned capability handles must be closed via close(backend)"]
#[derive(Debug)]
pub struct OwnedCap {
    id: CapId,
    kind: CapKind,
    rights: CapRights,
}

impl OwnedCap {
    /// Wraps a newly allocated capability ID into a linear owned handle.
    pub const fn new(id: CapId, kind: CapKind, rights: CapRights) -> Self {
        Self { id, kind, rights }
    }

    /// Returns the raw capability ID.
    pub const fn id(&self) -> CapId {
        self.id
    }

    /// Returns the capability object kind.
    pub const fn kind(&self) -> CapKind {
        self.kind
    }

    /// Returns the capability rights.
    pub const fn rights(&self) -> CapRights {
        self.rights
    }

    /// Borrows a non-owning view that cannot outlive `self`.
    pub const fn borrow(&self) -> BorrowedCap<'_> {
        BorrowedCap {
            id: self.id,
            kind: self.kind,
            rights: self.rights,
            _lifetime: core::marker::PhantomData,
        }
    }

    /// Monotonically attenuates rights in place (never widens).
    pub fn attenuate(&mut self, mask: CapRights) {
        self.rights = self.rights.attenuate(mask);
    }

    /// Consumes `self` and closes the underlying capability on `backend`.
    pub fn close<B: RawKernelBackend>(self, backend: &mut B) -> Result<(), ElysiaError> {
        if !self.rights.contains(CAP_RIGHT_CLOSE) {
            return Err(ElysiaError::eacces());
        }
        backend.close_cap(self.id)
    }
}
