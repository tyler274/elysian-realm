//! `rutabaga_gfx`-style GPU capset allowlist, resource registry, and detach model.

use std::collections::BTreeMap;

/// Maximum live GPU resources allowed per guest context.
pub const MAX_GFX_RESOURCES: usize = 128;
/// Maximum byte size permitted for any single guest GPU resource (256 MiB).
pub const MAX_GFX_RESOURCE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum 2D dimension in pixels.
pub const MAX_GFX_DIM: u32 = 16_384;
/// Poison return value for detached GPU MMIO/status queries.
pub const GFX_MMIO_POISON: u32 = 0xFFFF_FFFF;

/// Supported `rutabaga_gfx` capability sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum GfxCapset {
    /// Basic 2D scanout resource allocation.
    Virgl2d = 1,
    /// Venus Vulkan command forwarding (sandboxed).
    VenusVulkan = 2,
    /// Cross-domain buffer import/export (allowlisted handle types only).
    CrossDomain = 3,
    /// Unsandboxed host-memory mapping (unconditionally rejected).
    UnsafeHostRaw = 99,
}

/// Pure policy check verifying whether a numeric capset ID is allowed.
#[must_use]
pub const fn is_capset_allowed(capset_id: u32) -> bool {
    matches!(capset_id, 1..=3)
}

/// Overflow-checked byte calculation for a 2D RGBA/linear GPU surface.
#[must_use]
pub const fn checked_resource_bytes(width: u32, height: u32, bytes_per_pixel: u32) -> Option<u64> {
    if width == 0 || height == 0 || bytes_per_pixel == 0 {
        return None;
    }
    if width > MAX_GFX_DIM || height > MAX_GFX_DIM || bytes_per_pixel > 16 {
        return None;
    }
    let row = match (width as u64).checked_mul(bytes_per_pixel as u64) {
        Some(v) => v,
        None => return None,
    };
    let total = match row.checked_mul(height as u64) {
        Some(v) => v,
        None => return None,
    };
    if total > MAX_GFX_RESOURCE_BYTES {
        None
    } else {
        Some(total)
    }
}

/// Metadata tracked for an allocated guest GPU resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GfxResource {
    /// Guest-assigned resource identifier (non-zero, unique).
    pub id: u32,
    /// Validated capability set ID.
    pub capset_id: u32,
    /// Surface width in pixels.
    pub width: u32,
    /// Surface height in pixels.
    pub height: u32,
    /// Validated backing byte size (`<= MAX_GFX_RESOURCE_BYTES`).
    pub size_bytes: u64,
}

/// Errors produced by [`GfxController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GfxError {
    /// Controller is permanently detached; all commands fail closed.
    Detached,
    /// Requested capset is unknown or explicitly denied.
    CapsetDenied,
    /// Resource ID was zero or already exists.
    InvalidResourceId,
    /// Resource dimensions overflowed or exceeded [`MAX_GFX_RESOURCE_BYTES`].
    SizeOutOfBounds,
    /// Live resource registry reached [`MAX_GFX_RESOURCES`].
    RegistryFull,
    /// Referenced resource handle does not exist.
    NotFound,
}

/// Pure-safe `rutabaga_gfx` policy and resource state model.
#[derive(Debug)]
pub struct GfxController {
    resources: BTreeMap<u32, GfxResource>,
    detached: bool,
    commands_submitted: u64,
    commands_rejected: u64,
}

impl Default for GfxController {
    fn default() -> Self {
        Self::new()
    }
}

impl GfxController {
    /// Creates an attached controller with an empty resource table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            resources: BTreeMap::new(),
            detached: false,
            commands_submitted: 0,
            commands_rejected: 0,
        }
    }

    /// Returns `true` once permanently detached.
    #[must_use]
    pub const fn is_detached(&self) -> bool {
        self.detached
    }

    /// Reads status register (`0xFFFF_FFFF` when detached).
    #[must_use]
    pub fn read_status(&self) -> u32 {
        if self.detached {
            GFX_MMIO_POISON
        } else {
            self.resources.len() as u32
        }
    }

    /// Number of live allocated resources.
    #[must_use]
    pub fn resource_count(&self) -> usize {
        self.resources.len()
    }

    /// Total accepted commands.
    #[must_use]
    pub const fn commands_submitted(&self) -> u64 {
        self.commands_submitted
    }

    /// Total rejected commands.
    #[must_use]
    pub const fn commands_rejected(&self) -> u64 {
        self.commands_rejected
    }

    /// Permanently detaches the GPU device and drops all live resource handles.
    pub fn detach(&mut self) {
        self.detached = true;
        self.resources.clear();
    }

    /// Creates a bounded, capset-validated GPU resource.
    pub fn create_resource(
        &mut self,
        id: u32,
        capset_id: u32,
        width: u32,
        height: u32,
        bytes_per_pixel: u32,
    ) -> Result<GfxResource, GfxError> {
        if self.detached {
            self.commands_rejected = self.commands_rejected.saturating_add(1);
            return Err(GfxError::Detached);
        }
        if !is_capset_allowed(capset_id) {
            self.commands_rejected = self.commands_rejected.saturating_add(1);
            return Err(GfxError::CapsetDenied);
        }
        if id == 0 || self.resources.contains_key(&id) {
            self.commands_rejected = self.commands_rejected.saturating_add(1);
            return Err(GfxError::InvalidResourceId);
        }
        if self.resources.len() >= MAX_GFX_RESOURCES {
            self.commands_rejected = self.commands_rejected.saturating_add(1);
            return Err(GfxError::RegistryFull);
        }
        let Some(size_bytes) = checked_resource_bytes(width, height, bytes_per_pixel) else {
            self.commands_rejected = self.commands_rejected.saturating_add(1);
            return Err(GfxError::SizeOutOfBounds);
        };
        let res = GfxResource {
            id,
            capset_id,
            width,
            height,
            size_bytes,
        };
        self.resources.insert(id, res);
        self.commands_submitted = self.commands_submitted.saturating_add(1);
        Ok(res)
    }

    /// Validates a command submission targeting an existing resource.
    pub fn submit_command(&mut self, resource_id: u32, cmd_bytes: usize) -> Result<(), GfxError> {
        if self.detached {
            self.commands_rejected = self.commands_rejected.saturating_add(1);
            return Err(GfxError::Detached);
        }
        if cmd_bytes == 0 || cmd_bytes > 65_536 {
            self.commands_rejected = self.commands_rejected.saturating_add(1);
            return Err(GfxError::SizeOutOfBounds);
        }
        if !self.resources.contains_key(&resource_id) {
            self.commands_rejected = self.commands_rejected.saturating_add(1);
            return Err(GfxError::NotFound);
        }
        self.commands_submitted = self.commands_submitted.saturating_add(1);
        Ok(())
    }

    /// Destroys a live resource handle.
    pub fn destroy_resource(&mut self, id: u32) -> Result<(), GfxError> {
        if self.detached {
            return Err(GfxError::Detached);
        }
        if self.resources.remove(&id).is_none() {
            return Err(GfxError::NotFound);
        }
        Ok(())
    }
}
