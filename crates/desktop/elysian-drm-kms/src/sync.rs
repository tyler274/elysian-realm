//! Explicit DRM `syncobj` timeline tracking for atomic commits.

use std::collections::BTreeMap;

use crate::KmsError;

/// Maximum simultaneously registered timeline `syncobj` handles.
pub const MAX_SYNCOBJS: usize = 128;

/// Explicit `(handle, point)` pair referencing a timeline `syncobj`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SyncobjPoint {
    /// Kernel DRM `syncobj` handle identifier (`> 0`).
    pub handle: u32,
    /// Monotonic 64-bit timeline point.
    pub point: u64,
}

/// Monotonic timeline semaphore state tracked for one DRM `syncobj`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimelineSyncobj {
    /// Handle identifier.
    pub handle: u32,
    /// Highest signaled timeline point.
    pub signaled_point: u64,
    /// Highest submitted (queued or signaled) timeline point.
    pub submitted_max_point: u64,
}

impl TimelineSyncobj {
    /// Creates a new timeline `syncobj` initialized at point `0`.
    #[must_use]
    pub const fn new(handle: u32) -> Self {
        Self {
            handle,
            signaled_point: 0,
            submitted_max_point: 0,
        }
    }

    /// Advances `submitted_max_point` monotonically; rejects regressions.
    pub fn submit(&mut self, point: u64) -> Result<(), KmsError> {
        if point < self.submitted_max_point {
            return Err(KmsError::TimelineRegression);
        }
        self.submitted_max_point = point;
        Ok(())
    }

    /// Advances `signaled_point` monotonically (idempotent on equality); rejects regressions.
    pub fn signal(&mut self, point: u64) -> Result<(), KmsError> {
        if point < self.signaled_point {
            return Err(KmsError::TimelineRegression);
        }
        self.signaled_point = point;
        if point > self.submitted_max_point {
            self.submitted_max_point = point;
        }
        Ok(())
    }

    /// Returns `true` when `point` has been signaled.
    #[must_use]
    pub const fn is_signaled(&self, point: u64) -> bool {
        point <= self.signaled_point
    }

    /// Returns the count of submitted-but-not-yet-signaled points.
    #[must_use]
    pub const fn pending_delta(&self) -> u64 {
        self.submitted_max_point.saturating_sub(self.signaled_point)
    }
}

/// Bounded registry tracking active explicit `syncobj` timelines.
#[derive(Clone, Debug, Default)]
pub struct SyncobjRegistry {
    entries: BTreeMap<u32, TimelineSyncobj>,
}

impl SyncobjRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Registers a new non-zero timeline `syncobj` handle.
    pub fn register(&mut self, handle: u32) -> Result<(), KmsError> {
        if handle == 0 {
            return Err(KmsError::InvalidSyncobj);
        }
        if self.entries.contains_key(&handle) {
            return Err(KmsError::DuplicateId);
        }
        if self.entries.len() >= MAX_SYNCOBJS {
            return Err(KmsError::LimitExceeded);
        }
        self.entries.insert(handle, TimelineSyncobj::new(handle));
        Ok(())
    }

    /// Submits an upcoming timeline point for a registered handle.
    pub fn submit(&mut self, pt: SyncobjPoint) -> Result<(), KmsError> {
        let entry = self
            .entries
            .get_mut(&pt.handle)
            .ok_or(KmsError::InvalidSyncobj)?;
        entry.submit(pt.point)
    }

    /// Signals a timeline point for a registered handle.
    pub fn signal(&mut self, pt: SyncobjPoint) -> Result<(), KmsError> {
        let entry = self
            .entries
            .get_mut(&pt.handle)
            .ok_or(KmsError::InvalidSyncobj)?;
        entry.signal(pt.point)
    }

    /// Returns `true` when `pt` belongs to a registered handle and is signaled.
    pub fn is_signaled(&self, pt: SyncobjPoint) -> Result<bool, KmsError> {
        let entry = self
            .entries
            .get(&pt.handle)
            .ok_or(KmsError::InvalidSyncobj)?;
        Ok(entry.is_signaled(pt.point))
    }

    /// Removes a registered handle from tracking.
    pub fn unregister(&mut self, handle: u32) -> Result<(), KmsError> {
        self.entries
            .remove(&handle)
            .map(|_| ())
            .ok_or(KmsError::InvalidSyncobj)
    }

    /// Returns the number of currently tracked handles.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no handles are currently tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
