//! Zero-allocation fixed-ring frame scheduler and CPU budget telemetry.

use crate::FRAME_BUDGET_US;
use crate::MAX_SWAPCHAIN_IMAGES;

/// Number of completed frames retained in the inline telemetry ring.
pub const MAX_FRAME_HISTORY: usize = 64;

/// Errors returned by [`FrameRingBudgeter`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BudgetError {
    /// Attempted to record a non-monotonic timeline semaphore value.
    NonMonotonicTimeline,
    /// Swapchain slot index exceeded the configured ring size.
    InvalidSlotIndex,
}

/// Telemetry recorded for a single composited frame.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FrameTelemetry {
    /// Timeline semaphore signal value assigned to this frame.
    pub timeline_value: u64,
    /// Swapchain image index (`0..ring_len`).
    pub slot_index: usize,
    /// CPU frame scheduling time in microseconds.
    pub cpu_schedule_us: u32,
    /// Whether `cpu_schedule_us <= FRAME_BUDGET_US`.
    pub within_budget: bool,
}

/// Aggregate telemetry snapshot computed without heap allocation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BudgetSummary {
    /// Total frames recorded since creation/reset.
    pub total_frames: u64,
    /// Total frames whose CPU schedule time exceeded [`FRAME_BUDGET_US`].
    pub over_budget_frames: u64,
    /// Highest observed CPU schedule time inside the retained ring.
    pub max_schedule_us: u32,
    /// Nearest-rank 95th-percentile CPU schedule time inside the retained ring.
    pub p95_schedule_us: u32,
    /// Last completed timeline semaphore value.
    pub last_timeline_value: u64,
}

/// Fixed-capacity zero-allocation frame-ring budgeter.
#[derive(Clone, Debug)]
pub struct FrameRingBudgeter {
    ring_len: usize,
    next_slot: usize,
    next_timeline: u64,
    last_completed_timeline: u64,
    total_frames: u64,
    over_budget_frames: u64,
    history: [FrameTelemetry; MAX_FRAME_HISTORY],
    history_cursor: usize,
    history_len: usize,
}

impl FrameRingBudgeter {
    /// Create a zero-alloc frame-ring budgeter for `ring_len` swapchain slots.
    #[must_use]
    pub const fn new(ring_len: usize) -> Self {
        let bounded = if ring_len == 0 {
            1
        } else if ring_len > MAX_SWAPCHAIN_IMAGES {
            MAX_SWAPCHAIN_IMAGES
        } else {
            ring_len
        };
        Self {
            ring_len: bounded,
            next_slot: 0,
            next_timeline: 1,
            last_completed_timeline: 0,
            total_frames: 0,
            over_budget_frames: 0,
            history: [FrameTelemetry {
                timeline_value: 0,
                slot_index: 0,
                cpu_schedule_us: 0,
                within_budget: true,
            }; MAX_FRAME_HISTORY],
            history_cursor: 0,
            history_len: 0,
        }
    }

    /// Configured swapchain ring length (`1..=MAX_SWAPCHAIN_IMAGES`).
    #[must_use]
    pub const fn ring_len(&self) -> usize {
        self.ring_len
    }

    /// Acquire the next `(slot_index, timeline_value)` pair in ring order.
    pub fn acquire_frame(&mut self) -> (usize, u64) {
        let slot = self.next_slot;
        let timeline = self.next_timeline;
        self.next_slot = (self.next_slot + 1) % self.ring_len;
        self.next_timeline = self.next_timeline.saturating_add(1);
        (slot, timeline)
    }

    /// Record completion telemetry for a frame with zero heap allocation.
    pub fn record_completion(
        &mut self,
        slot_index: usize,
        timeline_value: u64,
        cpu_schedule_us: u32,
    ) -> Result<FrameTelemetry, BudgetError> {
        if slot_index >= self.ring_len {
            return Err(BudgetError::InvalidSlotIndex);
        }
        if timeline_value <= self.last_completed_timeline {
            return Err(BudgetError::NonMonotonicTimeline);
        }
        let within_budget = is_within_frame_budget(cpu_schedule_us);
        let entry = FrameTelemetry {
            timeline_value,
            slot_index,
            cpu_schedule_us,
            within_budget,
        };
        self.last_completed_timeline = timeline_value;
        self.total_frames = self.total_frames.saturating_add(1);
        if !within_budget {
            self.over_budget_frames = self.over_budget_frames.saturating_add(1);
        }
        self.history[self.history_cursor] = entry;
        self.history_cursor = (self.history_cursor + 1) % MAX_FRAME_HISTORY;
        if self.history_len < MAX_FRAME_HISTORY {
            self.history_len += 1;
        }
        Ok(entry)
    }

    /// Compute aggregate budget metrics across the inline history ring using a
    /// stack-only insertion sort (zero heap allocations).
    #[must_use]
    pub fn summary(&self) -> BudgetSummary {
        let mut samples = [0u32; MAX_FRAME_HISTORY];
        let mut max_us = 0u32;
        for (i, dst) in samples.iter_mut().enumerate().take(self.history_len) {
            let v = self.history[i].cpu_schedule_us;
            *dst = v;
            if v > max_us {
                max_us = v;
            }
        }
        // Inline insertion sort over <= 64 elements.
        for i in 1..self.history_len {
            let key = samples[i];
            let mut j = i;
            while j > 0 && samples[j - 1] > key {
                samples[j] = samples[j - 1];
                j -= 1;
            }
            samples[j] = key;
        }
        let p95_schedule_us = if self.history_len == 0 {
            0
        } else {
            let idx = ((self.history_len * 95).div_ceil(100)).saturating_sub(1);
            samples[idx.min(self.history_len - 1)]
        };
        BudgetSummary {
            total_frames: self.total_frames,
            over_budget_frames: self.over_budget_frames,
            max_schedule_us: max_us,
            p95_schedule_us,
            last_timeline_value: self.last_completed_timeline,
        }
    }
}

/// Pure helper checking whether `cpu_schedule_us` fits within [`FRAME_BUDGET_US`].
#[must_use]
pub const fn is_within_frame_budget(cpu_schedule_us: u32) -> bool {
    cpu_schedule_us <= FRAME_BUDGET_US
}
