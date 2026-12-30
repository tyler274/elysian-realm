//! Safe zero-copy borrowed-slice waveform cursor and 120 fps viewport math.

use core::fmt;

/// Maximum waveform slice size accepted in safe borrowed mode (16 MiB).
pub const MAX_WAVEFORM_BYTES: usize = 16_777_216;
/// Target frame time budget for 120 fps rendering in nanoseconds.
pub const FRAME_BUDGET_120FPS_NS: u64 = 8_333_333;

/// Honest backend availability status for live Vulkan presentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceBackendStatus {
    /// Software render-IR backend active.
    SoftwareIr,
    /// Live Vulkan/Wayland swapchain unavailable (`[hardware-blocked]`).
    HardwareBlocked,
}

/// Errors emitted by waveform slice and viewport helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewError {
    /// Slice exceeds [`MAX_WAVEFORM_BYTES`].
    SliceTooLarge,
    /// Viewport span or pixel width is zero.
    InvalidViewport,
    /// Checked integer arithmetic overflowed.
    ArithmeticOverflow,
    /// Requested sample offset is outside the slice bounds.
    OutOfBounds,
}

impl fmt::Display for ViewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::SliceTooLarge => "waveform slice exceeds MAX_WAVEFORM_BYTES",
            Self::InvalidViewport => "viewport span_ps and width_px must be > 0",
            Self::ArithmeticOverflow => "checked arithmetic overflow in viewport math",
            Self::OutOfBounds => "waveform sample offset out of bounds",
        };
        f.write_str(msg)
    }
}

/// Safe zero-copy borrowed view over packed waveform sample bytes.
#[derive(Debug, Clone, Copy)]
pub struct WaveformSlice<'a> {
    data: &'a [u8],
    stride_bytes: usize,
}

impl<'a> WaveformSlice<'a> {
    /// Wraps an already-mapped or borrowed byte slice under [`MAX_WAVEFORM_BYTES`].
    pub fn new(data: &'a [u8], stride_bytes: usize) -> Result<Self, ViewError> {
        if data.len() > MAX_WAVEFORM_BYTES {
            return Err(ViewError::SliceTooLarge);
        }
        if stride_bytes == 0 {
            return Err(ViewError::InvalidViewport);
        }
        Ok(Self { data, stride_bytes })
    }

    /// Returns the number of complete sample records in this slice.
    #[must_use]
    pub const fn sample_count(&self) -> usize {
        self.data.len() / self.stride_bytes
    }

    /// Borrows record `index` without copying.
    pub fn record(&self, index: usize) -> Result<&'a [u8], ViewError> {
        let start = index
            .checked_mul(self.stride_bytes)
            .ok_or(ViewError::ArithmeticOverflow)?;
        let end = start
            .checked_add(self.stride_bytes)
            .ok_or(ViewError::ArithmeticOverflow)?;
        self.data.get(start..end).ok_or(ViewError::OutOfBounds)
    }
}

/// Active horizontal viewport window in integer picoseconds and pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewportWindow {
    /// Leftmost visible timestamp in picoseconds.
    pub start_ps: u64,
    /// Visible window duration in picoseconds (`> 0`).
    pub span_ps: u64,
    /// Horizontal viewport width in pixels (`> 0`).
    pub width_px: u32,
}

impl ViewportWindow {
    /// Zooms in by halving `span_ps` (clamped at minimum `1 ps`).
    #[must_use]
    pub const fn zoom_in(self) -> Self {
        let half = self.span_ps / 2;
        Self {
            start_ps: self.start_ps,
            span_ps: if half == 0 { 1 } else { half },
            width_px: self.width_px,
        }
    }

    /// Pans the viewport window by a signed delta with saturating bounds.
    #[must_use]
    pub const fn pan(self, delta_ps: i64) -> Self {
        let start_ps = if delta_ps >= 0 {
            self.start_ps.saturating_add(delta_ps as u64)
        } else {
            self.start_ps.saturating_sub(delta_ps.unsigned_abs())
        };
        Self {
            start_ps,
            span_ps: self.span_ps,
            width_px: self.width_px,
        }
    }
}

/// Maps a sample timestamp to a horizontal pixel coordinate inside `0..width_px`.
///
/// Returns `None` if the timestamp lies outside `[start_ps, start_ps + span_ps]`
/// or if `span_ps == 0 || width_px == 0`.
#[must_use]
pub fn sample_to_x_px(window: ViewportWindow, ts_ps: u64) -> Option<u32> {
    if window.span_ps == 0 || window.width_px == 0 {
        return None;
    }
    let end_ps = window.start_ps.checked_add(window.span_ps)?;
    if ts_ps < window.start_ps || ts_ps > end_ps {
        return None;
    }
    let offset = u128::from(ts_ps - window.start_ps);
    let max_x = u128::from(window.width_px - 1);
    let scaled = offset.checked_mul(max_x)? / u128::from(window.span_ps);
    u32::try_from(scaled).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_samples_zero_copy_within_viewport_bounds() {
        let bytes = [0x01u8, 0x02, 0x03, 0x04];
        let wf = WaveformSlice::new(&bytes, 2).expect("valid slice");
        assert_eq!(wf.sample_count(), 2);
        assert_eq!(wf.record(1), Ok(&[0x03, 0x04][..]));
        assert_eq!(wf.record(2), Err(ViewError::OutOfBounds));

        let win = ViewportWindow {
            start_ps: 100,
            span_ps: 1_000,
            width_px: 1_920,
        };
        assert_eq!(sample_to_x_px(win, 100), Some(0));
        assert_eq!(sample_to_x_px(win, 1_100), Some(1_919));
        assert_eq!(sample_to_x_px(win, 99), None);
        assert_eq!(sample_to_x_px(win, 1_101), None);
        assert_eq!(win.zoom_in().span_ps, 500);
        assert_eq!(win.pan(-200).start_ps, 0);
    }
}
