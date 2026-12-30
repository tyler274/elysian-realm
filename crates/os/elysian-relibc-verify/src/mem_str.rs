//! Bounded `strlcpy`, overlap-rejecting `memcpy`, and fixed-capacity SPSC
//! ring-buffer overflow-freedom models.

/// Errors returned by memory/string verification helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyError {
    /// Source and destination spans overlapped or overflowed address bounds.
    OverlapOrBounds,
    /// Ring buffer is full.
    Full,
}

/// Safe model of `memcpy` validating non-overlap over half-open intervals
/// `[src_base, src_base + len)` and `[dst_base, dst_base + len)`.
pub fn memcpy_model(
    dst_base: u64,
    src_base: u64,
    len: usize,
    dst: &mut [u8],
    src: &[u8],
) -> Result<(), CopyError> {
    let len_u64 = u64::try_from(len).map_err(|_| CopyError::OverlapOrBounds)?;
    let dst_end = dst_base
        .checked_add(len_u64)
        .ok_or(CopyError::OverlapOrBounds)?;
    let src_end = src_base
        .checked_add(len_u64)
        .ok_or(CopyError::OverlapOrBounds)?;
    if len > dst.len() || len > src.len() {
        return Err(CopyError::OverlapOrBounds);
    }
    if len > 0 && dst_base < src_end && src_base < dst_end {
        return Err(CopyError::OverlapOrBounds);
    }
    dst[..len].copy_from_slice(&src[..len]);
    Ok(())
}

/// Safe model of BSD `strlcpy(dst, src, dst.len())`.
///
/// Always NUL-terminates `dst` when `!dst.is_empty()` and returns the full
/// length of `src` up to its first NUL (or `src.len()` if unterminated).
pub fn strlcpy_model(dst: &mut [u8], src: &[u8]) -> usize {
    let src_len = src.iter().position(|&b| b == 0).unwrap_or(src.len());
    if !dst.is_empty() {
        let copy_len = src_len.min(dst.len() - 1);
        dst[..copy_len].copy_from_slice(&src[..copy_len]);
        dst[copy_len] = 0;
    }
    src_len
}

/// Fixed-capacity FIFO ring buffer with checked wrap-around arithmetic.
pub struct BoundedRing<const N: usize> {
    buf: [u8; N],
    head: usize,
    len: usize,
}

impl<const N: usize> Default for BoundedRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> BoundedRing<N> {
    /// Creates an empty ring buffer of capacity `N`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            head: 0,
            len: 0,
        }
    }

    /// Number of occupied slots (`<= N`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no bytes are stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Pushes `byte` if capacity remains; fails closed with [`CopyError::Full`].
    pub fn push(&mut self, byte: u8) -> Result<(), CopyError> {
        if N == 0 || self.len >= N {
            return Err(CopyError::Full);
        }
        let tail = (self.head + self.len) % N;
        self.buf[tail] = byte;
        self.len += 1;
        Ok(())
    }

    /// Pops the oldest byte in FIFO order, or returns `None` when empty.
    pub fn pop(&mut self) -> Option<u8> {
        if N == 0 || self.len == 0 {
            return None;
        }
        let v = self.buf[self.head];
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Some(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memcpy_model_rejects_overlap_and_copies_disjoint() {
        let src = [1u8, 2, 3, 4];
        let mut dst = [0u8; 4];
        assert_eq!(memcpy_model(0x1000, 0x2000, 4, &mut dst, &src), Ok(()));
        assert_eq!(dst, src);
        assert_eq!(
            memcpy_model(0x1002, 0x1000, 4, &mut dst, &src),
            Err(CopyError::OverlapOrBounds)
        );
        assert_eq!(
            memcpy_model(u64::MAX - 1, 0x1000, 4, &mut dst, &src),
            Err(CopyError::OverlapOrBounds)
        );
    }

    #[test]
    fn strlcpy_always_nul_terminates_and_reports_full_len() {
        let mut dst = [0xAAu8; 4];
        let full = strlcpy_model(&mut dst, b"hello\0ignored");
        assert_eq!(full, 5);
        assert_eq!(&dst, b"hel\0");

        let mut empty = [];
        assert_eq!(strlcpy_model(&mut empty, b"abc\0"), 3);
    }

    #[test]
    fn bounded_ring_preserves_fifo_and_capacity() {
        let mut r = BoundedRing::<3>::new();
        assert_eq!(r.pop(), None);
        assert_eq!(r.push(10), Ok(()));
        assert_eq!(r.push(20), Ok(()));
        assert_eq!(r.push(30), Ok(()));
        assert_eq!(r.push(40), Err(CopyError::Full));
        assert_eq!(r.pop(), Some(10));
        assert_eq!(r.push(40), Ok(()));
        assert_eq!(r.pop(), Some(20));
        assert_eq!(r.pop(), Some(30));
        assert_eq!(r.pop(), Some(40));
        assert!(r.is_empty());
    }
}
