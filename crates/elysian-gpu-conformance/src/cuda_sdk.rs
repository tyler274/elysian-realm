//! CUDA SDK kernel launch, shared-memory, stream FIFO, and event timing conformance checks.

/// Maximum threads per block (standard CUDA ceiling).
pub const MAX_THREADS_PER_BLOCK: u32 = 1024;
/// Default max static shared memory per block (48 KiB).
pub const MAX_STATIC_SMEM_BYTES: u32 = 48 * 1024;

/// Errors returned by CUDA SDK conformance validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CudaSdkError {
    /// Grid or block dimension was zero or exceeded device limits.
    InvalidLaunchConfig,
    /// Shared memory request exceeded the block limit.
    SharedMemExceeded,
    /// Event timestamps were inverted (`end_ns < start_ns`).
    NonMonotonicEvent,
    /// Stream sequence violated FIFO order.
    StreamOrderViolation,
}

/// Validates a CUDA kernel launch configuration.
pub const fn validate_launch_config(
    grid: [u32; 3],
    block: [u32; 3],
    shared_mem_bytes: u32,
) -> Result<u32, CudaSdkError> {
    if grid[0] == 0
        || grid[1] == 0
        || grid[2] == 0
        || block[0] == 0
        || block[1] == 0
        || block[2] == 0
    {
        return Err(CudaSdkError::InvalidLaunchConfig);
    }
    let Some(bxy) = block[0].checked_mul(block[1]) else {
        return Err(CudaSdkError::InvalidLaunchConfig);
    };
    let Some(threads) = bxy.checked_mul(block[2]) else {
        return Err(CudaSdkError::InvalidLaunchConfig);
    };
    if threads > MAX_THREADS_PER_BLOCK {
        return Err(CudaSdkError::InvalidLaunchConfig);
    }
    if shared_mem_bytes > MAX_STATIC_SMEM_BYTES {
        return Err(CudaSdkError::SharedMemExceeded);
    }
    Ok(threads)
}

/// Computes elapsed event duration in nanoseconds while enforcing monotonicity.
pub const fn event_elapsed_ns(start_ns: u64, end_ns: u64) -> Result<u64, CudaSdkError> {
    if end_ns < start_ns {
        return Err(CudaSdkError::NonMonotonicEvent);
    }
    Ok(end_ns - start_ns)
}

/// Checks strict FIFO ordering of stream completion sequence IDs.
pub const fn validate_stream_fifo(prev_seq: u64, next_seq: u64) -> Result<u64, CudaSdkError> {
    if next_seq <= prev_seq {
        return Err(CudaSdkError::StreamOrderViolation);
    }
    Ok(next_seq)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cuda_sdk_launch_smem_and_event_rules() {
        assert_eq!(
            validate_launch_config([4, 1, 1], [16, 16, 1], 4096),
            Ok(256)
        );
        assert_eq!(
            validate_launch_config([1, 1, 1], [32, 32, 2], 0),
            Err(CudaSdkError::InvalidLaunchConfig)
        );
        assert_eq!(
            validate_launch_config([1, 1, 1], [32, 1, 1], MAX_STATIC_SMEM_BYTES + 1),
            Err(CudaSdkError::SharedMemExceeded)
        );
        assert_eq!(event_elapsed_ns(100, 350), Ok(250));
        assert_eq!(
            event_elapsed_ns(350, 100),
            Err(CudaSdkError::NonMonotonicEvent)
        );
        assert_eq!(validate_stream_fifo(1, 2), Ok(2));
        assert_eq!(
            validate_stream_fifo(2, 2),
            Err(CudaSdkError::StreamOrderViolation)
        );
    }
}
