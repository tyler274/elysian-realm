//! Vulkan CTS compute workgroup, descriptor binding, barrier, and timeline
//! semaphore conformance checks.

/// Maximum permitted workgroup invocations in the CTS compute baseline.
pub const MAX_WORKGROUP_INVOCATIONS: u32 = 1024;
/// Hard cap on descriptor bindings validated within a single set.
pub const MAX_DESCRIPTOR_BINDINGS: usize = 1024;
/// Baseline Vulkan push-constant size cap in bytes.
pub const MAX_PUSH_CONSTANT_BYTES: u32 = 128;
/// `VK_ACCESS_2_SHADER_WRITE_BIT`.
pub const ACCESS_SHADER_WRITE: u64 = 1 << 6;
/// `VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT`.
pub const STAGE_COMPUTE_SHADER: u64 = 1 << 11;

/// Errors returned by Vulkan CTS subset validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VkCtsError {
    /// Workgroup dimension was zero or total invocations overflowed / exceeded limit.
    InvalidWorkgroup,
    /// Two descriptors in the same set reused the same binding number.
    DuplicateBinding,
    /// Memory barrier had empty stage masks.
    EmptyBarrierStage,
    /// Timeline semaphore signal attempted to regress or keep the current value.
    SemaphoreNonMonotonic,
    /// Descriptor binding slice or push-constant block exceeded safe limits.
    LimitExceeded,
}

/// Validates compute local workgroup dimensions `(x, y, z)`.
pub const fn validate_workgroup_size(x: u32, y: u32, z: u32) -> Result<u32, VkCtsError> {
    if x == 0 || y == 0 || z == 0 {
        return Err(VkCtsError::InvalidWorkgroup);
    }
    let Some(xy) = x.checked_mul(y) else {
        return Err(VkCtsError::InvalidWorkgroup);
    };
    let Some(total) = xy.checked_mul(z) else {
        return Err(VkCtsError::InvalidWorkgroup);
    };
    if total > MAX_WORKGROUP_INVOCATIONS {
        return Err(VkCtsError::InvalidWorkgroup);
    }
    Ok(total)
}

/// Ensures descriptor binding numbers within one set are strictly unique and bounded.
pub const fn validate_unique_bindings(bindings: &[u32]) -> Result<(), VkCtsError> {
    if bindings.len() > MAX_DESCRIPTOR_BINDINGS {
        return Err(VkCtsError::LimitExceeded);
    }
    let mut i = 0;
    while i < bindings.len() {
        let mut j = i + 1;
        while j < bindings.len() {
            if bindings[i] == bindings[j] {
                return Err(VkCtsError::DuplicateBinding);
            }
            j += 1;
        }
        i += 1;
    }
    Ok(())
}

/// Validates a `VkMemoryBarrier2`-style compute pipeline barrier.
pub const fn validate_barrier2(
    src_stage: u64,
    dst_stage: u64,
    _src_access: u64,
    _dst_access: u64,
) -> Result<(), VkCtsError> {
    if src_stage == 0 || dst_stage == 0 {
        return Err(VkCtsError::EmptyBarrierStage);
    }
    Ok(())
}

/// Enforces strict monotonicity on a Vulkan timeline semaphore signal step.
pub const fn validate_timeline_signal(current: u64, next: u64) -> Result<u64, VkCtsError> {
    if next <= current {
        return Err(VkCtsError::SemaphoreNonMonotonic);
    }
    Ok(next)
}

/// Validates that a push-constant range stays within [`MAX_PUSH_CONSTANT_BYTES`].
pub const fn validate_push_constant_size(bytes: u32) -> Result<u32, VkCtsError> {
    if bytes > MAX_PUSH_CONSTANT_BYTES {
        return Err(VkCtsError::LimitExceeded);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vk_cts_compute_barrier_and_timeline_checks() {
        assert_eq!(validate_workgroup_size(16, 16, 1), Ok(256));
        assert_eq!(
            validate_workgroup_size(64, 32, 1),
            Err(VkCtsError::InvalidWorkgroup)
        );
        assert_eq!(validate_unique_bindings(&[0, 1, 2]), Ok(()));
        assert_eq!(
            validate_unique_bindings(&[0, 1, 0]),
            Err(VkCtsError::DuplicateBinding)
        );
        assert_eq!(
            validate_barrier2(
                STAGE_COMPUTE_SHADER,
                STAGE_COMPUTE_SHADER,
                ACCESS_SHADER_WRITE,
                ACCESS_SHADER_WRITE
            ),
            Ok(())
        );
        assert_eq!(
            validate_barrier2(0, STAGE_COMPUTE_SHADER, 0, 0),
            Err(VkCtsError::EmptyBarrierStage)
        );
        assert_eq!(validate_timeline_signal(3, 7), Ok(7));
        assert_eq!(
            validate_timeline_signal(7, 7),
            Err(VkCtsError::SemaphoreNonMonotonic)
        );
    }
}
