//! Pure-safe `#![no_std]` `VK_KHR_ray_tracing_pipeline` Shader Binding Table
//! (SBT) layout, alignment, and `vkCmdTraceRaysKHR` dispatch validator.

use crate::ray_query::align_up_u64;

/// Device properties queried from `VkPhysicalDeviceRayTracingPipelinePropertiesKHR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbtProperties {
    /// Size in bytes of one opaque shader group handle (`shaderGroupHandleSize`).
    pub shader_group_handle_size: u64,
    /// Required stride alignment (`shaderGroupHandleAlignment`).
    pub shader_group_handle_alignment: u64,
    /// Required region base address alignment (`shaderGroupBaseAlignment`).
    pub shader_group_base_alignment: u64,
    /// Maximum ray invocations per `vkCmdTraceRaysKHR` dispatch.
    pub max_ray_dispatch_invocation_count: u64,
    /// Maximum recursion depth supported by the pipeline.
    pub max_ray_recursion_depth: u32,
}

/// Errors produced by SBT layout calculation or dispatch validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SbtError {
    /// Handle size or alignment was zero or non-power-of-two.
    InvalidProperties,
    /// Byte offset, size, or invocation count overflowed `u64`.
    Overflow,
    /// Raygen region must contain strictly one group per Vulkan spec.
    InvalidRaygenCount,
    /// Requested recursion depth exceeded device maximum.
    RecursionDepthExceeded,
    /// Dispatch invocation count exceeded device maximum.
    DispatchLimitExceeded,
    /// Dispatch dimension was zero.
    ZeroDispatchDim,
}

/// Aligned slice of an SBT buffer corresponding to one `VkStridedDeviceAddressRegionKHR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbtRegionLayout {
    /// Byte offset from the start of the SBT buffer (base-aligned).
    pub offset: u64,
    /// Byte stride between entries (handle-aligned, `>= handle_size`).
    pub stride: u64,
    /// Total region byte size (`count * stride`).
    pub size: u64,
}

/// Complete non-overlapping SBT buffer layout for raygen, miss, hit, and callable groups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbtTableLayout {
    /// Ray-generation region (`size == stride`).
    pub raygen: SbtRegionLayout,
    /// Miss shader region.
    pub miss: SbtRegionLayout,
    /// Hit group region.
    pub hit: SbtRegionLayout,
    /// Callable shader region.
    pub callable: SbtRegionLayout,
    /// Total aligned SBT buffer size covering all four regions.
    pub total_bytes: u64,
}

/// Parameters for validating a `vkCmdTraceRaysKHR` invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceRaysDispatch {
    /// Dispatch width in rays.
    pub width: u32,
    /// Dispatch height in rays.
    pub height: u32,
    /// Dispatch depth in rays.
    pub depth: u32,
    /// Requested pipeline ray recursion depth.
    pub recursion_depth: u32,
}

/// Computes an aligned, non-overlapping SBT layout for `(raygen, miss, hit, callable)` counts.
///
/// Enforces Vulkan `VUID-vkCmdTraceRaysKHR-size-04023`: `raygen.size == raygen.stride`.
pub const fn compute_sbt_layout(
    props: SbtProperties,
    raygen_count: u64,
    miss_count: u64,
    hit_count: u64,
    callable_count: u64,
) -> Result<SbtTableLayout, SbtError> {
    if props.shader_group_handle_size == 0
        || props.shader_group_handle_alignment == 0
        || !props.shader_group_handle_alignment.is_power_of_two()
        || props.shader_group_base_alignment == 0
        || !props.shader_group_base_alignment.is_power_of_two()
    {
        return Err(SbtError::InvalidProperties);
    }
    if raygen_count != 1 {
        return Err(SbtError::InvalidRaygenCount);
    }
    let stride = match align_up_u64(
        props.shader_group_handle_size,
        props.shader_group_handle_alignment,
    ) {
        Ok(s) => s,
        Err(_) => return Err(SbtError::Overflow),
    };
    let mut cursor = 0u64;

    let rg_size = stride;
    let raygen = SbtRegionLayout {
        offset: cursor,
        stride,
        size: rg_size,
    };
    cursor = match align_up_u64(rg_size, props.shader_group_base_alignment) {
        Ok(v) => v,
        Err(_) => return Err(SbtError::Overflow),
    };

    let miss_size = match miss_count.checked_mul(stride) {
        Some(v) => v,
        None => return Err(SbtError::Overflow),
    };
    let miss = SbtRegionLayout {
        offset: cursor,
        stride,
        size: miss_size,
    };
    let miss_end = match cursor.checked_add(miss_size) {
        Some(v) => v,
        None => return Err(SbtError::Overflow),
    };
    cursor = match align_up_u64(miss_end, props.shader_group_base_alignment) {
        Ok(v) => v,
        Err(_) => return Err(SbtError::Overflow),
    };

    let hit_size = match hit_count.checked_mul(stride) {
        Some(v) => v,
        None => return Err(SbtError::Overflow),
    };
    let hit = SbtRegionLayout {
        offset: cursor,
        stride,
        size: hit_size,
    };
    let hit_end = match cursor.checked_add(hit_size) {
        Some(v) => v,
        None => return Err(SbtError::Overflow),
    };
    cursor = match align_up_u64(hit_end, props.shader_group_base_alignment) {
        Ok(v) => v,
        Err(_) => return Err(SbtError::Overflow),
    };

    let call_size = match callable_count.checked_mul(stride) {
        Some(v) => v,
        None => return Err(SbtError::Overflow),
    };
    let callable = SbtRegionLayout {
        offset: cursor,
        stride,
        size: call_size,
    };
    let call_end = match cursor.checked_add(call_size) {
        Some(v) => v,
        None => return Err(SbtError::Overflow),
    };
    let total_bytes = match align_up_u64(call_end, props.shader_group_base_alignment) {
        Ok(v) => v,
        Err(_) => return Err(SbtError::Overflow),
    };

    Ok(SbtTableLayout {
        raygen,
        miss,
        hit,
        callable,
        total_bytes,
    })
}

/// Validates a `vkCmdTraceRaysKHR` dispatch against device limits.
pub const fn validate_trace_rays(
    props: SbtProperties,
    dispatch: TraceRaysDispatch,
) -> Result<u64, SbtError> {
    if dispatch.width == 0 || dispatch.height == 0 || dispatch.depth == 0 {
        return Err(SbtError::ZeroDispatchDim);
    }
    if dispatch.recursion_depth > props.max_ray_recursion_depth {
        return Err(SbtError::RecursionDepthExceeded);
    }
    let xy = match (dispatch.width as u64).checked_mul(dispatch.height as u64) {
        Some(v) => v,
        None => return Err(SbtError::Overflow),
    };
    let total = match xy.checked_mul(dispatch.depth as u64) {
        Some(v) => v,
        None => return Err(SbtError::Overflow),
    };
    if total > props.max_ray_dispatch_invocation_count {
        return Err(SbtError::DispatchLimitExceeded);
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbt_layout_aligns_and_validates_dispatch() {
        let props = SbtProperties {
            shader_group_handle_size: 32,
            shader_group_handle_alignment: 32,
            shader_group_base_alignment: 64,
            max_ray_dispatch_invocation_count: 1 << 30,
            max_ray_recursion_depth: 4,
        };
        let layout = compute_sbt_layout(props, 1, 2, 3, 1).unwrap();
        assert_eq!(layout.raygen.offset, 0);
        assert_eq!(layout.raygen.stride, 32);
        assert_eq!(layout.raygen.size, 32);
        assert_eq!(layout.miss.offset, 64);
        assert_eq!(layout.miss.size, 64);
        assert_eq!(layout.hit.offset, 128);
        assert_eq!(layout.hit.size, 96);
        assert_eq!(layout.callable.offset, 256);
        assert_eq!(layout.callable.size, 32);
        assert_eq!(layout.total_bytes, 320);

        assert_eq!(
            compute_sbt_layout(props, 2, 1, 1, 0),
            Err(SbtError::InvalidRaygenCount)
        );
        let ok = TraceRaysDispatch {
            width: 1920,
            height: 1080,
            depth: 1,
            recursion_depth: 2,
        };
        assert_eq!(validate_trace_rays(props, ok), Ok(1920 * 1080));
        let bad_depth = TraceRaysDispatch {
            recursion_depth: 5,
            ..ok
        };
        assert_eq!(
            validate_trace_rays(props, bad_depth),
            Err(SbtError::RecursionDepthExceeded)
        );
    }
}
