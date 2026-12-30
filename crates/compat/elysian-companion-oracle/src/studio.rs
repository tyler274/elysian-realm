//! Integration contract validators for `elysian-studio`:
//! project schema, slug allowlisting, GPU backend policy, and timeline bounds.

use crate::CompanionError;

/// Current `elysian-studio` project schema version.
pub const STUDIO_SCHEMA_VERSION: u32 = 1;
/// Maximum allowed timeline frames per second.
pub const MAX_STUDIO_FPS: u32 = 240;
/// Maximum length in bytes of a studio project slug.
pub const MAX_SLUG_LEN: usize = 64;

/// GPU rendering backend selectable for `elysian-studio`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StudioGpuBackend {
    /// Deterministic headless CPU Vulkan (Lavapipe) default.
    HeadlessLavapipe,
    /// Opt-in AMD RADV render node.
    VulkanRadv,
    /// Opt-in NVIDIA Vulkan render node.
    VulkanNvidia,
    /// Opt-in CUDA-over-Vulkan compute backend.
    CudaOverVulkan,
}

/// Validated `elysian-studio` project descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StudioProjectSpec<'a> {
    /// Schema version (must equal [`STUDIO_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Allowlisted lowercase project slug.
    pub slug: &'a str,
    /// Selected GPU backend.
    pub backend: StudioGpuBackend,
    /// Explicit user opt-in required for non-headless GPU backends.
    pub gpu_opt_in: bool,
    /// Host X11/Wayland socket leakage is forbidden by default.
    pub allow_host_display_socket: bool,
    /// Timeline duration in milliseconds (`> 0`).
    pub duration_ms: u64,
    /// Timeline frames per second (`1..=240`).
    pub fps: u32,
}

/// Validates a studio project slug (`[a-z0-9]`, internal `-`/`_`, len `1..=64`).
pub fn is_valid_studio_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SLUG_LEN {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    let last = bytes[bytes.len() - 1];
    if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Validates a studio project contract and returns total frame count using checked math.
pub fn validate_studio_project(spec: &StudioProjectSpec<'_>) -> Result<u64, CompanionError> {
    if spec.schema_version != STUDIO_SCHEMA_VERSION || !is_valid_studio_slug(spec.slug) {
        return Err(CompanionError::InvalidStudioProject);
    }
    if spec.allow_host_display_socket {
        return Err(CompanionError::InvalidStudioBackend);
    }
    if !matches!(spec.backend, StudioGpuBackend::HeadlessLavapipe) && !spec.gpu_opt_in {
        return Err(CompanionError::InvalidStudioBackend);
    }
    if spec.duration_ms == 0 || spec.fps == 0 || spec.fps > MAX_STUDIO_FPS {
        return Err(CompanionError::InvalidStudioBackend);
    }
    let scaled = spec
        .duration_ms
        .checked_mul(spec.fps as u64)
        .ok_or(CompanionError::InvalidStudioBackend)?;
    Ok(scaled.div_ceil(1_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn studio_project_enforces_schema_slug_and_gpu_opt_in() {
        let ok = StudioProjectSpec {
            schema_version: STUDIO_SCHEMA_VERSION,
            slug: "elysian-trailer-01",
            backend: StudioGpuBackend::HeadlessLavapipe,
            gpu_opt_in: false,
            allow_host_display_socket: false,
            duration_ms: 99_900,
            fps: 30,
        };
        assert_eq!(validate_studio_project(&ok), Ok(2_997));

        let no_opt_in = StudioProjectSpec {
            backend: StudioGpuBackend::VulkanNvidia,
            gpu_opt_in: false,
            ..ok
        };
        assert_eq!(
            validate_studio_project(&no_opt_in),
            Err(CompanionError::InvalidStudioBackend)
        );
        assert!(
            validate_studio_project(&StudioProjectSpec {
                gpu_opt_in: true,
                ..no_opt_in
            })
            .is_ok()
        );
        assert_eq!(
            validate_studio_project(&StudioProjectSpec {
                slug: "../bad",
                ..ok
            }),
            Err(CompanionError::InvalidStudioProject)
        );
        assert_eq!(
            validate_studio_project(&StudioProjectSpec {
                allow_host_display_socket: true,
                ..ok
            }),
            Err(CompanionError::InvalidStudioBackend)
        );
    }
}
