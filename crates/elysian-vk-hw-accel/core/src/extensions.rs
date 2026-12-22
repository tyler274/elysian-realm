//! Vulkan Tensor Core, Intel XMX, AMD WMMA, and Ray Tracing Core extension
//! registry, dependency closure resolver, and capability matrix (`DAB-750`).

use alloc::vec::Vec;

/// Functional category of a Vulkan hardware-acceleration extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtCategory {
    /// Matrix / Tensor / Cooperative Matrix / FP8 / BF16 / optical flow.
    TensorMatrix,
    /// Ray Tracing Core, BVH acceleration structures, SER, micromaps, mesh.
    RayTracing,
    /// Foundational storage/pointer/pipeline dependency.
    CoreDependency,
}

/// Vendor ownership of a Vulkan extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtVendor {
    /// Khronos cross-vendor (`VK_KHR_*`).
    Khr,
    /// Multi-vendor (`VK_EXT_*`).
    Ext,
    /// NVIDIA (`VK_NV_*`).
    Nvidia,
    /// Intel (`VK_INTEL_*`).
    Intel,
    /// AMD (`VK_AMD_*`).
    Amd,
}

/// Static specification of one Vulkan device extension and its required dependencies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtSpec {
    /// Exact Vulkan extension name string.
    pub name: &'static str,
    /// Functional category.
    pub category: ExtCategory,
    /// Vendor namespace.
    pub vendor: ExtVendor,
    /// Required prerequisite device extension names (within `ALL_EXTENSIONS`).
    pub requires: &'static [&'static str],
}

/// Complete registry of 29 Tensor/Matrix Core and Ray Tracing Core extensions.
pub const ALL_EXTENSIONS: &[ExtSpec] = &[
    // --- Tensor / Matrix Core ---
    ExtSpec {
        name: "VK_KHR_16bit_storage",
        category: ExtCategory::CoreDependency,
        vendor: ExtVendor::Khr,
        requires: &[],
    },
    ExtSpec {
        name: "VK_KHR_8bit_storage",
        category: ExtCategory::CoreDependency,
        vendor: ExtVendor::Khr,
        requires: &[],
    },
    ExtSpec {
        name: "VK_KHR_shader_float16_int8",
        category: ExtCategory::TensorMatrix,
        vendor: ExtVendor::Khr,
        requires: &[],
    },
    ExtSpec {
        name: "VK_KHR_cooperative_matrix",
        category: ExtCategory::TensorMatrix,
        vendor: ExtVendor::Khr,
        requires: &["VK_KHR_16bit_storage", "VK_KHR_shader_float16_int8"],
    },
    ExtSpec {
        name: "VK_KHR_shader_bfloat16",
        category: ExtCategory::TensorMatrix,
        vendor: ExtVendor::Khr,
        requires: &[],
    },
    ExtSpec {
        name: "VK_EXT_shader_float8",
        category: ExtCategory::TensorMatrix,
        vendor: ExtVendor::Ext,
        requires: &[],
    },
    ExtSpec {
        name: "VK_NV_cooperative_matrix",
        category: ExtCategory::TensorMatrix,
        vendor: ExtVendor::Nvidia,
        requires: &["VK_KHR_16bit_storage", "VK_KHR_shader_float16_int8"],
    },
    ExtSpec {
        name: "VK_NV_cooperative_matrix2",
        category: ExtCategory::TensorMatrix,
        vendor: ExtVendor::Nvidia,
        requires: &["VK_KHR_cooperative_matrix"],
    },
    ExtSpec {
        name: "VK_NV_cooperative_vector",
        category: ExtCategory::TensorMatrix,
        vendor: ExtVendor::Nvidia,
        requires: &["VK_KHR_16bit_storage", "VK_KHR_shader_float16_int8"],
    },
    ExtSpec {
        name: "VK_NV_optical_flow",
        category: ExtCategory::TensorMatrix,
        vendor: ExtVendor::Nvidia,
        requires: &[],
    },
    ExtSpec {
        name: "VK_INTEL_shader_integer_functions2",
        category: ExtCategory::TensorMatrix,
        vendor: ExtVendor::Intel,
        requires: &[],
    },
    ExtSpec {
        name: "VK_INTEL_performance_query",
        category: ExtCategory::TensorMatrix,
        vendor: ExtVendor::Intel,
        requires: &[],
    },
    ExtSpec {
        name: "VK_AMD_shader_core_properties2",
        category: ExtCategory::TensorMatrix,
        vendor: ExtVendor::Amd,
        requires: &[],
    },
    // --- Ray Tracing Cores & Geometry ---
    ExtSpec {
        name: "VK_KHR_buffer_device_address",
        category: ExtCategory::CoreDependency,
        vendor: ExtVendor::Khr,
        requires: &[],
    },
    ExtSpec {
        name: "VK_KHR_deferred_host_operations",
        category: ExtCategory::CoreDependency,
        vendor: ExtVendor::Khr,
        requires: &[],
    },
    ExtSpec {
        name: "VK_KHR_pipeline_library",
        category: ExtCategory::CoreDependency,
        vendor: ExtVendor::Khr,
        requires: &[],
    },
    ExtSpec {
        name: "VK_KHR_acceleration_structure",
        category: ExtCategory::RayTracing,
        vendor: ExtVendor::Khr,
        requires: &[
            "VK_KHR_buffer_device_address",
            "VK_KHR_deferred_host_operations",
        ],
    },
    ExtSpec {
        name: "VK_KHR_ray_tracing_pipeline",
        category: ExtCategory::RayTracing,
        vendor: ExtVendor::Khr,
        requires: &["VK_KHR_acceleration_structure", "VK_KHR_pipeline_library"],
    },
    ExtSpec {
        name: "VK_KHR_ray_query",
        category: ExtCategory::RayTracing,
        vendor: ExtVendor::Khr,
        requires: &["VK_KHR_acceleration_structure"],
    },
    ExtSpec {
        name: "VK_KHR_ray_tracing_maintenance1",
        category: ExtCategory::RayTracing,
        vendor: ExtVendor::Khr,
        requires: &["VK_KHR_acceleration_structure"],
    },
    ExtSpec {
        name: "VK_KHR_ray_tracing_position_fetch",
        category: ExtCategory::RayTracing,
        vendor: ExtVendor::Khr,
        requires: &["VK_KHR_acceleration_structure"],
    },
    ExtSpec {
        name: "VK_EXT_mesh_shader",
        category: ExtCategory::RayTracing,
        vendor: ExtVendor::Ext,
        requires: &[],
    },
    ExtSpec {
        name: "VK_NV_ray_tracing_invocation_reorder",
        category: ExtCategory::RayTracing,
        vendor: ExtVendor::Nvidia,
        requires: &["VK_KHR_ray_tracing_pipeline"],
    },
    ExtSpec {
        name: "VK_NV_ray_tracing_motion_blur",
        category: ExtCategory::RayTracing,
        vendor: ExtVendor::Nvidia,
        requires: &["VK_KHR_ray_tracing_pipeline"],
    },
    ExtSpec {
        name: "VK_EXT_opacity_micromap",
        category: ExtCategory::RayTracing,
        vendor: ExtVendor::Ext,
        requires: &["VK_KHR_acceleration_structure"],
    },
    ExtSpec {
        name: "VK_NV_displacement_micromap",
        category: ExtCategory::RayTracing,
        vendor: ExtVendor::Nvidia,
        requires: &["VK_EXT_opacity_micromap"],
    },
    ExtSpec {
        name: "VK_NV_cluster_acceleration_structure",
        category: ExtCategory::RayTracing,
        vendor: ExtVendor::Nvidia,
        requires: &["VK_KHR_acceleration_structure"],
    },
    ExtSpec {
        name: "VK_NV_partitioned_acceleration_structure",
        category: ExtCategory::RayTracing,
        vendor: ExtVendor::Nvidia,
        requires: &["VK_KHR_acceleration_structure"],
    },
    ExtSpec {
        name: "VK_NV_mesh_shader",
        category: ExtCategory::RayTracing,
        vendor: ExtVendor::Nvidia,
        requires: &[],
    },
];

/// Errors returned by [`resolve_dependency_closure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtError {
    /// Requested extension is not present in [`ALL_EXTENSIONS`].
    UnknownExtension(&'static str),
    /// A requested extension or one of its transitive dependencies is unsupported by the ICD.
    MissingRequiredExtension(&'static str),
}

/// Bitmask-backed resolved extension closure preserving registry indices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionClosure {
    /// Bitmask of enabled indices into [`ALL_EXTENSIONS`].
    pub enabled_mask: u64,
}

impl ExtensionClosure {
    /// Returns `true` iff extension `name` is included in this closure.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        if let Some(idx) = find_ext_index(name) {
            (self.enabled_mask & (1u64 << idx)) != 0
        } else {
            false
        }
    }

    /// Returns enabled extension names in deterministic registry order.
    #[must_use]
    pub fn names(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for (idx, spec) in ALL_EXTENSIONS.iter().enumerate() {
            if (self.enabled_mask & (1u64 << idx)) != 0 {
                out.push(spec.name);
            }
        }
        out
    }

    /// Verifies that every enabled extension has all of its prerequisites enabled.
    #[must_use]
    pub fn is_dependency_closed(&self) -> bool {
        let mut idx = 0usize;
        while idx < ALL_EXTENSIONS.len() {
            if (self.enabled_mask & (1u64 << idx)) != 0 {
                let req = REQ_MASKS[idx];
                if (self.enabled_mask & req) != req {
                    return false;
                }
            }
            idx += 1;
        }
        true
    }
}

/// Summarized hardware-acceleration capabilities derived from supported extensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardwareCapabilities {
    /// Supports cross-vendor `VK_KHR_cooperative_matrix` (NVIDIA Tensor Cores, AMD WMMA, Intel XMX).
    pub coop_matrix_khr: bool,
    /// Supports `VK_NV_cooperative_matrix2` / `VK_NV_cooperative_vector`.
    pub nvidia_coop_matrix_v2: bool,
    /// Supports `VK_KHR_shader_bfloat16` or `VK_EXT_shader_float8`.
    pub low_precision_ml: bool,
    /// Supports `VK_KHR_acceleration_structure` + `VK_KHR_ray_query`.
    pub ray_query_khr: bool,
    /// Supports `VK_KHR_ray_tracing_pipeline`.
    pub rt_pipeline_khr: bool,
    /// Supports NVIDIA Shader Execution Reordering (`VK_NV_ray_tracing_invocation_reorder`).
    pub nvidia_ser: bool,
    /// Supports `VK_EXT_mesh_shader` or `VK_NV_mesh_shader`.
    pub mesh_shaders: bool,
    /// Supports `VK_EXT_opacity_micromap`.
    pub opacity_micromap: bool,
    /// Supports `VK_INTEL_shader_integer_functions2` (Intel XMX companion).
    pub intel_xmx_companion: bool,
    /// Supports `VK_AMD_shader_core_properties2` (AMD WMMA/WGP companion).
    pub amd_wmma_companion: bool,
}

impl HardwareCapabilities {
    /// Classify device capabilities from an available extension bitmask.
    #[must_use]
    pub fn from_available_mask(avail_mask: u64) -> Self {
        let has =
            |name: &str| find_ext_index(name).is_some_and(|i| (avail_mask & (1u64 << i)) != 0);
        Self {
            coop_matrix_khr: has("VK_KHR_cooperative_matrix")
                && has("VK_KHR_16bit_storage")
                && has("VK_KHR_shader_float16_int8"),
            nvidia_coop_matrix_v2: has("VK_NV_cooperative_matrix2")
                || has("VK_NV_cooperative_vector"),
            low_precision_ml: has("VK_KHR_shader_bfloat16") || has("VK_EXT_shader_float8"),
            ray_query_khr: has("VK_KHR_ray_query")
                && has("VK_KHR_acceleration_structure")
                && has("VK_KHR_buffer_device_address")
                && has("VK_KHR_deferred_host_operations"),
            rt_pipeline_khr: has("VK_KHR_ray_tracing_pipeline")
                && has("VK_KHR_acceleration_structure")
                && has("VK_KHR_pipeline_library"),
            nvidia_ser: has("VK_NV_ray_tracing_invocation_reorder"),
            mesh_shaders: has("VK_EXT_mesh_shader") || has("VK_NV_mesh_shader"),
            opacity_micromap: has("VK_EXT_opacity_micromap"),
            intel_xmx_companion: has("VK_INTEL_shader_integer_functions2"),
            amd_wmma_companion: has("VK_AMD_shader_core_properties2"),
        }
    }
}

/// Finds the registry index for an exact extension name.
#[must_use]
pub fn find_ext_index(name: &str) -> Option<usize> {
    let mut i = 0usize;
    while i < ALL_EXTENSIONS.len() {
        if ALL_EXTENSIONS[i].name == name {
            return Some(i);
        }
        i += 1;
    }
    None
}

const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn const_find_ext_index(name: &str) -> Option<usize> {
    let mut i = 0usize;
    while i < ALL_EXTENSIONS.len() {
        if bytes_eq(ALL_EXTENSIONS[i].name.as_bytes(), name.as_bytes()) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Compile-time prerequisite bitmask for each entry in [`ALL_EXTENSIONS`].
const REQ_MASKS: [u64; ALL_EXTENSIONS.len()] = {
    let mut table = [0u64; ALL_EXTENSIONS.len()];
    let mut i = 0usize;
    while i < ALL_EXTENSIONS.len() {
        let reqs = ALL_EXTENSIONS[i].requires;
        let mut mask = 0u64;
        let mut j = 0usize;
        while j < reqs.len() {
            match const_find_ext_index(reqs[j]) {
                Some(idx) => mask |= 1u64 << idx,
                None => panic!("unknown prerequisite in ALL_EXTENSIONS"),
            }
            j += 1;
        }
        table[i] = mask;
        i += 1;
    }
    table
};

/// Resolves the transitive prerequisite closure of `requested_mask` against `available_mask`.
///
/// Fails closed with [`ExtError::MissingRequiredExtension`] if any requested
/// extension or prerequisite bit is absent from `available_mask`.
pub fn resolve_dependency_closure(
    requested_mask: u64,
    available_mask: u64,
) -> Result<ExtensionClosure, ExtError> {
    let valid_bits = if ALL_EXTENSIONS.len() >= 64 {
        u64::MAX
    } else {
        (1u64 << ALL_EXTENSIONS.len()) - 1
    };
    let mut enabled = requested_mask & valid_bits;

    // Pure-bitmask fixed-point closure (DAG max depth is 3, so 4 passes suffice).
    let mut pass = 0usize;
    while pass < 4 {
        let mut next = enabled;
        let mut idx = 0usize;
        while idx < ALL_EXTENSIONS.len() {
            if (enabled & (1u64 << idx)) != 0 {
                next |= REQ_MASKS[idx];
            }
            idx += 1;
        }
        enabled = next;
        pass += 1;
    }
    let missing = enabled & !available_mask;
    if missing != 0 {
        let first_missing = missing.trailing_zeros() as usize;
        return Err(ExtError::MissingRequiredExtension(
            ALL_EXTENSIONS[first_missing].name,
        ));
    }
    Ok(ExtensionClosure {
        enabled_mask: enabled,
    })
}

/// Converts a slice of extension names into a registry bitmask.
pub fn names_to_mask(names: &[&'static str]) -> Result<u64, ExtError> {
    let mut mask = 0u64;
    for &name in names {
        let idx = find_ext_index(name).ok_or(ExtError::UnknownExtension(name))?;
        mask |= 1u64 << idx;
    }
    Ok(mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closure_pulls_transitive_rt_and_coop_deps() {
        let req =
            names_to_mask(&["VK_NV_displacement_micromap", "VK_KHR_cooperative_matrix"]).unwrap();
        let all = (1u64 << ALL_EXTENSIONS.len()) - 1;
        let closed = resolve_dependency_closure(req, all).unwrap();
        assert!(closed.is_dependency_closed());
        assert!(closed.contains("VK_EXT_opacity_micromap"));
        assert!(closed.contains("VK_KHR_acceleration_structure"));
        assert!(closed.contains("VK_KHR_buffer_device_address"));
        assert!(closed.contains("VK_KHR_deferred_host_operations"));
        assert!(closed.contains("VK_KHR_16bit_storage"));
        assert!(closed.contains("VK_KHR_shader_float16_int8"));
    }

    #[test]
    fn closure_fails_closed_when_dependency_missing() {
        let req = names_to_mask(&["VK_KHR_ray_query"]).unwrap();
        // Provide ray_query + AS, omit buffer_device_address.
        let avail = names_to_mask(&[
            "VK_KHR_ray_query",
            "VK_KHR_acceleration_structure",
            "VK_KHR_deferred_host_operations",
        ])
        .unwrap();
        assert_eq!(
            resolve_dependency_closure(req, avail),
            Err(ExtError::MissingRequiredExtension(
                "VK_KHR_buffer_device_address"
            ))
        );
    }

    #[test]
    fn req_masks_match_string_specs() {
        for (idx, spec) in ALL_EXTENSIONS.iter().enumerate() {
            let mut expected = 0u64;
            for &dep in spec.requires {
                expected |= 1u64 << find_ext_index(dep).unwrap();
            }
            assert_eq!(REQ_MASKS[idx], expected, "mismatch for {}", spec.name);
        }
    }
}
