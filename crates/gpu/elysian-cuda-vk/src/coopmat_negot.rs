//! Vulkan `VK_KHR_cooperative_matrix` capability negotiation policy
//! (`DAB-803`).

use elysian_cuda_vk_core::coopmat::CoopMatElem;

/// Official Vulkan device extension name for cooperative matrices.
pub const VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME: &str = "VK_KHR_cooperative_matrix";

/// Mirror of `VkCooperativeMatrixPropertiesKHR` used during device negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VkCoopMatProperty {
    /// Supported tile row count `M`.
    pub m_size: u32,
    /// Supported tile column count `N`.
    pub n_size: u32,
    /// Supported inner contraction dimension `K`.
    pub k_size: u32,
    /// Supported element type for matrix A.
    pub a_type: CoopMatElem,
    /// Supported element type for matrix B.
    pub b_type: CoopMatElem,
    /// Supported element type for accumulator C.
    pub c_type: CoopMatElem,
    /// Supported element type for result D.
    pub result_type: CoopMatElem,
    /// Whether saturating accumulation is supported.
    pub saturating_accumulation: bool,
    /// Supported SPIR-V scope (`COOP_SCOPE_SUBGROUP` or `COOP_SCOPE_WORKGROUP`).
    pub scope: u32,
}

/// Requested cooperative-matrix configuration for a compute kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VkCoopMatRequest {
    /// Requested tile row count `M`.
    pub m_size: u32,
    /// Requested tile column count `N`.
    pub n_size: u32,
    /// Requested inner contraction dimension `K`.
    pub k_size: u32,
    /// Requested element type for matrix A.
    pub a_type: CoopMatElem,
    /// Requested element type for matrix B.
    pub b_type: CoopMatElem,
    /// Requested element type for accumulator C.
    pub c_type: CoopMatElem,
    /// Requested element type for result D.
    pub result_type: CoopMatElem,
    /// Whether saturating accumulation is required.
    pub require_saturating: bool,
    /// Requested SPIR-V scope.
    pub scope: u32,
}

/// Outcome of negotiating `VK_KHR_cooperative_matrix` against physical device
/// properties.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoopMatNegotiationDecision {
    /// Hardware cooperative-matrix path enabled using `properties[property_index]`.
    UseHardwareKhr {
        /// Index of the matching property entry.
        property_index: usize,
    },
    /// Fall back to portable scalar/shared-memory FMA lowering.
    FallbackScalar,
}

/// Returns `true` iff `prop` satisfies every constraint of `req`.
#[must_use]
pub const fn property_matches(prop: VkCoopMatProperty, req: VkCoopMatRequest) -> bool {
    if req.m_size == 0 || req.n_size == 0 || req.k_size == 0 {
        return false;
    }
    if prop.m_size != req.m_size || prop.n_size != req.n_size || prop.k_size != req.k_size {
        return false;
    }
    if prop.scope != req.scope {
        return false;
    }
    if !elem_eq(prop.a_type, req.a_type)
        || !elem_eq(prop.b_type, req.b_type)
        || !elem_eq(prop.c_type, req.c_type)
        || !elem_eq(prop.result_type, req.result_type)
    {
        return false;
    }
    if req.require_saturating && !prop.saturating_accumulation {
        return false;
    }
    true
}

const fn elem_eq(a: CoopMatElem, b: CoopMatElem) -> bool {
    matches!(
        (a, b),
        (CoopMatElem::F16, CoopMatElem::F16)
            | (CoopMatElem::BF16, CoopMatElem::BF16)
            | (CoopMatElem::F32, CoopMatElem::F32)
            | (CoopMatElem::I8, CoopMatElem::I8)
            | (CoopMatElem::U8, CoopMatElem::U8)
            | (CoopMatElem::I32, CoopMatElem::I32)
    )
}

/// Negotiate `VK_KHR_cooperative_matrix`, failing closed to
/// [`CoopMatNegotiationDecision::FallbackScalar`] when the extension is absent,
/// no properties are advertised, or no property matches `req`.
#[must_use]
pub fn negotiate_coop_matrix(
    device_has_ext: bool,
    properties: &[VkCoopMatProperty],
    req: VkCoopMatRequest,
) -> CoopMatNegotiationDecision {
    if !device_has_ext || properties.is_empty() {
        return CoopMatNegotiationDecision::FallbackScalar;
    }
    let mut i = 0usize;
    while i < properties.len() {
        if property_matches(properties[i], req) {
            return CoopMatNegotiationDecision::UseHardwareKhr { property_index: i };
        }
        i += 1;
    }
    CoopMatNegotiationDecision::FallbackScalar
}

/// Negotiated Vulkan 1.3 feature flags governing SPIR-V 1.6 lowering.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Vulkan13FeatureSet {
    /// Device exposes Vulkan 1.3 (SPIR-V 1.6).
    pub vulkan_1_3: bool,
    /// Device enables `bufferDeviceAddress` (`VK_KHR_buffer_device_address`).
    pub buffer_device_address: bool,
    /// Device supports subgroup shuffle (`VK_KHR_shader_subgroup_shuffle`).
    pub subgroup_shuffle: bool,
    /// Device supports subgroup vote/ballot (`VK_KHR_shader_subgroup_ballot`).
    pub subgroup_ballot: bool,
    /// Device supports subgroup arithmetic (`VK_KHR_shader_subgroup_arithmetic`).
    pub subgroup_arithmetic: bool,
    /// Device advertises and enables `VK_KHR_cooperative_matrix`.
    pub cooperative_matrix_khr: bool,
}

/// Fail-closed translation from physical Vulkan 1.3 device features to
/// compiler [`elysian_cuda_vk_core::spirv::CompileCapabilities`].
#[must_use]
pub const fn negotiate_compile_caps(
    features: Vulkan13FeatureSet,
) -> elysian_cuda_vk_core::spirv::CompileCapabilities {
    elysian_cuda_vk_core::spirv::CompileCapabilities {
        subgroup_shuffle: features.subgroup_shuffle,
        cooperative_matrix_khr: features.cooperative_matrix_khr,
        emit_spirv_1_6: features.vulkan_1_3,
        buffer_device_address: features.vulkan_1_3 && features.buffer_device_address,
        subgroup_ballot: features.subgroup_ballot,
        subgroup_arithmetic: features.subgroup_arithmetic,
    }
}

/// Validate whether the device may enable the `cooperativeMatrix` feature flag.
#[must_use]
pub const fn validate_device_coop_mat_enable(
    device_has_ext: bool,
    properties_len: usize,
    feature_flag: bool,
) -> bool {
    device_has_ext && properties_len > 0 && feature_flag
}

#[cfg(test)]
mod tests {
    use super::*;
    use elysian_cuda_vk_core::coopmat::{COOP_SCOPE_SUBGROUP, COOP_SCOPE_WORKGROUP};

    #[test]
    fn negotiates_matching_property_and_fails_closed() {
        let props = [
            VkCoopMatProperty {
                m_size: 16,
                n_size: 8,
                k_size: 16,
                a_type: CoopMatElem::F16,
                b_type: CoopMatElem::F16,
                c_type: CoopMatElem::F32,
                result_type: CoopMatElem::F32,
                saturating_accumulation: false,
                scope: COOP_SCOPE_SUBGROUP,
            },
            VkCoopMatProperty {
                m_size: 16,
                n_size: 16,
                k_size: 16,
                a_type: CoopMatElem::BF16,
                b_type: CoopMatElem::BF16,
                c_type: CoopMatElem::F32,
                result_type: CoopMatElem::F32,
                saturating_accumulation: true,
                scope: COOP_SCOPE_SUBGROUP,
            },
        ];
        let req = VkCoopMatRequest {
            m_size: 16,
            n_size: 16,
            k_size: 16,
            a_type: CoopMatElem::BF16,
            b_type: CoopMatElem::BF16,
            c_type: CoopMatElem::F32,
            result_type: CoopMatElem::F32,
            require_saturating: true,
            scope: COOP_SCOPE_SUBGROUP,
        };
        assert_eq!(
            negotiate_coop_matrix(true, &props, req),
            CoopMatNegotiationDecision::UseHardwareKhr { property_index: 1 }
        );
        // Extension missing -> fail closed.
        assert_eq!(
            negotiate_coop_matrix(false, &props, req),
            CoopMatNegotiationDecision::FallbackScalar
        );
        // Scope mismatch -> fail closed.
        assert_eq!(
            negotiate_coop_matrix(
                true,
                &props,
                VkCoopMatRequest {
                    scope: COOP_SCOPE_WORKGROUP,
                    ..req
                }
            ),
            CoopMatNegotiationDecision::FallbackScalar
        );
        assert!(validate_device_coop_mat_enable(true, props.len(), true));
        assert!(!validate_device_coop_mat_enable(true, 0, true));
        assert!(!validate_device_coop_mat_enable(false, props.len(), true));
    }
}

#[cfg(kani)]
mod coopmat_negot_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_negotiate_fails_closed_without_ext_or_match() {
        let has_ext: bool = kani::any();
        let m: u32 = kani::any();
        let n: u32 = kani::any();
        let k: u32 = kani::any();
        let scope: u32 = kani::any();
        let sat: bool = kani::any();
        let req_sat: bool = kani::any();
        let prop = VkCoopMatProperty {
            m_size: m,
            n_size: n,
            k_size: k,
            a_type: CoopMatElem::F16,
            b_type: CoopMatElem::F16,
            c_type: CoopMatElem::F32,
            result_type: CoopMatElem::F32,
            saturating_accumulation: sat,
            scope,
        };
        let req = VkCoopMatRequest {
            m_size: 16,
            n_size: 16,
            k_size: 16,
            a_type: CoopMatElem::F16,
            b_type: CoopMatElem::F16,
            c_type: CoopMatElem::F32,
            result_type: CoopMatElem::F32,
            require_saturating: req_sat,
            scope: 3,
        };
        match negotiate_coop_matrix(has_ext, &[prop], req) {
            CoopMatNegotiationDecision::UseHardwareKhr { property_index } => {
                assert!(has_ext);
                assert_eq!(property_index, 0);
                assert!(m == 16 && n == 16 && k == 16 && scope == 3);
                assert!(!req_sat || sat);
            }
            CoopMatNegotiationDecision::FallbackScalar => {}
        }
    }
}
