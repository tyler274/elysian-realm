// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Vulkan / `wgpu` cooperative-matrix fallback ladder with deterministic,
//! monotone tier selection and tile-shape validation.

/// Supported matrix element precisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoopDtype {
    F16,
    Bf16,
    F32,
    I8,
}

/// Matrix tile dimensions `(M, N, K)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TileShape {
    pub m: u16,
    pub n: u16,
    pub k: u16,
}

impl TileShape {
    /// Returns `true` when every dimension is non-zero and a multiple of 8 (or 16 for NV/KHR).
    #[must_use]
    pub const fn is_aligned(self, align: u16) -> bool {
        align > 0
            && self.m > 0
            && self.n > 0
            && self.k > 0
            && self.m.is_multiple_of(align)
            && self.n.is_multiple_of(align)
            && self.k.is_multiple_of(align)
    }
}

/// Reported hardware / driver cooperative-matrix capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoopMatrixCaps {
    pub has_nv_coop_matrix: bool,
    pub has_khr_coop_matrix: bool,
    pub has_subgroup_ops: bool,
    pub subgroup_size: u16,
    pub dtype: CoopDtype,
    pub tile: TileShape,
}

/// Ordered fallback ladder from fastest hardware MMA to universal scalar fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CoopMatrixTier {
    ScalarFallback = 0,
    SubgroupSimd = 1,
    CooperativeMatrixKhr = 2,
    CooperativeMatrixNv = 3,
}

impl CoopMatrixTier {
    /// Numeric rank preserving strict capability order.
    #[must_use]
    pub const fn rank(self) -> u8 {
        self as u8
    }
}

/// Deterministically selects the highest valid [`CoopMatrixTier`] supported by `caps`.
#[must_use]
pub const fn select_coop_matrix_tier(caps: CoopMatrixCaps) -> CoopMatrixTier {
    if caps.has_nv_coop_matrix && caps.tile.is_aligned(16) {
        return CoopMatrixTier::CooperativeMatrixNv;
    }
    if caps.has_khr_coop_matrix && caps.tile.is_aligned(16) {
        return CoopMatrixTier::CooperativeMatrixKhr;
    }
    if caps.has_subgroup_ops && caps.subgroup_size >= 16 && caps.tile.is_aligned(8) {
        return CoopMatrixTier::SubgroupSimd;
    }
    CoopMatrixTier::ScalarFallback
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_ladder_is_strictly_ordered_and_shape_checked() {
        let base = CoopMatrixCaps {
            has_nv_coop_matrix: true,
            has_khr_coop_matrix: true,
            has_subgroup_ops: true,
            subgroup_size: 32,
            dtype: CoopDtype::F16,
            tile: TileShape {
                m: 16,
                n: 16,
                k: 16,
            },
        };
        assert_eq!(
            select_coop_matrix_tier(base),
            CoopMatrixTier::CooperativeMatrixNv
        );
        assert_eq!(
            select_coop_matrix_tier(CoopMatrixCaps {
                has_nv_coop_matrix: false,
                ..base
            }),
            CoopMatrixTier::CooperativeMatrixKhr
        );
        assert_eq!(
            select_coop_matrix_tier(CoopMatrixCaps {
                has_nv_coop_matrix: false,
                has_khr_coop_matrix: false,
                ..base
            }),
            CoopMatrixTier::SubgroupSimd
        );
        assert_eq!(
            select_coop_matrix_tier(CoopMatrixCaps {
                has_nv_coop_matrix: false,
                has_khr_coop_matrix: false,
                has_subgroup_ops: false,
                ..base
            }),
            CoopMatrixTier::ScalarFallback
        );
        // Unaligned tiles always fall back to ScalarFallback.
        assert_eq!(
            select_coop_matrix_tier(CoopMatrixCaps {
                tile: TileShape {
                    m: 15,
                    n: 16,
                    k: 16
                },
                ..base
            }),
            CoopMatrixTier::ScalarFallback
        );
        assert!(
            CoopMatrixTier::CooperativeMatrixNv.rank()
                > CoopMatrixTier::CooperativeMatrixKhr.rank()
        );
    }
}
