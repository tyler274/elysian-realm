// Unbounded Verus invariants for Wave 72 Track 72C (`DAB-607`, `DAB-623`).

use vstd::prelude::*;

verus! {

pub const CUDA_11_MIN_PTX_ISA: u16 = 70;
pub const CUDA_12_MIN_PTX_ISA: u16 = 80;
pub const CUDA_13_MIN_PTX_ISA: u16 = 87;
pub const SM_ADA_RTX4090: u16 = 89;
pub const SM_BLACKWELL: u16 = 100;
pub const MAX_COOPMAT_TILE_DIM: u16 = 64;
pub const ONNX_MAX_DET_DRIFT_BPS: u32 = 50;
pub const PYTORCH_MAX_COOPMAT_ERR_BPS: u32 = 100;
pub const ALL_VENDORS_MASK: u8 = 7;

#[derive(PartialEq, Eq, Structural)]
pub enum VendorParityDecision {
    AllVendorsVerified,
    PartialWithHardwareBlock,
    Incomplete,
    Rejected,
}

pub fn evaluate_vendor_parity(
    passed_mask: u8,
    failed_mask: u8,
    hw_blocked_mask: u8,
) -> (d: VendorParityDecision)
    ensures
        failed_mask != 0 ==> (d == VendorParityDecision::Rejected),
        (d == VendorParityDecision::AllVendorsVerified) ==> (
            passed_mask == ALL_VENDORS_MASK && failed_mask == 0 && hw_blocked_mask == 0
        ),
        (d == VendorParityDecision::PartialWithHardwareBlock) ==> (
            failed_mask == 0 && (passed_mask | hw_blocked_mask) == ALL_VENDORS_MASK
        ),
{
    if (passed_mask & !ALL_VENDORS_MASK) != 0
        || (failed_mask & !ALL_VENDORS_MASK) != 0
        || (hw_blocked_mask & !ALL_VENDORS_MASK) != 0
    {
        return VendorParityDecision::Rejected;
    }
    if failed_mask != 0
        || (passed_mask & failed_mask) != 0
        || (passed_mask & hw_blocked_mask) != 0
    {
        return VendorParityDecision::Rejected;
    }
    if passed_mask == ALL_VENDORS_MASK {
        proof {
            assert((hw_blocked_mask & !7u8) == 0u8 && (7u8 & hw_blocked_mask) == 0u8 ==> hw_blocked_mask == 0u8) by (bit_vector);
        }
        return VendorParityDecision::AllVendorsVerified;
    }
    if (passed_mask | hw_blocked_mask) == ALL_VENDORS_MASK {
        return VendorParityDecision::PartialWithHardwareBlock;
    }
    VendorParityDecision::Incomplete
}

pub fn validate_pytorch_coopmat_tolerance(
    is_software_backend: bool,
    used_hw_coopmat: bool,
    precision_bits: u16,
    err_bps: u32,
    max_err_bps: u32,
) -> (ok: bool)
    ensures
        ok == (
            !(is_software_backend && used_hw_coopmat)
            && precision_bits > 0
            && max_err_bps <= PYTORCH_MAX_COOPMAT_ERR_BPS
            && err_bps <= max_err_bps
        ),
{
    !(is_software_backend && used_hw_coopmat)
        && precision_bits > 0
        && max_err_bps <= PYTORCH_MAX_COOPMAT_ERR_BPS
        && err_bps <= max_err_bps
}

pub fn theorem_cuda13_and_coopmat_constants()
    ensures
        CUDA_11_MIN_PTX_ISA < CUDA_12_MIN_PTX_ISA,
        CUDA_12_MIN_PTX_ISA < CUDA_13_MIN_PTX_ISA,
        SM_ADA_RTX4090 < SM_BLACKWELL,
        MAX_COOPMAT_TILE_DIM == 64,
        ONNX_MAX_DET_DRIFT_BPS == 50,
        PYTORCH_MAX_COOPMAT_ERR_BPS == 100,
        ALL_VENDORS_MASK == 7,
{
}

fn main() {}

} // verus!
