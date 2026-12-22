use vstd::prelude::*;

verus! {

/// Unbounded Boolean predicate-lowering specification mirroring
/// `elysian_cuda_vk_core::spirv` (`and.pred`, `or.pred`, `xor.pred`, `not.pred`).
pub mod pred_logic_invariants {
    use vstd::prelude::*;

    pub open spec fn spv_logical_and(a: bool, b: bool) -> bool { a && b }
    pub open spec fn spv_logical_or(a: bool, b: bool) -> bool { a || b }
    pub open spec fn spv_logical_xor(a: bool, b: bool) -> bool { a != b }
    pub open spec fn spv_logical_not(a: bool) -> bool { !a }

    /// Proves that `OpLogicalNotEqual` implements exact Boolean XOR and that
    /// De Morgan laws hold over `OpLogicalAnd`, `OpLogicalOr`, and `OpLogicalNot`.
    pub proof fn theorem_pred_ops_sound(a: bool, b: bool)
        ensures
            spv_logical_xor(a, b) == ((a && !b) || (!a && b)),
            spv_logical_not(spv_logical_and(a, b)) == spv_logical_or(spv_logical_not(a), spv_logical_not(b)),
            spv_logical_not(spv_logical_or(a, b)) == spv_logical_and(spv_logical_not(a), spv_logical_not(b)),
            spv_logical_xor(a, a) == false,
            spv_logical_xor(a, false) == a,
    {
    }
}

/// Unbounded `VK_KHR_ray_tracing_pipeline` SBT layout alignment and non-overlap
/// invariants mirroring `elysian_vk_hw_accel_core::rt_pipeline`.
pub mod sbt_layout_invariants {
    use vstd::prelude::*;

    pub open spec fn align_up(val: nat, align: nat) -> nat
        recommends align > 0
    {
        if val % align == 0 {
            val
        } else {
            val + (align - (val % align)) as nat
        }
    }

    pub proof fn lemma_align_up_props(val: nat, align: nat)
        requires
            align > 0,
        ensures
            align_up(val, align) >= val,
            align_up(val, align) % align == 0,
            align_up(val, align) < val + align,
    {
        if val % align == 0 {
        } else {
            let r = val % align;
            assert(0 < r && r < align);
            let next = val + (align - r);
            assert(next == (val / align + 1) * align) by (nonlinear_arith)
                requires
                    align > 0,
                    r == val % align,
                    next == val + (align - r);
            vstd::arithmetic::div_mod::lemma_mod_multiples_basic((val / align + 1) as int, align as int);
        }
    }

    /// Proves that all four SBT regions (`raygen`, `miss`, `hit`, `callable`) are
    /// base-aligned, stride-aligned, mutually disjoint, satisfy
    /// `raygen.size == raygen.stride`, and fit inside `total_bytes` for arbitrary
    /// group counts and positive alignments.
    pub proof fn theorem_sbt_regions_aligned_and_disjoint(
        handle_size: nat,
        h_align: nat,
        b_align: nat,
        miss_count: nat,
        hit_count: nat,
        call_count: nat,
    )
        requires
            handle_size > 0,
            h_align > 0,
            b_align > 0,
        ensures
            ({
                let stride = align_up(handle_size, h_align);
                let rg_off = 0nat;
                let rg_sz = stride;
                let ms_off = align_up(rg_off + rg_sz, b_align);
                let ms_sz = miss_count * stride;
                let ht_off = align_up(ms_off + ms_sz, b_align);
                let ht_sz = hit_count * stride;
                let cl_off = align_up(ht_off + ht_sz, b_align);
                let cl_sz = call_count * stride;
                let total = align_up(cl_off + cl_sz, b_align);
                stride >= handle_size
                    && stride % h_align == 0
                    && rg_sz == stride
                    && rg_off % b_align == 0
                    && ms_off % b_align == 0
                    && ht_off % b_align == 0
                    && cl_off % b_align == 0
                    && total % b_align == 0
                    && rg_off + rg_sz <= ms_off
                    && ms_off + ms_sz <= ht_off
                    && ht_off + ht_sz <= cl_off
                    && cl_off + cl_sz <= total
            }),
    {
        let stride = align_up(handle_size, h_align);
        lemma_align_up_props(handle_size, h_align);
        let rg_sz = stride;
        let ms_off = align_up(rg_sz, b_align);
        lemma_align_up_props(rg_sz, b_align);
        let ms_sz = miss_count * stride;
        let ht_off = align_up(ms_off + ms_sz, b_align);
        lemma_align_up_props(ms_off + ms_sz, b_align);
        let ht_sz = hit_count * stride;
        let cl_off = align_up(ht_off + ht_sz, b_align);
        lemma_align_up_props(ht_off + ht_sz, b_align);
        let cl_sz = call_count * stride;
        lemma_align_up_props(cl_off + cl_sz, b_align);
    }
}

/// Unbounded non-ReBAR `DeviceLocalStaged` placement and chunk coverage
/// invariants mirroring `elysian_cuda_vk_core::state`.
pub mod staged_memory_invariants {
    use vstd::prelude::*;

    pub spec const PLACE_HOST_VISIBLE: int = 0;
    pub spec const PLACE_DEVICE_DIRECT: int = 1;
    pub spec const PLACE_DEVICE_STAGED: int = 2;

    pub open spec fn select_placement(
        rebar: bool,
        dev_local: nat,
        host_vis: nat,
        req: nat,
    ) -> int {
        if dev_local == 0 || req > dev_local {
            PLACE_HOST_VISIBLE
        } else if rebar && req <= host_vis {
            PLACE_DEVICE_DIRECT
        } else {
            PLACE_DEVICE_STAGED
        }
    }

    pub open spec fn ceil_div(num: nat, den: nat) -> nat
        recommends den > 0
    {
        ((num + den - 1) as nat) / den
    }

    /// Proves non-ReBAR GPUs select `DeviceLocalStaged` and ceil-div chunking
    /// covers `req` tightly with zero uncovered tail bytes.
    pub proof fn theorem_non_rebar_staged_and_chunk_cover(
        rebar: bool,
        dev_local: nat,
        host_vis: nat,
        req: nat,
        chunk: nat,
    )
        requires
            req > 0,
            chunk > 0,
        ensures
            (!rebar && dev_local > 0 && req <= dev_local)
                ==> select_placement(rebar, dev_local, host_vis, req) == PLACE_DEVICE_STAGED,
            ({
                let n = ceil_div(req, chunk);
                n >= 1 && n * chunk >= req && (n - 1) * chunk < req
            }),
    {
        let n = ceil_div(req, chunk);
        assert(n >= 1 && n * chunk >= req && (n - 1) * chunk < req) by (nonlinear_arith)
            requires
                req > 0,
                chunk > 0,
                n == ((req + chunk - 1) as nat) / chunk;
    }
}

} // verus!

fn main() {}
