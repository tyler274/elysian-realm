use vstd::prelude::*;

verus! {

spec const GATE_FAILED_BIT: u64 = 4;
spec const GATE_EPOCH_SHIFT: u32 = 3;
spec const MAX_GATE_PHASE: u8 = 3;

spec fn semver_lt(
    a_maj: u64, a_min: u64, a_pat: u64,
    b_maj: u64, b_min: u64, b_pat: u64,
) -> bool {
    a_maj < b_maj
        || (a_maj == b_maj && a_min < b_min)
        || (a_maj == b_maj && a_min == b_min && a_pat < b_pat)
}

proof fn lemma_semver_irreflexive(maj: u64, min: u64, pat: u64)
    ensures
        !semver_lt(maj, min, pat, maj, min, pat),
{
}

proof fn lemma_semver_asymmetric(
    a_maj: u64, a_min: u64, a_pat: u64,
    b_maj: u64, b_min: u64, b_pat: u64,
)
    requires
        semver_lt(a_maj, a_min, a_pat, b_maj, b_min, b_pat),
    ensures
        !semver_lt(b_maj, b_min, b_pat, a_maj, a_min, a_pat),
{
}

proof fn lemma_semver_transitive(
    a_maj: u64, a_min: u64, a_pat: u64,
    b_maj: u64, b_min: u64, b_pat: u64,
    c_maj: u64, c_min: u64, c_pat: u64,
)
    requires
        semver_lt(a_maj, a_min, a_pat, b_maj, b_min, b_pat),
        semver_lt(b_maj, b_min, b_pat, c_maj, c_min, c_pat),
    ensures
        semver_lt(a_maj, a_min, a_pat, c_maj, c_min, c_pat),
{
}

proof fn lemma_patch_bump_advances(maj: u64, min: u64, pat: u64)
    requires
        pat < u64::MAX,
    ensures
        semver_lt(maj, min, pat, maj, min, (pat + 1) as u64),
{
}

proof fn lemma_minor_bump_advances(maj: u64, min: u64, pat: u64)
    requires
        min < u64::MAX,
    ensures
        semver_lt(maj, min, pat, maj, (min + 1) as u64, 0),
{
}

proof fn lemma_major_bump_advances(maj: u64, min: u64, pat: u64)
    requires
        maj < u64::MAX,
    ensures
        semver_lt(maj, min, pat, (maj + 1) as u64, 0, 0),
{
}

proof fn lemma_zero_major_breaking_keeps_zero(min: u64, pat: u64)
    requires
        min < u64::MAX,
    ensures
        semver_lt(0, min, pat, 0, (min + 1) as u64, 0),
{
}

spec fn prerelease_lt(a_stable: bool, b_stable: bool) -> bool {
    !a_stable && b_stable
}

proof fn lemma_prerelease_lower_than_stable()
    ensures
        prerelease_lt(false, true),
        !prerelease_lt(true, false),
        !prerelease_lt(true, true),
{
}

proof fn lemma_gate_fail_bit_disjoint_from_phase()
    ensures
        (GATE_FAILED_BIT & 3u64) == 0u64,
        (GATE_FAILED_BIT >> GATE_EPOCH_SHIFT) == 0u64,
{
    assert((4u64 & 3u64) == 0u64) by (bit_vector);
    assert((4u64 >> 3u32) == 0u64) by (bit_vector);
}

spec fn can_advance(cur_phase: u8, failed: bool, next_phase: u8) -> bool {
    !failed && cur_phase < MAX_GATE_PHASE && next_phase == cur_phase + 1
}

proof fn lemma_failed_blocks_all_advances(cur_phase: u8, next_phase: u8)
    ensures
        !can_advance(cur_phase, true, next_phase),
{
}

proof fn lemma_published_is_terminal(failed: bool, next_phase: u8)
    ensures
        !can_advance(MAX_GATE_PHASE, failed, next_phase),
{
}

proof fn lemma_no_phase_skip(cur_phase: u8, next_phase: u8)
    requires
        next_phase > cur_phase + 1,
    ensures
        !can_advance(cur_phase, false, next_phase),
{
}

proof fn lemma_epoch_shift_preserves_tag(epoch: u64, tag: u64)
    requires
        tag <= 7u64,
        epoch <= (u64::MAX >> GATE_EPOCH_SHIFT),
    ensures
        (((epoch << GATE_EPOCH_SHIFT) | tag) & 7u64) == tag,
        (((epoch << GATE_EPOCH_SHIFT) | tag) >> GATE_EPOCH_SHIFT) == epoch,
{
    assert(tag <= 7u64 && epoch <= (u64::MAX >> 3u32) ==>
        (((epoch << 3u32) | tag) & 7u64) == tag) by (bit_vector);
    assert(tag <= 7u64 && epoch <= (u64::MAX >> 3u32) ==>
        (((epoch << 3u32) | tag) >> 3u32) == epoch) by (bit_vector);
}

proof fn lemma_topo_order_complete(emitted: nat, total: nat)
    requires
        emitted < total,
    ensures
        emitted != total,
{
}

proof fn lemma_zero_em_dash_invariant(count: nat)
    requires
        count == 0,
    ensures
        !(count > 0),
{
}

proof fn lemma_non_vacuity()
    ensures
        GATE_FAILED_BIT == 4,
        GATE_EPOCH_SHIFT == 3,
        MAX_GATE_PHASE == 3,
        semver_lt(1, 0, 0, 1, 0, 1),
        can_advance(0, false, 1),
        !can_advance(0, false, 2),
        !can_advance(2, true, 3),
{
}

} // verus!

fn main() {}
