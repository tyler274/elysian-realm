use vstd::prelude::*;

verus! {

// ============================================================================
// elysian-rtm-fuzz: RTM safety-critical completeness, shrinkage & corpus dedup
// ============================================================================

pub open spec fn spec_rtm_critical_complete(
    has_design: bool,
    has_impl: bool,
    has_test: bool,
    has_formal: bool,
    is_verified: bool,
    is_waived: bool,
) -> bool {
    !is_waived && has_design && has_impl && has_test && has_formal && is_verified
}

pub proof fn lemma_critical_waiver_always_rejected(
    has_design: bool,
    has_impl: bool,
    has_test: bool,
    has_formal: bool,
    is_verified: bool,
)
    ensures
        !spec_rtm_critical_complete(has_design, has_impl, has_test, has_formal, is_verified, true),
{
}

pub proof fn lemma_critical_missing_formal_always_rejected(
    has_design: bool,
    has_impl: bool,
    has_test: bool,
    is_verified: bool,
    is_waived: bool,
)
    ensures
        !spec_rtm_critical_complete(has_design, has_impl, has_test, false, is_verified, is_waived),
{
}

pub proof fn lemma_critical_unverified_always_rejected(
    has_design: bool,
    has_impl: bool,
    has_test: bool,
    has_formal: bool,
    is_waived: bool,
)
    ensures
        !spec_rtm_critical_complete(has_design, has_impl, has_test, has_formal, false, is_waived),
{
}

pub open spec fn spec_shrink_valid(orig_len: nat, shrunk_len: nat) -> bool {
    shrunk_len <= orig_len
}

pub proof fn lemma_shrink_transitive(a: nat, b: nat, c: nat)
    requires
        spec_shrink_valid(a, b),
        spec_shrink_valid(b, c),
    ensures
        spec_shrink_valid(a, c),
{
}

pub open spec fn spec_normalize_digest(raw: nat) -> nat {
    if raw == 0 { 1 } else { raw }
}

pub proof fn lemma_normalized_digest_nonzero(raw: nat)
    ensures
        spec_normalize_digest(raw) > 0,
{
}

pub open spec fn spec_corpus_count_valid(promoted: nat, cap: nat) -> bool {
    promoted <= cap
}

pub proof fn lemma_corpus_insert_preserves_bound(promoted: nat, cap: nat)
    requires
        promoted < cap,
    ensures
        spec_corpus_count_valid(promoted + 1, cap),
{
}

pub proof fn lemma_corpus_dedup_no_growth(promoted: nat, cap: nat)
    requires
        spec_corpus_count_valid(promoted, cap),
    ensures
        spec_corpus_count_valid(promoted, cap),
{
}

pub proof fn witness_rtm_and_corpus_reachable()
    ensures
        spec_rtm_critical_complete(true, true, true, true, true, false),
        !spec_rtm_critical_complete(true, true, true, true, true, true),
        spec_shrink_valid(31, 5),
        spec_corpus_count_valid(2, 2),
{
}

fn main() {}

} // verus!
