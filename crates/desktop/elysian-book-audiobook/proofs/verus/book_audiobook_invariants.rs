use vstd::prelude::*;

verus! {

// ============================================================================
// elysian-book-audiobook: pronunciation token rules, StarDict range bounds,
// narration isolation, and slot-registry safety invariants (DAB-1026/DAB-1023).
// ============================================================================

pub spec const MIN_PRONUNCIATION_CHARS: u32 = 1;
pub spec const MAX_PRONUNCIATION_CHARS: u32 = 64;
pub spec const MAX_STARDICT_DICT_BYTES: u32 = 67108864;

pub open spec fn spec_pronunciation_len_ok(len: u32) -> bool {
    len >= MIN_PRONUNCIATION_CHARS && len <= MAX_PRONUNCIATION_CHARS
}

pub proof fn lemma_pronunciation_len_rejects_empty_and_overlong(len: u32)
    ensures
        !spec_pronunciation_len_ok(0),
        len > MAX_PRONUNCIATION_CHARS ==> !spec_pronunciation_len_ok(len),
        spec_pronunciation_len_ok(len) ==> (len >= 1 && len <= 64),
{
}

pub open spec fn spec_stardict_range_ok(offset: nat, size: nat, dict_len: nat) -> bool {
    dict_len <= MAX_STARDICT_DICT_BYTES as nat && offset + size <= dict_len
}

pub proof fn lemma_stardict_range_bounded(offset: nat, size: nat, dict_len: nat)
    requires
        spec_stardict_range_ok(offset, size, dict_len),
    ensures
        offset + size <= MAX_STARDICT_DICT_BYTES as nat,
        offset <= dict_len,
        size <= dict_len,
{
}

pub open spec fn spec_narration_clean(has_figure: bool, has_table: bool, has_code: bool) -> bool {
    !has_figure && !has_table && !has_code
}

pub proof fn lemma_narration_excludes_visual_blocks(has_figure: bool, has_table: bool, has_code: bool)
    ensures
        (has_figure || has_table || has_code) ==> !spec_narration_clean(has_figure, has_table, has_code),
{
}

pub open spec fn spec_slot_claim_ok(active: nat, max_slots: nat) -> bool {
    active <= max_slots
}

pub proof fn lemma_slot_acquire_preserves_bound(active: nat, max_slots: nat)
    requires
        active < max_slots,
    ensures
        spec_slot_claim_ok(active + 1, max_slots),
{
}

pub proof fn witness_book_audiobook_properties_reachable()
    ensures
        spec_pronunciation_len_ok(12),
        !spec_pronunciation_len_ok(65),
        spec_stardict_range_ok(0, 128, 256),
        !spec_stardict_range_ok(200, 128, 256),
        spec_narration_clean(false, false, false),
        spec_slot_claim_ok(1, 2),
{
}

fn main() {}

} // verus!
