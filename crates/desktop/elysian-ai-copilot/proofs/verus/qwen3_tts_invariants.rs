use vstd::prelude::*;

verus! {

// ============================================================================
// elysian-ai-copilot: Qwen3-TTS KV-cache, vocab, ring & PCM clamp invariants
// ============================================================================

pub open spec fn kv_occupancy_valid(len: nat, max_seq_len: nat) -> bool {
    max_seq_len > 0 && len <= max_seq_len
}

pub open spec fn kv_append_next_len(len: nat, max_seq_len: nat, sliding: bool) -> nat {
    if len < max_seq_len {
        len + 1
    } else if sliding {
        max_seq_len
    } else {
        len
    }
}

pub proof fn lemma_kv_append_preserves_bounds(len: nat, max_seq_len: nat, sliding: bool)
    requires
        kv_occupancy_valid(len, max_seq_len),
    ensures
        kv_occupancy_valid(kv_append_next_len(len, max_seq_len, sliding), max_seq_len),
{
}

pub proof fn lemma_kv_reset_is_empty(max_seq_len: nat)
    requires
        max_seq_len > 0,
    ensures
        kv_occupancy_valid(0, max_seq_len),
{
}

pub proof fn witness_kv_sliding_eviction_reachable()
    ensures
        kv_occupancy_valid(4, 4),
        kv_append_next_len(4, 4, true) == 4,
{
}

pub open spec fn ring_valid(head: nat, tail: nat, cap: nat) -> bool {
    cap >= 2 && head < cap && tail < cap
}

pub open spec fn ring_next_index(idx: nat, cap: nat) -> nat {
    if idx + 1 >= cap { 0 } else { idx + 1 }
}

pub open spec fn ring_len(head: nat, tail: nat, cap: nat) -> nat {
    if head >= tail {
        (head - tail) as nat
    } else {
        (cap - (tail - head)) as nat
    }
}

pub proof fn lemma_ring_push_bounds(head: nat, tail: nat, cap: nat)
    requires
        ring_valid(head, tail, cap),
        ring_next_index(head, cap) != tail,
    ensures
        ring_valid(ring_next_index(head, cap), tail, cap),
        ring_len(head, tail, cap) < cap - 1,
        ring_len(ring_next_index(head, cap), tail, cap) == ring_len(head, tail, cap) + 1,
{
}

pub proof fn witness_ring_full_rejection_reachable()
    ensures
        ring_valid(3, 0, 4),
        ring_next_index(3, 4) == 0,
        ring_len(3, 0, 4) == 3,
{
}

pub open spec fn clamp_pcm_i16_spec(acc: int) -> int {
    if acc > 32767 {
        32767
    } else if acc < -32768 {
        -32768
    } else {
        acc
    }
}

pub proof fn lemma_clamp_pcm_i16_in_range(acc: int)
    ensures
        -32768 <= clamp_pcm_i16_spec(acc) && clamp_pcm_i16_spec(acc) <= 32767,
{
}

pub open spec fn token_id_valid(tok: nat, vocab: nat) -> bool {
    vocab > 0 && tok < vocab
}

pub proof fn lemma_mod_token_always_in_vocab(raw: nat, vocab: nat)
    requires
        vocab > 0,
    ensures
        token_id_valid(raw % vocab, vocab),
{
}

fn main() {}

} // verus!
