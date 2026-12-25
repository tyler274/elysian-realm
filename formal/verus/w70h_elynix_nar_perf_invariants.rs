use vstd::prelude::*;

verus! {

spec const DEFAULT_MAX_DEPTH: usize = 256;
spec const DEFAULT_MAX_ENTRIES: usize = 65536;
spec const DEFAULT_MAX_NODE_BYTES: u64 = 268435456;
spec const NAR_ALIGN_BYTES: u64 = 8;

spec fn padded_len_spec(len: u64) -> u64 {
    let rem = len % NAR_ALIGN_BYTES;
    if rem == 0 {
        len
    } else {
        (len + (NAR_ALIGN_BYTES - rem)) as u64
    }
}

proof fn lemma_padded_len_aligned(len: u64)
    requires
        len <= u64::MAX - 7,
    ensures
        padded_len_spec(len) % NAR_ALIGN_BYTES == 0,
        padded_len_spec(len) >= len,
        padded_len_spec(len) - len < NAR_ALIGN_BYTES,
{
}

proof fn lemma_magic_frame_size()
    ensures
        NAR_ALIGN_BYTES + padded_len_spec(13) == 24,
{
}

spec fn rolling_sched_idx(i: int) -> int {
    i % 16
}

proof fn lemma_rolling_sched_in_bounds(i: int)
    requires
        i >= 0,
    ensures
        0 <= rolling_sched_idx(i),
        rolling_sched_idx(i) < 16,
{
}

spec fn strict_entry_order(prev_lt_curr: bool) -> bool {
    prev_lt_curr
}

proof fn lemma_non_vacuity()
    ensures
        DEFAULT_MAX_DEPTH == 256,
        DEFAULT_MAX_ENTRIES == 65536,
        DEFAULT_MAX_NODE_BYTES == 268435456,
        padded_len_spec(0) == 0,
        padded_len_spec(1) == 8,
        padded_len_spec(8) == 8,
        strict_entry_order(true),
        !strict_entry_order(false),
{
}

} // verus!

fn main() {}
