//! Standalone Verus proof for Wave 89 Track 89G (`elysian-nested-overhead-bench`).
//! Refs DAB-1581.

use vstd::prelude::*;

verus! {

pub const MAX_OVERHEAD_BPS: u64 = 1000000;
pub const PARITY_BPS: u64 = 10000;
pub const PAGE_BYTES: usize = 4096;

pub open spec fn spec_overhead_bps(host_ns: u64, guest_ns: u64) -> u64 {
    if host_ns == 0 {
        0
    } else {
        let wide: int = ((guest_ns as int) * (PARITY_BPS as int)) / (host_ns as int);
        if wide > (MAX_OVERHEAD_BPS as int) {
            MAX_OVERHEAD_BPS
        } else {
            wide as u64
        }
    }
}

pub open spec fn spec_closed_by_nested_lab(disposition: u8) -> bool {
    disposition == 0
}

pub proof fn lemma_overhead_bps_bounded(host_ns: u64, guest_ns: u64)
    ensures
        spec_overhead_bps(host_ns, guest_ns) <= MAX_OVERHEAD_BPS,
{
}

pub proof fn lemma_overhead_zero_host_is_zero(guest_ns: u64)
    ensures
        spec_overhead_bps(0, guest_ns) == 0,
{
}

pub proof fn lemma_overhead_parity(x: u64)
    requires
        x > 0,
    ensures
        spec_overhead_bps(x, x) == PARITY_BPS,
{
    assert(((x as int) * (PARITY_BPS as int)) / (x as int) == PARITY_BPS as int) by (nonlinear_arith)
        requires
            x > 0;
}

pub proof fn lemma_bare_metal_not_closed_by_lab()
    ensures
        !spec_closed_by_nested_lab(1),
        spec_closed_by_nested_lab(0),
{
}

pub proof fn lemma_page_bytes_aligned()
    ensures
        PAGE_BYTES == 4096,
        PAGE_BYTES % 4096 == 0,
{
}

} // verus!

fn main() {}
