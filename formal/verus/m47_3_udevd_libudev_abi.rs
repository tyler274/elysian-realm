// Standalone Verus formal specification for M47.3 (DAB-2003):
// Pure-safe `elysian-udevd` and audited `elysian-libudev-abi` bounds,
// absorbing latch monotonicity, monitor queue backpressure, device mode mask
// exclusion of setuid/setgid/sticky bits, refcount overflow guards, and
// makedev/major/minor round-trip invariants.

use vstd::prelude::*;

verus! {

pub const MAX_UEVENT_BYTES: usize = 16_384;
pub const MAX_UEVENT_PROPS: usize = 128;
pub const MAX_DEVPATH_BYTES: usize = 512;
pub const MAX_COLDPLUG_DEVICES: usize = 1_024;
pub const MAX_RULES: usize = 1_024;
pub const MAX_GLOB_STEPS: usize = 4_096;
pub const MAX_SUBSCRIBERS: usize = 64;
pub const MAX_SUBSCRIBER_QUEUE: usize = 128;
pub const MAX_HANDLES: usize = 1_024;
pub const MAX_CSTR_BYTES: usize = 4_096;
pub const DEVNODE_MODE_MASK: u32 = 0o0777;
pub const LATCH_RUNNING_BIT: u64 = 1u64 << 62;
pub const LATCH_FAULT_BIT: u64 = 1u64 << 63;
pub const LATCH_SEQ_MASK: u64 = 0x0000_ffff_ffff_ffffu64;

pub open spec fn spec_queue_next_len(len: usize) -> usize {
    if len < MAX_SUBSCRIBER_QUEUE {
        (len + 1) as usize
    } else {
        len
    }
}

pub open spec fn spec_queue_dropped(len: usize, dropped: u64) -> u64 {
    if len < MAX_SUBSCRIBER_QUEUE {
        dropped
    } else if dropped < u64::MAX {
        (dropped + 1) as u64
    } else {
        dropped
    }
}

pub open spec fn spec_mode_allowed(mode: u32) -> bool {
    mode <= DEVNODE_MODE_MASK
}

pub open spec fn spec_latch_fault_state(cur: u64) -> u64 {
    (cur | LATCH_FAULT_BIT) & !LATCH_RUNNING_BIT
}

pub open spec fn spec_latch_is_faulted(w: u64) -> bool {
    (w & LATCH_FAULT_BIT) != 0
}

pub open spec fn spec_handle_can_alloc(live: usize) -> bool {
    live < MAX_HANDLES
}

pub open spec fn spec_refcount_can_inc(rc: u32) -> bool {
    rc < u32::MAX
}

pub open spec fn spec_makedev(maj: u32, min: u32) -> u64 {
    let m64 = maj as u64;
    let n64 = min as u64;
    (n64 & 0xffu64)
        | ((m64 & 0xfffu64) << 8)
        | ((n64 & !0xffu64) << 12)
        | ((m64 & !0xfffu64) << 32)
}

pub open spec fn spec_major(dev: u64) -> u32 {
    (((dev >> 8) & 0xfffu64) | ((dev >> 32) & !0xfffu64)) as u32
}

pub open spec fn spec_minor(dev: u64) -> u32 {
    ((dev & 0xffu64) | ((dev >> 12) & !0xffu64)) as u32
}

pub proof fn lemma_monitor_queue_bounded(len: usize)
    requires len <= MAX_SUBSCRIBER_QUEUE,
    ensures spec_queue_next_len(len) <= MAX_SUBSCRIBER_QUEUE,
{
}

pub proof fn lemma_monitor_drop_on_full(len: usize, dropped: u64)
    requires
        len == MAX_SUBSCRIBER_QUEUE,
        dropped < u64::MAX,
    ensures
        spec_queue_next_len(len) == MAX_SUBSCRIBER_QUEUE,
        spec_queue_dropped(len, dropped) == dropped + 1,
{
}

pub proof fn lemma_devnode_mode_mask_strips_special_bits(raw: u32)
    ensures
        spec_mode_allowed(raw & DEVNODE_MODE_MASK),
        ((raw & DEVNODE_MODE_MASK) & 0o7000u32) == 0u32,
{
    assert((raw & 0o0777u32) <= 0o0777u32) by (bit_vector);
    assert(((raw & 0o0777u32) & 0o7000u32) == 0u32) by (bit_vector);
}

pub proof fn lemma_latch_fault_absorbing(cur: u64)
    ensures
        spec_latch_is_faulted(spec_latch_fault_state(cur)),
        (spec_latch_fault_state(cur) & LATCH_RUNNING_BIT) == 0u64,
        (spec_latch_fault_state(cur) & LATCH_SEQ_MASK) == (cur & LATCH_SEQ_MASK),
{
    assert((((cur | (1u64 << 63)) & !(1u64 << 62)) & (1u64 << 63)) != 0u64) by (bit_vector);
    assert((((cur | (1u64 << 63)) & !(1u64 << 62)) & (1u64 << 62)) == 0u64) by (bit_vector);
    assert((((cur | (1u64 << 63)) & !(1u64 << 62)) & 0x0000_ffff_ffff_ffffu64) == (cur & 0x0000_ffff_ffff_ffffu64)) by (bit_vector);
}

pub proof fn lemma_latch_bits_disjoint()
    ensures
        (LATCH_SEQ_MASK & LATCH_RUNNING_BIT) == 0u64,
        (LATCH_SEQ_MASK & LATCH_FAULT_BIT) == 0u64,
        (LATCH_RUNNING_BIT & LATCH_FAULT_BIT) == 0u64,
{
    assert((0x0000_ffff_ffff_ffffu64 & (1u64 << 62)) == 0u64) by (bit_vector);
    assert((0x0000_ffff_ffff_ffffu64 & (1u64 << 63)) == 0u64) by (bit_vector);
    assert(((1u64 << 62) & (1u64 << 63)) == 0u64) by (bit_vector);
}

pub proof fn lemma_handle_alloc_bounded(live: usize)
    requires spec_handle_can_alloc(live),
    ensures (live + 1) <= MAX_HANDLES,
{
}

pub proof fn lemma_refcount_inc_no_wrap(rc: u32)
    requires spec_refcount_can_inc(rc),
    ensures (rc + 1) > rc,
{
}

pub proof fn lemma_makedev_major_roundtrip(maj: u32, min: u32)
    ensures spec_major(spec_makedev(maj, min)) == maj,
{
    assert({
        let m64 = maj as u64;
        let n64 = min as u64;
        let dev = (n64 & 0xffu64)
            | ((m64 & 0xfffu64) << 8)
            | ((n64 & !0xffu64) << 12)
            | ((m64 & !0xfffu64) << 32);
        (((dev >> 8) & 0xfffu64) | ((dev >> 32) & !0xfffu64)) as u32 == maj
    }) by (bit_vector);
}

pub proof fn lemma_makedev_minor_roundtrip(maj: u32, min: u32)
    ensures spec_minor(spec_makedev(maj, min)) == min,
{
    assert({
        let m64 = maj as u64;
        let n64 = min as u64;
        let dev = (n64 & 0xffu64)
            | ((m64 & 0xfffu64) << 8)
            | ((n64 & !0xffu64) << 12)
            | ((m64 & !0xfffu64) << 32);
        ((dev & 0xffu64) | ((dev >> 12) & !0xffu64)) as u32 == min
    }) by (bit_vector);
}

pub proof fn lemma_bounds_consistent()
    ensures
        MAX_UEVENT_BYTES == 16_384,
        MAX_UEVENT_PROPS == 128,
        MAX_DEVPATH_BYTES == 512,
        MAX_COLDPLUG_DEVICES == 1_024,
        MAX_RULES == 1_024,
        MAX_GLOB_STEPS == 4_096,
        MAX_SUBSCRIBERS == 64,
        MAX_SUBSCRIBER_QUEUE == 128,
        MAX_HANDLES == 1_024,
        MAX_CSTR_BYTES == 4_096,
{
}

} // verus!

fn main() {}
