//! Standalone Verus model for `elysian-systemd-client` and
//! `elysian-libsystemd-abi` (`DAB-2004`, Milestone M47.4).

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub spec const SD_LISTEN_FDS_START: i32 = 3;
pub spec const MAX_LISTEN_FDS: usize = 64;
pub spec const MAX_NOTIFY_BYTES: usize = 4_096;
pub spec const MAX_JOURNAL_ENTRIES: usize = 256;
pub spec const MAX_JOURNAL_FIELDS: usize = 64;
pub spec const MAX_BUS_NAME_LEN: usize = 255;
pub spec const MAX_BUS_MSG_BYTES: usize = 65_536;
pub spec const MAX_SESSIONS: usize = 128;
pub spec const MAX_SEATS: usize = 16;
pub spec const MAX_EVENT_SOURCES: usize = 256;
pub spec const MAX_ABI_HANDLES: usize = 256;

pub spec const CLIENT_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub spec const CLIENT_EPOCH_SHIFT: u64 = 32;
pub spec const CLIENT_EPOCH_MASK: u32 = 0x7FFF_FFFF;
pub spec const CLIENT_HANDLES_MASK: u32 = 0xFFFF_FFFF;

pub open spec fn pack_client(handles: u32, epoch: u32, faulted: bool) -> u64 {
    let f: u64 = if faulted { CLIENT_FAULT_BIT } else { 0u64 };
    let e: u64 = ((epoch & CLIENT_EPOCH_MASK) as u64) << CLIENT_EPOCH_SHIFT;
    f | e | (handles as u64)
}

pub open spec fn unpack_fault(raw: u64) -> bool {
    (raw & CLIENT_FAULT_BIT) != 0
}

pub open spec fn unpack_epoch(raw: u64) -> u32 {
    ((raw >> CLIENT_EPOCH_SHIFT) as u32) & CLIENT_EPOCH_MASK
}

pub open spec fn unpack_handles(raw: u64) -> u32 {
    (raw as u32) & CLIENT_HANDLES_MASK
}

pub open spec fn is_valid_priority(p: i32) -> bool {
    0 <= p && p <= 7
}

proof fn lemma_listen_fd_no_overflow(idx: i32)
    requires 0 <= idx && idx < 64
    ensures SD_LISTEN_FDS_START + idx >= 3 && SD_LISTEN_FDS_START + idx < 67
{
}

proof fn lemma_priority_bounds(p: i32)
    ensures is_valid_priority(p) <==> (0 <= p && p <= 7)
{
}

proof fn lemma_client_fault_absorbing(raw: u64)
    ensures unpack_fault(raw | CLIENT_FAULT_BIT)
{
    assert((raw | CLIENT_FAULT_BIT) & CLIENT_FAULT_BIT == CLIENT_FAULT_BIT) by (bit_vector);
}

proof fn lemma_client_round_trip(handles: u32, epoch: u32, faulted: bool)
    ensures
        unpack_fault(pack_client(handles, epoch, faulted)) == faulted,
        unpack_epoch(pack_client(handles, epoch, faulted)) == (epoch & CLIENT_EPOCH_MASK),
        unpack_handles(pack_client(handles, epoch, faulted)) == handles,
{
    let f: u64 = if faulted { CLIENT_FAULT_BIT } else { 0u64 };
    assert(((f | (((epoch & CLIENT_EPOCH_MASK) as u64) << 32) | (handles as u64)) & CLIENT_FAULT_BIT) == f)
        by (bit_vector)
        requires f == 0u64 || f == CLIENT_FAULT_BIT;
    assert((((f | (((epoch & CLIENT_EPOCH_MASK) as u64) << 32) | (handles as u64)) >> 32) as u32)
        & CLIENT_EPOCH_MASK == (epoch & CLIENT_EPOCH_MASK))
        by (bit_vector)
        requires f == 0u64 || f == CLIENT_FAULT_BIT;
    assert(((f | (((epoch & CLIENT_EPOCH_MASK) as u64) << 32) | (handles as u64)) as u32)
        & CLIENT_HANDLES_MASK == handles)
        by (bit_vector)
        requires f == 0u64 || f == CLIENT_FAULT_BIT;
}

proof fn lemma_caps_exact()
    ensures
        MAX_LISTEN_FDS == 64,
        MAX_NOTIFY_BYTES == 4_096,
        MAX_JOURNAL_ENTRIES == 256,
        MAX_JOURNAL_FIELDS == 64,
        MAX_BUS_NAME_LEN == 255,
        MAX_BUS_MSG_BYTES == 65_536,
        MAX_SESSIONS == 128,
        MAX_SEATS == 16,
        MAX_EVENT_SOURCES == 256,
        MAX_ABI_HANDLES == 256,
{
}

fn main() {}

} // verus!
