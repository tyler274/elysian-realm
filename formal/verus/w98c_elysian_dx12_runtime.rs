//! Standalone Verus model for `elysian-dx12-runtime` (`DAB-1718`, Milestone M39.3).
//!
//! Run with: `verus formal/verus/w98c_elysian_dx12_runtime.rs`.

use vstd::prelude::*;

verus! {

pub const MAX_VRR_REFRESH_HZ: u32 = 1000;
pub const MAX_HDR_PRIMARY_COORD: u32 = 50000;
pub const MAX_HDR_LUMINANCE_NITS: u32 = 10000;
pub const MAX_HDR_FRAME_AVG_NITS: u32 = 10000;
pub const MIN_SWAPCHAIN_IMAGES: u32 = 2;
pub const MAX_SWAPCHAIN_IMAGES: u32 = 8;

pub const PAGE_SIZE_BYTES: u64 = 4096;
pub const MAX_HEAP_PAGES: usize = 16384;
pub const MAX_DIRTY_BATCH: usize = 4096;

pub const MAX_SHADER_MODEL_MAJOR: u8 = 6;
pub const MAX_SHADER_MODEL_MINOR: u8 = 9;
pub const MIN_AGILITY_SDK_VERSION: u32 = 600;
pub const MAX_AGILITY_SDK_VERSION: u32 = 799;
pub const MAX_RT_RECURSION_DEPTH: u32 = 31;

pub const MAX_CACHE_ENTRIES: usize = 4096;
pub const MAX_CACHE_TOTAL_BYTES: u64 = 268435456;
pub const MAX_CACHE_ENTRY_BYTES: u32 = 16777216;
pub const CACHE_KEY_HEX_LEN: usize = 64;
pub const CACHE_FORMAT_VERSION: u32 = 1;
pub const CACHE_HEADER_BYTES: usize = 24;

pub const DX12_FAULT_BIT: u64 = 0x8000000000000000;
pub const DX12_EPOCH_SHIFT: u32 = 32;
pub const DX12_EPOCH_MASK: u32 = 0x7FFFFFFF;
pub const DX12_COMPILED_MASK: u32 = 0xFFFFFFFF;

pub open spec fn vrr_valid(min_hz: u32, max_hz: u32, target_hz: u32, enabled: bool) -> bool {
    min_hz > 0
        && max_hz >= min_hz
        && max_hz <= MAX_VRR_REFRESH_HZ
        && target_hz > 0
        && target_hz <= MAX_VRR_REFRESH_HZ
        && (!enabled || (target_hz >= min_hz && target_hz <= max_hz))
}

pub open spec fn hdr_valid(max_nits: u32, min_millinits: u32, max_cll: u32, max_fall: u32) -> bool {
    max_nits > 0
        && max_nits <= MAX_HDR_LUMINANCE_NITS
        && min_millinits <= max_nits * 1000
        && max_cll <= max_nits
        && max_fall <= MAX_HDR_FRAME_AVG_NITS
        && max_fall <= max_cll
}

pub open spec fn is_lower_hex(b: u8) -> bool {
    (b >= 48 && b <= 57) || (b >= 97 && b <= 102)
}

pub fn check_vrr_pacing(min_hz: u32, max_hz: u32, target_hz: u32, enabled: bool) -> (ok: bool)
    ensures
        ok == vrr_valid(min_hz, max_hz, target_hz, enabled),
        ok ==> max_hz <= MAX_VRR_REFRESH_HZ,
        ok ==> (!enabled || (target_hz >= min_hz && target_hz <= max_hz)),
{
    if min_hz == 0 || max_hz < min_hz || max_hz > MAX_VRR_REFRESH_HZ || target_hz == 0 || target_hz > MAX_VRR_REFRESH_HZ {
        return false;
    }
    if enabled && (target_hz < min_hz || target_hz > max_hz) {
        return false;
    }
    true
}

pub fn check_hdr_luminance(max_nits: u32, min_millinits: u32, max_cll: u32, max_fall: u32) -> (ok: bool)
    ensures
        ok == hdr_valid(max_nits, min_millinits, max_cll, max_fall),
        ok ==> max_nits <= MAX_HDR_LUMINANCE_NITS,
        ok ==> max_fall <= max_cll && max_cll <= max_nits,
{
    if max_nits == 0 || max_nits > MAX_HDR_LUMINANCE_NITS {
        return false;
    }
    let max_millinits = max_nits * 1000;
    if min_millinits > max_millinits {
        return false;
    }
    if max_cll > max_nits || max_fall > MAX_HDR_FRAME_AVG_NITS || max_fall > max_cll {
        return false;
    }
    true
}

pub fn check_frame_budget_ns(refresh_hz: u32) -> (res: Option<u64>)
    ensures
        res.is_some() <==> (refresh_hz > 0 && refresh_hz <= MAX_VRR_REFRESH_HZ),
        res.is_some() ==> res.unwrap() >= 1000000,
{
    if refresh_hz == 0 || refresh_hz > MAX_VRR_REFRESH_HZ {
        None
    } else {
        let budget = 1000000000u64 / (refresh_hz as u64);
        assert(budget >= 1000000u64) by (nonlinear_arith)
            requires
                refresh_hz > 0,
                refresh_hz <= MAX_VRR_REFRESH_HZ,
                budget == 1000000000u64 / (refresh_hz as u64);
        Some(budget)
    }
}

pub fn check_write_watch_span(base_addr: u64, offset: u64, len: u64, total_pages: usize) -> (res: Option<(usize, usize)>)
    ensures
        (base_addr % PAGE_SIZE_BYTES == 0
            && total_pages > 0
            && total_pages <= MAX_HEAP_PAGES
            && len > 0
            && base_addr <= u64::MAX - (total_pages as u64) * PAGE_SIZE_BYTES
            && offset <= u64::MAX - len
            && offset + len <= (total_pages as u64) * PAGE_SIZE_BYTES)
            ==> res.is_some(),
        match res {
            Some((start, end)) =>
                base_addr % PAGE_SIZE_BYTES == 0
                    && total_pages > 0
                    && total_pages <= MAX_HEAP_PAGES
                    && start <= end
                    && end <= total_pages,
            None => true,
        },
{
    if total_pages == 0 || total_pages > MAX_HEAP_PAGES || base_addr % PAGE_SIZE_BYTES != 0 {
        return None;
    }
    if len == 0 {
        return Some((0, 0));
    }
    let heap_bytes = (total_pages as u64) * PAGE_SIZE_BYTES;
    if base_addr > u64::MAX - heap_bytes {
        return None;
    }
    if offset > u64::MAX - len {
        return None;
    }
    let end_byte = offset + len;
    if end_byte > heap_bytes {
        return None;
    }
    let start_page = (offset / PAGE_SIZE_BYTES) as usize;
    let rem = end_byte % PAGE_SIZE_BYTES;
    let end_page = ((end_byte / PAGE_SIZE_BYTES) + if rem == 0 { 0u64 } else { 1u64 }) as usize;
    assert(end_byte <= (total_pages as u64) * PAGE_SIZE_BYTES);
    assert(end_page <= total_pages) by (nonlinear_arith)
        requires
            end_byte <= (total_pages as u64) * 4096u64,
            rem == end_byte % 4096u64,
            end_page == ((end_byte / 4096u64) + if rem == 0 { 0u64 } else { 1u64 }) as usize,
            total_pages <= 16384;
    assert(start_page <= end_page) by (nonlinear_arith)
        requires
            offset <= end_byte,
            start_page == (offset / 4096u64) as usize,
            rem == end_byte % 4096u64,
            end_page == ((end_byte / 4096u64) + if rem == 0 { 0u64 } else { 1u64 }) as usize,
            end_byte <= 16384u64 * 4096u64;
    Some((start_page, end_page))
}

pub fn check_rt_tier(ray_query: bool, ray_tracing_pipeline: bool) -> (tier: u8)
    ensures
        tier <= 2,
        tier == 2 <==> (ray_query && ray_tracing_pipeline),
        tier == 1 <==> (ray_query && !ray_tracing_pipeline),
        tier == 0 <==> !ray_query,
{
    if ray_tracing_pipeline && ray_query {
        2
    } else if ray_query {
        1
    } else {
        0
    }
}

pub fn check_nvidia_opt_in_gate(is_nvidia: bool, opt_in: bool) -> (allowed: bool)
    ensures
        is_nvidia && !opt_in ==> !allowed,
        !is_nvidia ==> allowed,
{
    !(is_nvidia && !opt_in)
}

pub fn check_lower_hex_safe(b: u8) -> (ok: bool)
    ensures
        ok == is_lower_hex(b),
        ok ==> (b != 47 && b != 46 && b != 92 && b != 0),
{
    (b >= 48 && b <= 57) || (b >= 97 && b <= 102)
}

pub fn check_cache_header_bounds(version: u32, payload_len: u32, reserved: u32) -> (ok: bool)
    ensures
        ok <==> (version == CACHE_FORMAT_VERSION && reserved == 0 && payload_len <= MAX_CACHE_ENTRY_BYTES),
{
    version == CACHE_FORMAT_VERSION && reserved == 0 && payload_len <= MAX_CACHE_ENTRY_BYTES
}

pub fn pack_latch_model(epoch: u32, compiled: u32, faulted: bool) -> (raw: u64)
    ensures
        ((raw & DX12_FAULT_BIT) != 0) == faulted,
        (((raw >> DX12_EPOCH_SHIFT) as u32) & DX12_EPOCH_MASK) == (epoch & DX12_EPOCH_MASK),
        ((raw as u32) & DX12_COMPILED_MASK) == compiled,
{
    let fault: u64 = if faulted { DX12_FAULT_BIT } else { 0u64 };
    let ep: u64 = ((epoch & DX12_EPOCH_MASK) as u64) << DX12_EPOCH_SHIFT;
    let raw: u64 = fault | ep | (compiled as u64);
    assert(((raw & DX12_FAULT_BIT) != 0) == faulted) by (bit_vector)
        requires
            fault == (if faulted { 0x8000000000000000u64 } else { 0u64 }),
            ep == (((epoch & 0x7FFFFFFFu32) as u64) << 32u32),
            raw == (fault | ep | (compiled as u64));
    assert((((raw >> 32u32) as u32) & 0x7FFFFFFFu32) == (epoch & 0x7FFFFFFFu32)) by (bit_vector)
        requires
            fault == (if faulted { 0x8000000000000000u64 } else { 0u64 }),
            ep == (((epoch & 0x7FFFFFFFu32) as u64) << 32u32),
            raw == (fault | ep | (compiled as u64));
    assert(((raw as u32) & 0xFFFFFFFFu32) == compiled) by (bit_vector)
        requires
            fault == (if faulted { 0x8000000000000000u64 } else { 0u64 }),
            ep == (((epoch & 0x7FFFFFFFu32) as u64) << 32u32),
            raw == (fault | ep | (compiled as u64));
    raw
}

pub fn fault_is_absorbing(raw: u64, next_epoch: u32, next_compiled: u32) -> (next: u64)
    ensures
        ((raw & DX12_FAULT_BIT) != 0) ==> ((next & DX12_FAULT_BIT) != 0),
{
    let was_faulted = (raw & DX12_FAULT_BIT) != 0;
    pack_latch_model(next_epoch, next_compiled, was_faulted)
}

pub fn proof_dx12_runtime_smoke() {
    let ok_vrr = check_vrr_pacing(48, 240, 120, true);
    assert(ok_vrr);
    let ok_hdr = check_hdr_luminance(1000, 50, 1000, 400);
    assert(ok_hdr);
    let budget = check_frame_budget_ns(120);
    assert(budget.is_some());
    let span = check_write_watch_span(0x100000, 0, 5000, 16);
    assert(span.is_some());
    let tier = check_rt_tier(true, true);
    assert(tier == 2);
    let blocked = check_nvidia_opt_in_gate(true, false);
    assert(!blocked);
    let hex_ok = check_lower_hex_safe(b'a');
    assert(hex_ok);
    let hdr_ok = check_cache_header_bounds(1, 1024, 0);
    assert(hdr_ok);
    let latched = pack_latch_model(3, 7, true);
    let after = fault_is_absorbing(latched, 4, 8);
    assert((after & DX12_FAULT_BIT) != 0);
}

} // verus!

fn main() {}
