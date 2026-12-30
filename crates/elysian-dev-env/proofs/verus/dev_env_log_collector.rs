// Standalone Verus formal specification for M45.8 (DAB-1889):
// Rotating L1 serial log collector bounds, retention pruning, byte cap
// monotonicity, and repeat suppression invariants.

use vstd::prelude::*;

verus! {

pub const M45_LOG_DEFAULT_MAX_BOOT_BYTES: u64 = 16777216;
pub const M45_LOG_DEFAULT_MAX_TOTAL_BYTES: u64 = 268435456;
pub const M45_LOG_DEFAULT_MAX_BOOTS: usize = 20;
pub const M45_LOG_DEFAULT_REPEAT_BURST: u64 = 5;
pub const M45_LOG_DEFAULT_REPEAT_SUMMARY_SECS: u64 = 10;
pub const M45_LOG_MAX_LINE_BYTES: usize = 8192;

pub open spec fn spec_collector_bounds_ok(
    max_boot_bytes: u64,
    max_total_bytes: u64,
    max_boots: usize,
    repeat_burst: u64,
    repeat_summary_secs: u64,
) -> bool {
    max_boot_bytes >= 1024
        && max_total_bytes >= max_boot_bytes
        && max_boots >= 1
        && max_boots <= 1024
        && repeat_burst >= 1
        && repeat_burst <= 1000
        && repeat_summary_secs >= 1
        && repeat_summary_secs <= 3600
}

pub open spec fn spec_should_prune(
    count: usize,
    total_bytes: u64,
    max_boots: usize,
    max_total_bytes: u64,
) -> bool {
    count > max_boots || (count > 1 && total_bytes > max_total_bytes)
}

pub open spec fn spec_cap_allows_write(
    bytes_written: u64,
    incoming_len: u64,
    max_boot_bytes: u64,
    already_capped: bool,
) -> bool {
    !already_capped && incoming_len <= max_boot_bytes && bytes_written <= max_boot_bytes - incoming_len
}

pub open spec fn spec_dedup_emits_verbatim(run_count: u64, burst_limit: u64) -> bool {
    run_count <= burst_limit
}

pub open spec fn spec_safe_sgr_byte(b: u8) -> bool {
    (b >= 48u8 && b <= 57u8) || b == 59u8
}

pub open spec fn spec_auto_color_enabled(is_tty: bool, no_color: bool, clicolor_force: bool) -> bool {
    if no_color {
        false
    } else if clicolor_force {
        true
    } else {
        is_tty
    }
}

pub fn check_collector_bounds(
    max_boot_bytes: u64,
    max_total_bytes: u64,
    max_boots: usize,
    repeat_burst: u64,
    repeat_summary_secs: u64,
) -> (ok: bool)
    ensures
        ok == spec_collector_bounds_ok(
            max_boot_bytes,
            max_total_bytes,
            max_boots,
            repeat_burst,
            repeat_summary_secs,
        ),
        ok ==> max_total_bytes >= max_boot_bytes,
{
    max_boot_bytes >= 1024
        && max_total_bytes >= max_boot_bytes
        && max_boots >= 1
        && max_boots <= 1024
        && repeat_burst >= 1
        && repeat_burst <= 1000
        && repeat_summary_secs >= 1
        && repeat_summary_secs <= 3600
}

pub fn check_should_prune(
    count: usize,
    total_bytes: u64,
    max_boots: usize,
    max_total_bytes: u64,
) -> (prune: bool)
    ensures
        prune == spec_should_prune(count, total_bytes, max_boots, max_total_bytes),
        count == 0 ==> !prune,
{
    count > max_boots || (count > 1 && total_bytes > max_total_bytes)
}

pub fn check_cap_write(
    bytes_written: u64,
    incoming_len: u64,
    max_boot_bytes: u64,
    already_capped: bool,
) -> (allow: bool)
    ensures
        allow == spec_cap_allows_write(bytes_written, incoming_len, max_boot_bytes, already_capped),
        already_capped ==> !allow,
        allow ==> bytes_written + incoming_len <= max_boot_bytes,
{
    if already_capped {
        return false;
    }
    if incoming_len > max_boot_bytes {
        return false;
    }
    bytes_written <= max_boot_bytes - incoming_len
}

pub fn check_dedup_verbatim(run_count: u64, burst_limit: u64) -> (emit: bool)
    ensures
        emit == spec_dedup_emits_verbatim(run_count, burst_limit),
        run_count > burst_limit ==> !emit,
{
    run_count <= burst_limit
}

pub fn check_safe_sgr_byte(b: u8) -> (ok: bool)
    ensures
        ok == spec_safe_sgr_byte(b),
        b == 0x1bu8 ==> !ok,
        b == 0x48u8 ==> !ok,
{
    (b >= 48u8 && b <= 57u8) || b == 59u8
}

pub fn check_auto_color_enabled(is_tty: bool, no_color: bool, clicolor_force: bool) -> (on: bool)
    ensures
        on == spec_auto_color_enabled(is_tty, no_color, clicolor_force),
        no_color ==> !on,
{
    if no_color {
        false
    } else if clicolor_force {
        true
    } else {
        is_tty
    }
}

pub proof fn lemma_defaults_valid()
    ensures
        spec_collector_bounds_ok(
            M45_LOG_DEFAULT_MAX_BOOT_BYTES,
            M45_LOG_DEFAULT_MAX_TOTAL_BYTES,
            M45_LOG_DEFAULT_MAX_BOOTS,
            M45_LOG_DEFAULT_REPEAT_BURST,
            M45_LOG_DEFAULT_REPEAT_SUMMARY_SECS,
        ),
{
}

pub proof fn lemma_capped_is_absorbing(bytes_written: u64, incoming_len: u64, max_boot_bytes: u64)
    ensures
        !spec_cap_allows_write(bytes_written, incoming_len, max_boot_bytes, true),
{
}

fn main() {}

} // verus!
