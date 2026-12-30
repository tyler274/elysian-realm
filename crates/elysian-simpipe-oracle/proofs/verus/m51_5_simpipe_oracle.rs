// Standalone Verus verification model for `elysian-simpipe-oracle`
// (`DAB-3443`, Milestone M51.5).

use vstd::prelude::*;

verus! {

pub const PRESET_COUNT: usize = 4;
pub const SCHEMA_VERSION: u32 = 1;
pub const MIN_TIMEOUT_SECS: u64 = 1;
pub const MAX_TIMEOUT_SECS: u64 = 300;
pub const MIN_OUTPUT_BYTES: usize = 256;
pub const MAX_OUTPUT_BYTES: usize = 1_048_576;
pub const MAX_PATH_LEN: usize = 256;
pub const MAX_ENV_ALLOWLIST: usize = 0;
pub const MAX_IPC_MILLI_DRIFT: u64 = 1;
pub const ORACLE_READY_BIT: u64 = 1;
pub const ORACLE_FAULT_BIT: u64 = 2;
pub const ORACLE_EPOCH_STEP: u64 = 4;

pub open spec fn valid_preset_tag(tag: u8) -> bool {
    tag < PRESET_COUNT as u8
}

pub open spec fn valid_arch_tag(tag: u8) -> bool {
    tag < 3u8
}

pub open spec fn valid_confinement(
    timeout_secs: u64,
    max_output_bytes: usize,
    clear_env: bool,
    env_entries: usize,
    read_only_workload: bool,
    reject_symlinks: bool,
) -> bool {
    timeout_secs >= MIN_TIMEOUT_SECS
        && timeout_secs <= MAX_TIMEOUT_SECS
        && max_output_bytes >= MIN_OUTPUT_BYTES
        && max_output_bytes <= MAX_OUTPUT_BYTES
        && clear_env
        && env_entries <= MAX_ENV_ALLOWLIST
        && read_only_workload
        && reject_symlinks
}

pub open spec fn valid_ipc_drift(observed: u64, expected: u64) -> bool {
    if observed >= expected {
        observed - expected <= MAX_IPC_MILLI_DRIFT
    } else {
        expected - observed <= MAX_IPC_MILLI_DRIFT
    }
}

pub open spec fn budget_passes(
    cycles: u64,
    max_cycles: u64,
    ipc_milli: u64,
    min_ipc_milli: u64,
) -> bool {
    cycles > 0 && cycles <= max_cycles && ipc_milli >= min_ipc_milli
}

pub fn check_preset_bounds(tag: u8) -> (ok: bool)
    ensures ok == valid_preset_tag(tag),
{
    tag < PRESET_COUNT as u8
}

pub fn check_arch_bounds(tag: u8) -> (ok: bool)
    ensures ok == valid_arch_tag(tag),
{
    tag < 3u8
}

pub fn check_confinement(
    timeout_secs: u64,
    max_output_bytes: usize,
    clear_env: bool,
    env_entries: usize,
    read_only_workload: bool,
    reject_symlinks: bool,
) -> (ok: bool)
    ensures
        ok == valid_confinement(
            timeout_secs,
            max_output_bytes,
            clear_env,
            env_entries,
            read_only_workload,
            reject_symlinks,
        ),
{
    timeout_secs >= MIN_TIMEOUT_SECS
        && timeout_secs <= MAX_TIMEOUT_SECS
        && max_output_bytes >= MIN_OUTPUT_BYTES
        && max_output_bytes <= MAX_OUTPUT_BYTES
        && clear_env
        && env_entries <= MAX_ENV_ALLOWLIST
        && read_only_workload
        && reject_symlinks
}

pub fn check_ipc_milli(instructions: u64, cycles: u64) -> (res: Option<u64>)
    ensures
        cycles == 0 ==> res is None,
        cycles > 0 ==> (
            match res {
                Some(ipc) => (ipc as int) == ((instructions as int) * 1000) / (cycles as int),
                None => ((instructions as int) * 1000) / (cycles as int) > (u64::MAX as int),
            }
        ),
{
    if cycles == 0 {
        return None;
    }
    let scaled: u128 = (instructions as u128) * 1000u128;
    let ipc: u128 = scaled / (cycles as u128);
    if ipc > (u64::MAX as u128) {
        None
    } else {
        Some(ipc as u64)
    }
}

pub fn check_budget(
    cycles: u64,
    max_cycles: u64,
    ipc_milli: u64,
    min_ipc_milli: u64,
) -> (ok: bool)
    ensures ok == budget_passes(cycles, max_cycles, ipc_milli, min_ipc_milli),
{
    cycles > 0 && cycles <= max_cycles && ipc_milli >= min_ipc_milli
}

pub fn check_latch_fault_absorbs(cur: u64) -> (next: u64)
    ensures (next & ORACLE_FAULT_BIT) != 0,
{
    let next = cur | ORACLE_FAULT_BIT;
    assert((next & ORACLE_FAULT_BIT) != 0) by (bit_vector)
        requires next == cur | ORACLE_FAULT_BIT,
    ;
    next
}

pub fn check_latch_ready_preserves_fault(cur: u64) -> (next: u64)
    requires (cur & ORACLE_FAULT_BIT) != 0,
    ensures
        (next & ORACLE_FAULT_BIT) != 0,
        (next & ORACLE_READY_BIT) != 0,
{
    let next = cur | ORACLE_READY_BIT;
    assert((next & ORACLE_FAULT_BIT) != 0 && (next & ORACLE_READY_BIT) != 0) by (bit_vector)
        requires
            (cur & ORACLE_FAULT_BIT) != 0,
            next == cur | ORACLE_READY_BIT,
    ;
    next
}

pub fn check_epoch_step_preserves_fault(cur: u64) -> (next: u64)
    requires
        (cur & ORACLE_FAULT_BIT) != 0,
        cur <= u64::MAX - ORACLE_EPOCH_STEP,
    ensures
        next == cur + ORACLE_EPOCH_STEP,
        (next & ORACLE_FAULT_BIT) != 0,
{
    let next = cur + ORACLE_EPOCH_STEP;
    assert((next & ORACLE_FAULT_BIT) != 0) by (bit_vector)
        requires
            (cur & ORACLE_FAULT_BIT) != 0,
            cur <= 0xffff_ffff_ffff_fffbu64,
            next == cur + 4u64,
    ;
    next
}

pub fn check_constants() -> (ok: bool)
    ensures ok,
{
    SCHEMA_VERSION == 1
        && PRESET_COUNT == 4
        && MIN_TIMEOUT_SECS <= MAX_TIMEOUT_SECS
        && MIN_OUTPUT_BYTES <= MAX_OUTPUT_BYTES
        && MAX_PATH_LEN == 256
        && MAX_ENV_ALLOWLIST == 0
        && MAX_IPC_MILLI_DRIFT == 1
        && ORACLE_READY_BIT == 1
        && ORACLE_FAULT_BIT == 2
        && ORACLE_EPOCH_STEP == 4
}

fn main() {}

} // verus!
