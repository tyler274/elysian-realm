// Standalone Verus model for `DAB-3410` (Milestone M49.3):
// Safe Pure-Rust Zero-LibC Direct-Syscall Kernel Runtime (`elysian-sys`).
// Covers `OpenHow`/flag validation bitmasks, `Timespec` bounds, linear `Fd`
// negativity rejection, Elysia-native descriptor bounds, path framing bounds,
// and `DirectSyscall` architecture number separation.

use vstd::prelude::*;

verus! {

pub const OPEN_ALLOWED_FLAGS: u64 = 657_410;
pub const RESOLVE_ALLOWED_FLAGS: u64 = 63;
pub const PIPE2_ALLOWED_FLAGS: u32 = 526_336;
pub const MFD_ALLOWED_FLAGS: u32 = 3;
pub const GRND_ALLOWED_FLAGS: u32 = 3;
pub const NSEC_PER_SEC: i64 = 1_000_000_000;
pub const MAX_PATH_BYTES: usize = 4_096;
pub const MAX_VEH_DEPTH: u32 = 16;
pub const MAX_NTSYNC_WAIT_OBJECTS: usize = 64;

pub proof fn lemma_m49_3_constants()
    ensures
        OPEN_ALLOWED_FLAGS == 657_410u64,
        RESOLVE_ALLOWED_FLAGS == 63u64,
        PIPE2_ALLOWED_FLAGS == 526_336u32,
        MFD_ALLOWED_FLAGS == 3u32,
        GRND_ALLOWED_FLAGS == 3u32,
        NSEC_PER_SEC == 1_000_000_000i64,
        MAX_PATH_BYTES == 4_096usize,
        MAX_VEH_DEPTH == 16u32,
        MAX_NTSYNC_WAIT_OBJECTS == 64usize,
{
}

pub open spec fn valid_open_how(flags: u64, mode: u64, resolve: u64) -> bool {
    (flags & !OPEN_ALLOWED_FLAGS) == 0u64
        && (resolve & !RESOLVE_ALLOWED_FLAGS) == 0u64
        && (mode & !0o7777u64) == 0u64
}

pub proof fn lemma_open_how_rejects_unknown_bits(flags: u64, mode: u64, resolve: u64)
    ensures
        valid_open_how(flags, mode, resolve) ==> (
            (flags & !657_410u64) == 0u64
                && (resolve & !63u64) == 0u64
                && (mode & !4_095u64) == 0u64
        ),
        (flags & !657_410u64) != 0u64 ==> !valid_open_how(flags, mode, resolve),
        (resolve & !63u64) != 0u64 ==> !valid_open_how(flags, mode, resolve),
        (mode & !4_095u64) != 0u64 ==> !valid_open_how(flags, mode, resolve),
{
}

pub open spec fn valid_fd(raw: i32) -> bool {
    raw >= 0i32
}

pub proof fn lemma_fd_rejects_negative(raw: i32)
    ensures
        valid_fd(raw) ==> raw >= 0i32,
        raw < 0i32 ==> !valid_fd(raw),
{
}

pub open spec fn valid_veh_depth(max_depth: u32) -> bool {
    max_depth > 0u32 && max_depth <= MAX_VEH_DEPTH
}

pub open spec fn valid_ntsync_count(count: usize) -> bool {
    count > 0usize && count <= MAX_NTSYNC_WAIT_OBJECTS
}

pub proof fn lemma_elysia_ext_bounds(max_depth: u32, count: usize)
    ensures
        valid_veh_depth(max_depth) ==> (1u32 <= max_depth && max_depth <= 16u32),
        valid_ntsync_count(count) ==> (1usize <= count && count <= 64usize),
        !valid_veh_depth(0u32),
        !valid_veh_depth(17u32),
        !valid_ntsync_count(0usize),
        !valid_ntsync_count(65usize),
{
}

pub open spec fn valid_cstr_path_len(len: usize, cap: usize) -> bool {
    len > 0usize && len < cap && cap <= MAX_PATH_BYTES
}

pub proof fn lemma_cstr_path_nul_fits(len: usize, cap: usize)
    requires
        valid_cstr_path_len(len, cap),
    ensures
        len + 1 <= cap,
        cap <= 4_096,
{
}

pub open spec fn valid_timespec_nsec(tv_nsec: i64) -> bool {
    tv_nsec >= 0i64 && tv_nsec < NSEC_PER_SEC
}

pub proof fn lemma_timespec_nsec_bounded(tv_nsec: i64)
    ensures
        valid_timespec_nsec(tv_nsec) ==> (0i64 <= tv_nsec && tv_nsec <= 999_999_999i64),
        !valid_timespec_nsec(-1i64),
        !valid_timespec_nsec(NSEC_PER_SEC),
{
}

pub proof fn lemma_linux74_syscall_nrs_shared()
    ensures
        425u64 < 434u64 && 434u64 < 437u64 && 437u64 < 441u64 && 441u64 < 449u64,
{
}

fn main() {}

} // verus!
