use vstd::prelude::*;

verus! {

pub const MAX_ID128_FILE_BYTES: u64 = 64;

pub const fn normalize_bus_error_errno(error: i32) -> (out: i32)
    ensures
        error == 0 ==> out == 0,
        error > 0 ==> out < 0 && out == -error,
        error < 0 ==> out == error,
{
    if error > 0 {
        -error
    } else {
        error
    }
}

pub const fn initgroups_write_cap(start: isize, size: isize, limit: isize) -> (out: Option<isize>)
    ensures
        (start < 0 || size < start) ==> out is None,
        (start >= 0 && size >= start) ==> match out {
            Some(cap) => cap <= size && (limit > 0 && limit < size ==> cap == limit) && (!(limit > 0 && limit < size) ==> cap == size),
            None => false,
        },
{
    if start < 0 || size < start {
        None
    } else if limit > 0 && limit < size {
        Some(limit)
    } else {
        Some(size)
    }
}

pub const fn validate_pam_session_args(
    pamh_nonzero: bool,
    argc: i32,
    argv_is_null: bool,
) -> (ok: bool)
    ensures
        !pamh_nonzero ==> !ok,
        argc < 0 ==> !ok,
        (argc > 0 && argv_is_null) ==> !ok,
        (pamh_nonzero && argc >= 0 && (argc == 0 || !argv_is_null)) ==> ok,
{
    pamh_nonzero && argc >= 0 && (argc == 0 || !argv_is_null)
}

pub const fn id128_file_len_ok(len: u64) -> (ok: bool)
    ensures
        ok == (len <= MAX_ID128_FILE_BYTES),
{
    len <= MAX_ID128_FILE_BYTES
}

pub const fn bus_error_set_const_null_code(name_is_null: bool, mapped_errno: i32) -> (rc: i32)
    requires
        mapped_errno >= 0 && mapped_errno <= 4095,
    ensures
        name_is_null ==> rc == 0,
        !name_is_null && mapped_errno > 0 ==> rc == -mapped_errno,
        !name_is_null && mapped_errno == 0 ==> rc == -22,
{
    if name_is_null {
        0
    } else if mapped_errno > 0 {
        -mapped_errno
    } else {
        -22
    }
}

fn main() {}

} // verus!
