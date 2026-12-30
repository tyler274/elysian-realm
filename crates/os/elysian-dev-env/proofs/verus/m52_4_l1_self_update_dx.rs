//! Standalone Verus proof suite for `M52.4` (`DAB-3451`): `elysian-dev-env`
//! SSH ControlMaster dir validation and persistence constants.

use vstd::prelude::*;

verus! {

pub const SSH_CONTROL_PERSIST_SECS: u32 = 60;
pub const M52_CONTROL_DIR_MODE: u32 = 0o700;

pub open spec fn spec_control_dir_ok(mode: u32, is_symlink: bool) -> bool {
    !is_symlink && (mode & 0o777u32) == M52_CONTROL_DIR_MODE
}

proof fn lemma_control_dir_rejects_symlink(mode: u32)
    ensures
        !spec_control_dir_ok(mode, true),
{
}

proof fn lemma_control_dir_requires_0700()
    ensures
        spec_control_dir_ok(0o700u32, false),
        !spec_control_dir_ok(0o755u32, false),
        !spec_control_dir_ok(0o777u32, false),
        SSH_CONTROL_PERSIST_SECS == 60u32,
{
    assert((0o700u32 & 0o777u32) == 0o700u32) by (bit_vector);
    assert((0o755u32 & 0o777u32) != 0o700u32) by (bit_vector);
    assert((0o777u32 & 0o777u32) != 0o700u32) by (bit_vector);
}

} // verus!

fn main() {}
