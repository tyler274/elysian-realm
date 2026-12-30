// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Standalone Verus security model for Milestone M35 (`94A`-`94D`,
//! `DAB-1651`, `DAB-1213`). Zero escapes (`assume`/`admit`/`external_body`).

use vstd::prelude::*;

verus! {

pub spec const MAX_CONCURRENT_JOBS: nat = 8;
pub spec const MAX_JOB_TIMEOUT_SECS: nat = 7200;
pub spec const MAX_LINK_FLAPS: nat = 8;
pub spec const FULL_PASS_BPS: nat = 10000;
pub spec const MAX_BURST_SIZE: nat = 5;
pub spec const MAX_RETRY_AFTER_SECS: nat = 3600;
pub spec const MAX_STDERR_SCAN_BYTES: nat = 1048576;
pub spec const MIN_TOKEN_LEN: nat = 8;
pub spec const MAX_TOKEN_LEN: nat = 256;
pub spec const MAX_BOOT_SLOT: nat = 255;
pub spec const MAX_ZFS_GEN: nat = 1000000;

pub open spec fn oom_quota_ok(used: nat, quota: nat) -> bool {
    quota > 0 && used <= quota && (used * 100) / quota <= 95
}

pub open spec fn link_flap_ok(flaps: nat) -> bool {
    flaps <= MAX_LINK_FLAPS
}

pub open spec fn soak_non_regressing(bp: nat, cp: nat, bb: nat, cb: nat) -> bool {
    cp >= bp && cb >= bb && cb <= FULL_PASS_BPS
}

pub open spec fn burst_and_retry_ok(burst: nat, retry: nat) -> bool {
    burst >= 1 && burst <= MAX_BURST_SIZE
        && retry >= 1 && retry <= MAX_RETRY_AFTER_SECS
}

pub open spec fn token_len_ok(len: nat) -> bool {
    len >= MIN_TOKEN_LEN && len <= MAX_TOKEN_LEN
}

pub open spec fn bootnext_dry_run_ok(
    dry: bool,
    single: bool,
    fb: bool,
    target: nat,
    fallback: nat,
) -> bool {
    dry && single && fb && target <= MAX_BOOT_SLOT && fallback <= MAX_BOOT_SLOT && target != fallback
}

pub open spec fn secure_boot_ok(pk: bool, kek: bool, db: bool, uki: bool, quote: bool) -> bool {
    pk && kek && db && uki && quote
}

pub open spec fn zfs_rollback_ok(ashift12: bool, snap: bool, active: nat, target: nat) -> bool {
    ashift12 && snap
        && active >= 1 && active <= MAX_ZFS_GEN
        && target >= 1 && target <= MAX_ZFS_GEN
        && active != target
}

pub open spec fn latch_valid(findings: nat, tripped: bool, sealed: bool) -> bool {
    (!tripped && findings == 0) || !sealed
}

pub proof fn lemma_oom_and_flap_fail_closed(used: nat, quota: nat, flaps: nat)
    ensures
        !oom_quota_ok(used, 0),
        (quota > 0 && used > quota) ==> !oom_quota_ok(used, quota),
        !link_flap_ok(MAX_LINK_FLAPS + 1),
{
}

pub proof fn lemma_soak_monotonic(bp: nat, cp: nat, bb: nat, cb: nat)
    ensures
        (cp < bp) ==> !soak_non_regressing(bp, cp, bb, cb),
        (cb < bb) ==> !soak_non_regressing(bp, cp, bb, cb),
        !soak_non_regressing(bp, cp, bb, FULL_PASS_BPS + 1),
{
}

pub proof fn lemma_burst_and_token_bounded(burst: nat, retry: nat, tok_len: nat)
    ensures
        !burst_and_retry_ok(0, retry),
        !burst_and_retry_ok(MAX_BURST_SIZE + 1, retry),
        !burst_and_retry_ok(burst, 0),
        !burst_and_retry_ok(burst, MAX_RETRY_AFTER_SECS + 1),
        !token_len_ok(7nat),
        !token_len_ok(MAX_TOKEN_LEN + 1),
{
}

pub proof fn lemma_bootnext_requires_dry_run_and_fallback(
    target: nat,
    fallback: nat,
)
    ensures
        !bootnext_dry_run_ok(false, true, true, target, fallback),
        !bootnext_dry_run_ok(true, false, true, target, fallback),
        !bootnext_dry_run_ok(true, true, false, target, fallback),
        !bootnext_dry_run_ok(true, true, true, target, target),
        !bootnext_dry_run_ok(true, true, true, MAX_BOOT_SLOT + 1, fallback),
{
}

pub proof fn lemma_secure_boot_and_zfs_fail_closed(active: nat, target: nat)
    ensures
        !secure_boot_ok(false, true, true, true, true),
        !secure_boot_ok(true, false, true, true, true),
        !secure_boot_ok(true, true, false, true, true),
        !secure_boot_ok(true, true, true, false, true),
        !secure_boot_ok(true, true, true, true, false),
        !zfs_rollback_ok(false, true, active, target),
        !zfs_rollback_ok(true, false, active, target),
        !zfs_rollback_ok(true, true, active, active),
        !zfs_rollback_ok(true, true, MAX_ZFS_GEN + 1, target),
        !zfs_rollback_ok(true, true, active, MAX_ZFS_GEN + 1),
{
}

pub proof fn lemma_latch_never_seals_with_finding(findings: nat)
    requires findings > 0,
    ensures
        !latch_valid(findings, true, true),
        latch_valid(findings, true, false),
        latch_valid(0, false, true),
{
}

pub proof fn lemma_non_vacuity()
    ensures
        oom_quota_ok(80, 100),
        link_flap_ok(8),
        soak_non_regressing(6, 6, 10000, 10000),
        burst_and_retry_ok(5, 60),
        token_len_ok(32),
        bootnext_dry_run_ok(true, true, true, 2, 1),
        secure_boot_ok(true, true, true, true, true),
        zfs_rollback_ok(true, true, 1, 2),
        latch_valid(0, false, true),
{
}

} // verus!

fn main() {}
