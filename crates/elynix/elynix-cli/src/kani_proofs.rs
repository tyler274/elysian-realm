//! Bounded Kani model-checking harnesses for `elynix-cli` (zero `kani::assume`).

use crate::dispatch::{
    MAX_JOBS, argv0_basename, is_valid_jobs, validate_cli_arg_bytes, validate_flake_ref_bytes,
    validate_nixos_root_bytes,
};
use crate::scheduler::{JobLedger, JobState};

#[kani::proof]
#[kani::unwind(8)]
fn kani_argv0_basename_has_no_slash_and_bounds_len() {
    let raw: [u8; 5] = kani::any();
    let len: usize = kani::any();
    let clamped = len % 6;
    let mut buf = [b'a'; 5];
    let mut i = 0;
    while i < clamped {
        buf[i] = if raw[i] & 1 == 0 { b'/' } else { b'x' };
        i += 1;
    }
    // SAFETY-free: buf only holds ASCII '/' and 'x', so from_utf8 always succeeds.
    if let Ok(s) = core::str::from_utf8(&buf[..clamped]) {
        let base = argv0_basename(s);
        assert!(base.len() <= s.len());
        let mut j = 0;
        while j < base.len() {
            assert!(base.as_bytes()[j] != b'/');
            j += 1;
        }
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_validate_cli_arg_rejects_nul_and_ctl() {
    let raw: [u8; 6] = kani::any();
    let len: usize = kani::any();
    let clamped = len % 7;
    let slice = &raw[..clamped];
    if validate_cli_arg_bytes(slice) {
        assert!(!slice.is_empty());
        let mut i = 0;
        while i < slice.len() {
            assert!(slice[i] >= 0x20 && slice[i] != 0x7f);
            i += 1;
        }
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_validate_nixos_root_rejects_relative_and_traversal() {
    let raw: [u8; 6] = kani::any();
    let len: usize = kani::any();
    let clamped = len % 7;
    let mut buf = [b'a'; 6];
    let mut i = 0;
    while i < clamped {
        buf[i] = match raw[i] & 3 {
            0 => b'/',
            1 => b'.',
            2 => 0,
            _ => b'm',
        };
        i += 1;
    }
    let slice = &buf[..clamped];
    if validate_nixos_root_bytes(slice) {
        assert!(!slice.is_empty());
        assert!(slice[0] == b'/');
        let mut j = 0;
        while j < slice.len() {
            assert!(slice[j] != 0);
            j += 1;
        }
    }
    assert!(!validate_nixos_root_bytes(b"/../a"));
    assert!(!validate_nixos_root_bytes(b"rel"));
}

#[kani::proof]
fn kani_validate_jobs_bounds() {
    let j: usize = kani::any();
    assert_eq!(is_valid_jobs(j), j >= 1 && j <= MAX_JOBS);
    assert!(!is_valid_jobs(0));
    assert!(!is_valid_jobs(MAX_JOBS + 1));
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_validate_flake_ref_forbids_flag_injection() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let buf = [
        if b0 & 1 == 0 { b'-' } else { b'p' },
        if b1 & 1 == 0 { b'\0' } else { b'a' },
    ];
    if validate_flake_ref_bytes(&buf) {
        assert!(buf[0] != b'-');
        assert!(buf[1] >= 0x20 && buf[1] != 0x7f);
    }
}

#[kani::proof]
fn kani_job_ledger_single_claim_and_terminal_monotonicity() {
    let ledger: JobLedger<2> = JobLedger::new();
    let idx: usize = kani::any();
    let target_done: bool = kani::any();
    let ok = ledger.try_claim(idx);
    if idx >= 2 {
        assert!(!ok);
        return;
    }
    assert!(ok);
    assert!(!ledger.try_claim(idx));
    assert_eq!(ledger.state(idx), Some(JobState::Running));

    let finished = if target_done {
        ledger.mark_done(idx)
    } else {
        ledger.mark_failed(idx)
    };
    assert!(finished);
    assert!(!ledger.mark_done(idx));
    assert!(!ledger.mark_failed(idx));
    assert!(!ledger.try_claim(idx));

    let s = ledger.summary();
    assert_eq!(s.total(), 2);
    assert_eq!(s.pending, 1);
    assert_eq!(s.running, 0);
    assert_eq!(s.done + s.failed, 1);
}

#[kani::proof]
fn kani_hashes_equal_const_sound_and_exact() {
    let a: [u8; 32] = kani::any();
    let b: [u8; 32] = kani::any();
    let eq = crate::parity::hashes_equal_const(&a, &b);
    assert_eq!(eq, a == b);
    assert!(crate::parity::hashes_equal_const(&a, &a));
}

#[kani::proof]
fn kani_has_cycle_3_detects_self_and_two_cycles() {
    let a00: bool = kani::any();
    let a01: bool = kani::any();
    let a10: bool = kani::any();
    let a12: bool = kani::any();
    let a20: bool = kani::any();
    let adj = [[a00, a01, false], [a10, false, a12], [a20, false, false]];
    let cyc = crate::parity::has_cycle_3(&adj);
    if a00 || (a01 && a10) || (a01 && a12 && a20) {
        assert!(cyc);
    } else {
        assert!(!cyc);
    }
}
