//! Pure-safe `#![no_std]` Purple-Team security auditor for Milestone M38
//! (`DAB-1698`, `DAB-1213`).
//!
//! Models adversarial invariants across merged Tracks `97A`
//! (`elysian-libpipewire-abi`, `b5d186b3`), `97B` (`elysian-pw-pulse` and
//! `elysian-pw-alsa`, `519016b1`), and `97C` (`elysian-libjack-abi` and
//! `elysian-pw-cli`, `9d073de0`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod abi_audit;
pub mod latch;
pub mod pulse_alsa_audit;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use abi_audit::{
    M38_ABI_FAULT_BIT, M38_ABI_MAX_HANDLES, M38_ABI_PROP_MAX_BYTES, M38_ABI_PROP_MAX_ENTRIES,
    M38_JACK_MAX_CLIENTS, M38_UNSAFE_BLOCKS_BASELINE, M38_UNSAFE_LINES_BASELINE,
    M38_UNSAFE_M38_BLOCKS_MAX, M38_UNSAFE_M38_LINES_MAX, check_abi_fault_gate,
    check_cstr_bounded_scan, check_jack_handle_encoding, check_pw_prop_ptr_generation,
    check_pw_registry_bind_kind, check_unsafe_ratchet_containment,
};
pub use latch::{AtomicM38AuditLatch, M38_EPOCH_SHIFT, M38_FAULT_BIT, M38_MAX_EPOCH};
pub use pulse_alsa_audit::{
    M38_ALSA_MAX_CTL_ELEMS, M38_ALSA_MAX_FRAMES_PER_CALL, M38_CLI_MAX_ARG_LEN, M38_CLI_MAX_ARGS,
    M38_CLI_MAX_SNAPSHOT_NODES, M38_PA_MAX_FRAME_BYTES, M38_PA_MAX_NAME_BYTES, M38_PA_MAX_SINKS,
    M38_PA_MAX_SOURCES, M38_PA_MAX_STREAMS, M38_PA_MAX_TAGSTRUCT_BYTES, M38_PA_MAX_VOLUME,
    M38_SCM_RIGHTS_MAX_FDS, M38AuditError, check_alsa_ptr_advance_widened, check_cli_arg_envelope,
    check_id_alloc_no_collision, check_pulse_frame_and_name, check_scm_rights_fd_balance,
};
