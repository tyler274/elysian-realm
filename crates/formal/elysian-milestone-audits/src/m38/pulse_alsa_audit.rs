//! Adversarial audit checks for `elysian-pw-pulse`, `elysian-pw-alsa` (`97B`),
//! `elysian-pw-cli` (`97C`), and `SCM_RIGHTS` FD-budget containment.

/// Maximum PulseAudio native frame payload bytes (`16 MiB`).
pub const M38_PA_MAX_FRAME_BYTES: u32 = 16_777_216;
/// Maximum PulseAudio tagstruct buffer size in bytes.
pub const M38_PA_MAX_TAGSTRUCT_BYTES: usize = 4096;
/// Recommended upper bound on client/device names at the future socket layer.
pub const M38_PA_MAX_NAME_BYTES: usize = 4096;
/// Maximum PulseAudio streams per server instance.
pub const M38_PA_MAX_STREAMS: usize = 128;
/// Maximum PulseAudio sinks per server instance.
pub const M38_PA_MAX_SINKS: usize = 32;
/// Maximum PulseAudio sources per server instance.
pub const M38_PA_MAX_SOURCES: usize = 32;
/// Maximum PulseAudio / ALSA CTL linear volume.
pub const M38_PA_MAX_VOLUME: u32 = 65_536;
/// Maximum frames accepted in a single ALSA pointer advance call.
pub const M38_ALSA_MAX_FRAMES_PER_CALL: u32 = 48_000;
/// Maximum ALSA CTL mixer elements.
pub const M38_ALSA_MAX_CTL_ELEMS: usize = 64;
/// Maximum `pw-cli` argument length in bytes.
pub const M38_CLI_MAX_ARG_LEN: usize = 128;
/// Maximum `pw-cli` argument count per invocation.
pub const M38_CLI_MAX_ARGS: usize = 16;
/// Maximum `pw-top`/`pw-dump` snapshot node count.
pub const M38_CLI_MAX_SNAPSHOT_NODES: usize = 64;
/// Maximum `SCM_RIGHTS` file descriptors allowed per control message.
pub const M38_SCM_RIGHTS_MAX_FDS: usize = 16;

/// Error returned by M38 Purple-Team audit predicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum M38AuditError {
    /// C-string lacked a NUL terminator inside the bounded scan window.
    UnterminatedCString,
    /// Borrowed `pw_properties_get` pointer was invalidated by mutation or free.
    DanglingPropertyPtr,
    /// Opaque handle was dead or of the wrong `HandleKind`.
    WrongHandleKind,
    /// Bounded table or FD-budget capacity exceeded.
    CapacityExceeded,
    /// ABI fault latch was permanently set.
    AbiFaulted,
    /// Integer handle ID would overflow or collide across `c_int` conversion.
    HandleOverflow,
    /// `unsafe` block, line, or missing-`# Safety` ratchet exceeded.
    UnsafeRatchetExceeded,
    /// PulseAudio frame payload length was zero or exceeded `16 MiB`.
    InvalidFrameLength,
    /// Client/sink/source/CTL name was empty, over-length, or contained NUL.
    NameTooLong,
    /// `SCM_RIGHTS` FD accounting detected a leak or over-budget transfer.
    FdLeakOrOverflow,
    /// Monotonic ID counter exhausted (`u32::MAX` collision risk).
    IdExhausted,
    /// ALSA ring pointer arithmetic was invalid (zero ring or oversize advance).
    InvalidRingAdvance,
    /// `pw-cli` argument violated length, count, traversal, or character policy.
    UnsafeCliArg,
}

/// Validates PulseAudio frame payload size and client/device name bounds.
///
/// Models finding `M38-7` (enforcing `<= M38_PA_MAX_NAME_BYTES` at the socket
/// boundary before forwarding into `PulseServerState`).
pub fn check_pulse_frame_and_name(frame_len: u32, name: &str) -> Result<(), M38AuditError> {
    if frame_len == 0 || frame_len > M38_PA_MAX_FRAME_BYTES {
        return Err(M38AuditError::InvalidFrameLength);
    }
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > M38_PA_MAX_NAME_BYTES || bytes.contains(&0) {
        return Err(M38AuditError::NameTooLong);
    }
    Ok(())
}

/// Checks `SCM_RIGHTS` FD transfer balance so every received FD is bounded and
/// either consumed or closed on error (zero FD leak).
///
/// Models finding `M38-8` (future `pipewire-pulse` Unix socket wiring).
pub const fn check_scm_rights_fd_balance(
    received: usize,
    consumed: usize,
    closed_on_err: usize,
) -> Result<(), M38AuditError> {
    if received > M38_SCM_RIGHTS_MAX_FDS {
        return Err(M38AuditError::FdLeakOrOverflow);
    }
    let Some(accounted) = consumed.checked_add(closed_on_err) else {
        return Err(M38AuditError::FdLeakOrOverflow);
    };
    if accounted != received {
        return Err(M38AuditError::FdLeakOrOverflow);
    }
    Ok(())
}

/// Rejects ID exhaustion rather than saturating into colliding IDs.
///
/// Models finding `M38-7` (`protocol.rs::alloc_id`, `ctl.rs::register`).
pub const fn check_id_alloc_no_collision(next_id: u32) -> Result<u32, M38AuditError> {
    if next_id == 0 || next_id == u32::MAX {
        return Err(M38AuditError::IdExhausted);
    }
    Ok(next_id + 1)
}

/// Computes widened `u64` ALSA mmap ring pointer advance without 32-bit wrap bias.
///
/// Models finding `M38-7` (`pcm.rs::advance_{appl,hw}_ptr`).
pub const fn check_alsa_ptr_advance_widened(
    ptr: u32,
    frames: u32,
    ring_frames: u32,
) -> Result<u32, M38AuditError> {
    if ring_frames == 0 || ptr >= ring_frames {
        return Err(M38AuditError::InvalidRingAdvance);
    }
    if frames > M38_ALSA_MAX_FRAMES_PER_CALL || frames > ring_frames {
        return Err(M38AuditError::InvalidRingAdvance);
    }
    let next = ((ptr as u64) + (frames as u64)) % (ring_frames as u64);
    Ok(next as u32)
}

/// Validates a `pw-cli` argument slice against `97C`'s fail-closed policy.
///
/// Models finding `M38-8`.
pub fn check_cli_arg_envelope(args: &[&str]) -> Result<(), M38AuditError> {
    if args.len() > M38_CLI_MAX_ARGS {
        return Err(M38AuditError::UnsafeCliArg);
    }
    for &arg in args {
        let bytes = arg.as_bytes();
        if bytes.is_empty() || bytes.len() > M38_CLI_MAX_ARG_LEN || arg.contains("..") {
            return Err(M38AuditError::UnsafeCliArg);
        }
        if !bytes.iter().all(|&b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/' | b'=')
        }) {
            return Err(M38AuditError::UnsafeCliArg);
        }
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use alloc::string::String;

    #[test]
    fn pulse_frame_and_name_bounds_enforced() {
        assert_eq!(check_pulse_frame_and_name(128, "plasma-pa"), Ok(()));
        assert_eq!(
            check_pulse_frame_and_name(0, "plasma-pa"),
            Err(M38AuditError::InvalidFrameLength)
        );
        assert_eq!(
            check_pulse_frame_and_name(M38_PA_MAX_FRAME_BYTES + 1, "plasma-pa"),
            Err(M38AuditError::InvalidFrameLength)
        );
        let huge = String::from_utf8(alloc::vec![b'x'; M38_PA_MAX_NAME_BYTES + 1]).expect("utf8");
        assert_eq!(
            check_pulse_frame_and_name(64, &huge),
            Err(M38AuditError::NameTooLong)
        );
        assert_eq!(
            check_pulse_frame_and_name(64, "bad\0name"),
            Err(M38AuditError::NameTooLong)
        );
    }

    #[test]
    fn fd_balance_id_alloc_alsa_ptr_and_cli_checks() {
        assert_eq!(check_scm_rights_fd_balance(4, 2, 2), Ok(()));
        assert_eq!(
            check_scm_rights_fd_balance(4, 2, 1),
            Err(M38AuditError::FdLeakOrOverflow)
        );
        assert_eq!(
            check_scm_rights_fd_balance(M38_SCM_RIGHTS_MAX_FDS + 1, 17, 0),
            Err(M38AuditError::FdLeakOrOverflow)
        );
        assert_eq!(check_id_alloc_no_collision(1), Ok(2));
        assert_eq!(
            check_id_alloc_no_collision(u32::MAX),
            Err(M38AuditError::IdExhausted)
        );
        assert_eq!(
            check_alsa_ptr_advance_widened(u32::MAX - 10, 20, u32::MAX - 1),
            Ok(11)
        );
        assert_eq!(check_cli_arg_envelope(&["list-objects", "id=42"]), Ok(()));
        assert_eq!(
            check_cli_arg_envelope(&["../etc/passwd"]),
            Err(M38AuditError::UnsafeCliArg)
        );
        assert_eq!(
            check_cli_arg_envelope(&["ok;id"]),
            Err(M38AuditError::UnsafeCliArg)
        );
    }
}
