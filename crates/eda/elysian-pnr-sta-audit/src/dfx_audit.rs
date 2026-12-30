//! Partial Reconfiguration (PR/DFX) frame-isolation auditor (`85F`, `DAB-1444`).

use crate::PnrAuditError;

/// Reconfigurable partition (`RP`) frame-address window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DfxFrameRegion {
    /// Owning partition identifier.
    pub rp_id: u32,
    /// Starting configuration frame address (inclusive).
    pub base_frame: u64,
    /// Number of frames owned by this RP (`> 0`).
    pub frame_count: u64,
    /// Whether the static-region frame lock latch is actively engaged.
    pub static_lock_engaged: bool,
}

/// Proposed partial-bitstream frame write request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DfxWriteRequest {
    /// Partition identifier authorized for this partial bitstream.
    pub caller_rp_id: u32,
    /// Starting frame address targeted by the write.
    pub target_frame: u64,
    /// Number of consecutive frames to write (`> 0`).
    pub write_len: u64,
    /// True if the write crosses an authorized partition pin (`PPLOC`) boundary.
    pub has_matching_pploc: bool,
    /// True if the target frame overlaps any static-region frame.
    pub touches_static_frame: bool,
}

/// Pure scalar PR/DFX frame-isolation kernel mirrored in Verus and Kani.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn is_dfx_frame_write_allowed(
    rp_id: u32,
    caller_rp_id: u32,
    static_lock_engaged: bool,
    touches_static_frame: bool,
    has_matching_pploc: bool,
    base_frame: u64,
    frame_count: u64,
    target_frame: u64,
    write_len: u64,
) -> bool {
    if !static_lock_engaged || touches_static_frame || frame_count == 0 || write_len == 0 {
        return false;
    }
    if rp_id != caller_rp_id && !has_matching_pploc {
        return false;
    }
    let Some(region_end) = base_frame.checked_add(frame_count) else {
        return false;
    };
    let Some(write_end) = target_frame.checked_add(write_len) else {
        return false;
    };
    target_frame >= base_frame && write_end <= region_end
}

/// Validates a [`DfxWriteRequest`] against a [`DfxFrameRegion`].
pub const fn validate_dfx_frame_write(
    region: &DfxFrameRegion,
    req: &DfxWriteRequest,
) -> Result<(), PnrAuditError> {
    if is_dfx_frame_write_allowed(
        region.rp_id,
        req.caller_rp_id,
        region.static_lock_engaged,
        req.touches_static_frame,
        req.has_matching_pploc,
        region.base_frame,
        region.frame_count,
        req.target_frame,
        req.write_len,
    ) {
        Ok(())
    } else {
        Err(PnrAuditError::DfxFrameEscape)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn rp() -> DfxFrameRegion {
        DfxFrameRegion {
            rp_id: 2,
            base_frame: 1000,
            frame_count: 128,
            static_lock_engaged: true,
        }
    }

    #[test]
    fn allows_in_window_write_and_blocks_static_escape() {
        let r = rp();
        let ok = DfxWriteRequest {
            caller_rp_id: 2,
            target_frame: 1010,
            write_len: 16,
            has_matching_pploc: false,
            touches_static_frame: false,
        };
        assert_eq!(validate_dfx_frame_write(&r, &ok), Ok(()));

        for bad in [
            DfxWriteRequest {
                touches_static_frame: true,
                ..ok
            },
            DfxWriteRequest {
                caller_rp_id: 3,
                has_matching_pploc: false,
                ..ok
            },
            DfxWriteRequest {
                target_frame: 999,
                ..ok
            },
            DfxWriteRequest {
                target_frame: 1120,
                write_len: 16,
                ..ok
            },
            DfxWriteRequest {
                target_frame: u64::MAX - 2,
                write_len: 8,
                ..ok
            },
            DfxWriteRequest { write_len: 0, ..ok },
        ] {
            assert_eq!(
                validate_dfx_frame_write(&r, &bad),
                Err(PnrAuditError::DfxFrameEscape)
            );
        }
        let unlocked = DfxFrameRegion {
            static_lock_engaged: false,
            ..r
        };
        assert_eq!(
            validate_dfx_frame_write(&unlocked, &ok),
            Err(PnrAuditError::DfxFrameEscape)
        );
    }
}
