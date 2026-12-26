//! Adversarial GPU routing, PIP short-circuit, DRC, and BVH index auditor (`85D`, `DAB-1442`).

use crate::PnrAuditError;

/// Candidate routing segment proposed by an untrusted RT-Core / GPU router.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteSegment {
    /// Net identifier owning this segment.
    pub net_id: u32,
    /// Programmable interconnect point (`PIP`) identifier.
    pub pip_id: u32,
    /// Source routing node identifier.
    pub src_node: u32,
    /// Destination routing node identifier.
    pub dst_node: u32,
    /// BVH node index touched during spatial query.
    pub bvh_node_idx: u32,
    /// Total valid BVH nodes in the routing grid.
    pub bvh_node_count: u32,
    /// True if this net is a clock-tree net.
    pub is_clock_net: bool,
    /// True if the target wire belongs to the dedicated clock tree.
    pub uses_clock_track: bool,
    /// True if DRC spacing/width check passed.
    pub drc_clean: bool,
}

/// Pure scalar routing legality kernel mirrored in Verus and Kani.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn is_route_segment_valid(
    src_node: u32,
    dst_node: u32,
    bvh_node_idx: u32,
    bvh_node_count: u32,
    is_clock_net: bool,
    uses_clock_track: bool,
    drc_clean: bool,
) -> bool {
    src_node != dst_node
        && bvh_node_idx < bvh_node_count
        && drc_clean
        && (is_clock_net == uses_clock_track)
}

/// Detects PIP short circuits between two distinct nets.
pub const fn validate_no_pip_short(
    existing_net_id: u32,
    existing_pip_id: u32,
    new_net_id: u32,
    new_pip_id: u32,
) -> Result<(), PnrAuditError> {
    if existing_pip_id == new_pip_id && existing_net_id != new_net_id {
        Err(PnrAuditError::IllegalRoute)
    } else {
        Ok(())
    }
}

/// Validates a candidate [`RouteSegment`], failing closed on any poisoning.
pub const fn validate_route_segment(seg: &RouteSegment) -> Result<(), PnrAuditError> {
    if is_route_segment_valid(
        seg.src_node,
        seg.dst_node,
        seg.bvh_node_idx,
        seg.bvh_node_count,
        seg.is_clock_net,
        seg.uses_clock_track,
        seg.drc_clean,
    ) {
        Ok(())
    } else {
        Err(PnrAuditError::IllegalRoute)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn ok_seg() -> RouteSegment {
        RouteSegment {
            net_id: 1,
            pip_id: 100,
            src_node: 10,
            dst_node: 11,
            bvh_node_idx: 3,
            bvh_node_count: 64,
            is_clock_net: false,
            uses_clock_track: false,
            drc_clean: true,
        }
    }

    #[test]
    fn allows_legal_segment_and_rejects_short_loop_bvh_clock_and_drc() {
        let s = ok_seg();
        assert_eq!(validate_route_segment(&s), Ok(()));
        assert_eq!(validate_no_pip_short(1, 100, 1, 100), Ok(()));
        assert_eq!(
            validate_no_pip_short(1, 100, 2, 100),
            Err(PnrAuditError::IllegalRoute)
        );

        for bad in [
            RouteSegment { dst_node: 10, ..s },
            RouteSegment {
                bvh_node_idx: 64,
                ..s
            },
            RouteSegment {
                bvh_node_count: 0,
                ..s
            },
            RouteSegment {
                is_clock_net: true,
                ..s
            },
            RouteSegment {
                uses_clock_track: true,
                ..s
            },
            RouteSegment {
                drc_clean: false,
                ..s
            },
        ] {
            assert_eq!(
                validate_route_segment(&bad),
                Err(PnrAuditError::IllegalRoute)
            );
        }
    }
}
