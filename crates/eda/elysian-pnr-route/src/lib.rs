// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe `#![no_std]` (`alloc`) RT-core BVH-accelerated FPGA router,
//! lock-free spatial congestion engine, and formally verified fail-closed CPU
//! routing and DRC legality verifier (`DAB-1442`).
//!
//! Hardware note: live `VK_KHR_ray_query` RTX 4090 dispatch is abstracted behind
//! [`RayQueryCongestionBackend`] and [`RouteAccelerator`]. Every proposal
//! returned by an accelerator is treated as untrusted and MUST pass
//! [`verify_routing_legality`] before commit.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod bvh;
pub mod congestion;
pub mod drc;
pub mod graph;
pub mod router;
mod sync_prim;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use bvh::{
    Aabb3D, BvhHit, BvhNode, MAX_BVH_QUERY_HITS, MAX_BVH_STACK_DEPTH, RayQueryCongestionBackend,
    RoutingBvh, RoutingRay,
};
pub use congestion::{
    AtomicCongestionCell, AtomicRouterLatch, CongestionSnapshot, ROUTER_LATCH_COMPLETE_BIT,
    ROUTER_LATCH_FAULT_BIT, ROUTER_LATCH_ITER_MASK, RouterLatchSnapshot, pack_congestion_word,
    pack_router_latch, unpack_congestion_word, unpack_router_latch,
};
pub use drc::{DrcReport, DrcViolation, RouteTree, verify_routing_legality};
pub use graph::{
    GridCoord, MAX_FANOUT, MAX_GRID_DIM, MAX_NODES, MAX_PIPS, NetId, NetSpec, NodeKind,
    POISON_ID_U32, PipId, RouteError, RoutingGraph, RoutingNode, RoutingNodeId, RoutingPip,
};
pub use router::{NegotiatedRouter, PathFinderConfig, RouteAccelerator, RoutingOutcome};

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn end_to_end_bvh_router_and_drc_pipeline() {
        let graph = RoutingGraph::build_mesh_2d(4, 4).unwrap();
        let bvh = RoutingBvh::build(&graph);
        assert!(bvh.node_count() >= graph.node_count());

        let ray = RoutingRay {
            origin: GridCoord { x: 0, y: 0, z: 0 },
            dir: (1, 0, 0),
            max_steps: 4,
        };
        let hit = bvh
            .ray_query_first_hit(ray, |id| id == RoutingNodeId(2))
            .unwrap();
        assert_eq!(hit.node, RoutingNodeId(2));
        assert_eq!(hit.step, 2);

        let nets = vec![
            NetSpec {
                id: NetId(1),
                source: RoutingNodeId(0),      // (0,0)
                sinks: vec![RoutingNodeId(3)], // (3,0)
                is_clock: false,
                clock_domain: None,
                max_cost: 32,
            },
            NetSpec {
                id: NetId(2),
                source: RoutingNodeId(4),       // (0,1)
                sinks: vec![RoutingNodeId(15)], // (3,3)
                is_clock: false,
                clock_domain: None,
                max_cost: 32,
            },
        ];

        let router = NegotiatedRouter::new(PathFinderConfig::default());
        let outcome = router.route_with_accelerator(&graph, &nets, None).unwrap();
        assert!(outcome.drc.legal);
        assert_eq!(outcome.drc.routed_nets, 2);
        let recheck = verify_routing_legality(&graph, &nets, &outcome.routes);
        assert!(recheck.legal);
    }
}
