# `elysian-pnr-route`

Pure-safe `#![no_std]` (`alloc`), `#![forbid(unsafe_code)]` RT-Core
BVH-accelerated FPGA router, spatial congestion engine, and fail-closed CPU
routing and DRC legality verifier (`DAB-1442`, `M26.2`).

## Modules

- `graph`: Bounded 3D FPGA routing resource graph (`RoutingNode`, `RoutingPip`,
  `NodeKind`, `RoutingGraph`) rejecting all-ones poison IDs (`DAB-1213`) and
  oversized grids/fanouts (`CWE-400`).
- `bvh`: `VK_KHR_ray_query`-shaped 3D routing-grid BVH interface (`Aabb3D`,
  `RoutingRay`, `BvhNode`, `RoutingBvh`) with iterative, bounded-stack
  ray-query and overlap lookup (zero recursion).
- `congestion`: Lock-free packed `AtomicCongestionCell` (`history_q8: u32`,
  `occupancy: u32`) and absorbing `AtomicRouterLatch` for concurrent
  negotiated-congestion state tracking.
- `router`: Deterministic pure-CPU PathFinder / negotiated-congestion router
  (`NegotiatedRouter`) plus fail-closed `RouteAccelerator` trait wrapping
  proposed GPU/BVH routes through CPU DRC verification before acceptance.
- `drc`: Fail-closed CPU routing and DRC legality verifier
  (`verify_routing_legality`) checking zero short circuits/shared resources,
  full net connectivity, directed edge validity, duplicate-PIP/cycle rejection,
  clock-tree domain isolation, poison rejection, and fanout/wirelength caps.

## Verification

- Dual-arch `no_std` checks (`x86_64-unknown-none`,
  `aarch64-unknown-none-softfloat`)
- Host tests, Loom DPOR, Miri Tree Borrows strict-provenance (leak-check ON),
  zero-`kani::assume` Kani `0.68.0` proofs, and standalone Verus proof module
  `formal/verus/w85d_pnr_route.rs`

## License

Dual-licensed under `MIT OR Apache-2.0`.
