# elysian-win-gdk-audit

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` Purple-Team
security audit crate for Milestone M39 (`DAB-1721`, `DAB-1213`), covering
merged Tracks `98A` (`Elysia#206`, `3f93178e`), `98B` (`er#370`, `72483bd9`),
`98C` (`er#372`, `c0d947dc`), `98D` (`er#371`, `c6df2a9f`), and `98E`
(`er#374`, `2d3e5129`).

## Scope

- Zero runtime dependencies and zero C dependencies.
- Clean-room `MIT OR Apache-2.0`; zero GPL-3.0 or LGPL code or assets.
- Models adversarial invariants for Fast-VEH nested-fault depth and privileged
  `RFLAGS` rejection, Dual-GS `FSGSBASE`/`SWAPGS` separation (CVE-2019-1125
  class), `VirtualAlloc2`/`MEM_WRITE_WATCH` bounds, DirectStorage IOMMU/denylist
  isolation, ZFS case-insensitive symlink confinement, RT DualSense `hidraw`
  validation, and Mode-2 black-box oracle path confinement.
- Provides `AtomicWinGdkAuditLatch` with absorbing fault semantics tested under
  Loom DPOR.

See `docs/security/m39-win-gdk-compat-audit.md` for findings `M39-1` through
`M39-9`.
