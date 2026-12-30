# elysian-l1-dogfood

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` crate for
Milestone `M45.1` (`DAB-1844`, Wave 101 Track `101C`):

- Zero runtime dependencies and zero C dependencies.
- Clean-room `MIT OR Apache-2.0`.
- Enforces the autonomous pure-Elysia L1/L2 dogfooding loop state machine
  (`Boot -> Telemetry -> NativeBuild -> UxAssert -> Rollback`, requiring
  deterministic ZFS CoW rollback between trials).
- Models Wayland desktop UX invariants (clipboard, DnD, XDG Desktop Portal
  file picker/ScreenCast, IME, HiDPI, HDR10/VRR pacing).
- Enforces shadow workflow authority boundaries (Linear, GitHub, and C `git`
  remain authoritative for Antigravity, Zed, IronTomb, and ElyGit shadow checks).
- Maps failures deterministically to `M41`-`M44` regression triage buckets.
- Provides `AtomicDogfoodLatch` with absorbing fault semantics tested under
  Loom DPOR.

See `tests/l1-devex-ux-baseline.json` for the non-regressing baseline (live L1
execution remains pending `DAB-1829` cutover on Cyrene; silicon checks remain
`[hardware-blocked: DAB-638]`).
