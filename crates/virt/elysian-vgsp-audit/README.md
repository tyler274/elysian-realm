# elysian-vgsp-audit

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` Purple-Team
security audit crate for Milestone M40 (`DAB-1834`, `DAB-1213`), covering
merged Tracks `99A` (`Elysia#209`, `6075249b`), `99B` (`Elysia#210`, `6efc7e5d`),
`99C` (`Elysia#211`, `89d1e48c`), and `99D` (`er#378`, `893c2e8c`).

## Scope

- Zero runtime dependencies and zero C dependencies.
- Clean-room `MIT OR Apache-2.0`; zero GPL-2.0 code from `open-iov` or Linux
  `vfio`/`mdev`.
- Audits GSP-RM RPC framing (trailing bytes, oversize payloads, flag validity,
  default-deny privileged opcodes `0x1000..=0x5FFF`).
- Audits cross-tenant handle isolation (`HandleNotFound` uniformity), VRAM
  `4G`/`8G`/`12G` disjointness and mandatory zero-on-teardown scrub before reuse,
  GMMU `WRITABLE`-without-`PRESENT` rejection, BAR0/BAR1 confinement,
  `vfio-mdev` exclusive bind / FLR-before-rebind / display-class + M28.6
  denylist (`144d:a80a`, `144d:a80c`, class `0x01`, `rpool`, `/boot`), TSG
  `charge_runtime` state guard, and zero GPL-2.0 provenance.
- Provides `AtomicVgspAuditLatch` with absorbing fault semantics tested under
  Loom DPOR.

See `docs/security/m40-rust-vgsp-security-audit.md` for findings `M40-1`
through `M40-9`.
