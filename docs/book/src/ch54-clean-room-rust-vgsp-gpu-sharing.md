# Chapter 54. Clean-Room Rust vGSP & VFIO-mdev GPU Sharing (`M40`)

Milestone `M40` (Wave 99) delivers a clean-room `MIT OR Apache-2.0` Rust GPU-sharing architecture (`vGSP` + `VFIO-mdev`) across `tyler274/Elysia` and `tyler274/elysian-realm`. Every crate is `#![forbid(unsafe_code)]`, introduces zero new `unsafe` lines, and carries zero GPL-2.0 code from `arthurrasmusson/open-iov` (`vgsp.ko`) or Linux `vfio`/`mdev`.

## 54.1 Merged `M40` Architecture

| Track | Ticket | Merged PR / SHA | Component |
| --- | --- | --- | --- |
| `99A` | `DAB-1830` | `Elysia#209` (`6075249b`) | `elysia-vgsp`: 24-byte LE `VGSP` v1 RPC framing (`payload_len <= 64 KiB`), strict default-deny allowlist (`0x0001..=0x000A`), disjoint per-tenant RM handle table, and bounded TSG fair scheduler. |
| `99B` | `DAB-1831` | `Elysia#210` (`6efc7e5d`) | `elysia-vgsp`: VRAM slice partitioning with full scrub-before-reuse, GMMU/BAR isolation, uniform `HandleNotFound` errors on cross-tenant lookups, and per-tenant TSG quota caps. |
| `99C` | `DAB-1832` | `Elysia#211` (`89d1e48c`) | `elysia-vfio-mdev`: `MdevBus` lifecycle with FLR-before-rebind, virtual PCIe/MSI-X config space, and M28.6 vGPU attach policy blocking `144d:a80a`, `144d:a80c`, PCI class `0x01`, `rpool`, and `/boot`. |
| `99D` | `DAB-1833` | `er#378` (`893c2e8c`) | `crates/elysian-vgsp-ctl/`, `nix/modules/elysian-vgsp.nix`, and `tests/test_vgsp_conformance.py`. |
| `99E` | `DAB-1834` | `er#380` (`15a27c46`) | `crates/elysian-vgsp-audit/`, `docs/security/m40-rust-vgsp-security-audit.md`, and `M40-8` Nix hardening. |
| `99F` | `DAB-1835` | This chapter | Zen 5 benchmark report (`docs/benchmarks/m40-vgsp-gpu-sharing.md`), `DAB-638` reconciliation, and Living Book Chapter 54. |

## 54.2 Zero GPL-2.0 / `open-iov` Provenance Firewall (`M40-9`)

Automated license and provenance scanning recorded in `docs/security/m40-rust-vgsp-security-audit.md` (`M40-9`) confirmed:

- **0** GPL, LGPL, or AGPL `Cargo.toml` dependencies across both `tyler274/Elysia` and `tyler274/elysian-realm`.
- **0** `open-iov`, `vgsp.ko`, or `MODULE_LICENSE("GPL"` code hits in `elysian-realm` (only a clean-room disclaimer comment in `Elysia`'s `crates/drivers/vfio-mdev/README.md`).
- **0** increase in `formal/unsafe-ratchet.json` (`blk=497, fn=155, impl=4, ln=4176, nosaf=209`).

## 54.3 Purple-Team Hardening Summary (`99E`)

Track `99E` resolved `M40-8` in-place (enforcing `isSafeAbsPath` on non-empty `cfg.backingMount`, case-insensitive protected prefix denial, and trailing `/.` rejection in `nix/modules/elysian-vgsp.nix`) and documented the follow-on tightenings ahead of live silicon enablement:

- **Medium**: `M40-1` (require `GMMU_PTE_PRESENT` whenever `GMMU_PTE_WRITABLE` is set in `elysia-vgsp`) and `M40-2` (display-class allowlist `0x03` / RTX 4090 audio `10de:22ba` in `elysia-vfio-mdev::check_vgpu_attach`).
- **Low**: `M40-3` (MSI-X `msg_addr` validation and 64-bit BAR pair tracking), `M40-4` (optionally hide `PendingScrub`/`Scrubbing` slices from guest queries), `M40-5` (`epoch == u64::MAX` fail-closed guard), and `M40-6` (`charge_runtime` running-only guard).

## 54.4 Zen 5 Benchmark Snapshot and `DAB-638` Gates

On **AMD Ryzen 9 9950X3D 16-Core Processor** (`Linux 7.3.8 x86_64`, `cargo 1.100.1`, `--release --test-threads=1`):

- Clean release build across `elysian-vgsp-ctl` and `elysian-vgsp-audit` completed in **`0.97 s`**.
- Summed 3-run median across both suites was **`22.32 ms`** (`12.88 ms` + `9.44 ms`, **`10/10` passed**, `0` failed, `0` ignored).
- Full benchmark tables and `#4318` 4-point audit live in `docs/benchmarks/m40-vgsp-gpu-sharing.md`.
- Physical RTX 4090 (`10de:2684` + `10de:22ba`) GSP-RM mailbox, GMMU TLB shootdown, VRAM scrub DMA, and PCIe FLR rollback remain honestly marked **`[hardware-blocked: DAB-638]`**.
