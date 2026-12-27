# Chapter 53. Native Windows, DX12, and GDK Compatibility Stack (`M39`)

Milestone `M39` (Wave 98) adds a clean-room `MIT OR Apache-2.0` native Windows, DirectX 12, DirectStorage, DualSense haptics, and GDK compatibility stack spanning both `tyler274/Elysia` and `tyler274/elysian-realm`. Every crate in the stack is `#![forbid(unsafe_code)]`, introduces zero new `unsafe` lines, and carries zero GPL-3.0 or LGPL source code.

## 53.1 Merged `M39` Architecture

| Track | Ticket | Merged PR / SHA | Component |
| --- | --- | --- | --- |
| `98A` | `DAB-1716` | `Elysia#206` (`3f93178e`) | Six pure-safe kernel modules: Fast-VEH/dual-GS (`cpu/src/fast_veh.rs`), write-watch placeholders (`proc-vm/src/write_watch.rs`), DirectStorage queue (`dmabuf-nvme/src/directstorage.rs`), DualSense framing (`input/src/dualsense.rs`), D3DKMT pacing (`drm/src/d3dkmt_pacing.rs`), and IOCP (`ntsync/src/iocp.rs`). |
| `98B` | `DAB-1717` | `er#370` (`72483bd9`) | `crates/elysian-win-abi/` pure-safe Windows/GDK capability probe and `nix/modules/win-compat-runtime.nix`. |
| `98C` | `DAB-1718` | `er#372` (`c0d947dc`) | `crates/elysian-dx12-runtime/` DX12 runtime descriptor, command queue, and translation contract. |
| `98D` | `DAB-1719` | `er#371` (`c6df2a9f`) | `crates/elysian-win-io-haptics/` clean-room DirectStorage, audio, and haptics crate. |
| `98E` | `DAB-1720` | `er#374` (`2d3e5129`) | `crates/elysian-win-gdk-oracle/` Mode-1 synthetic oracle, Mode-2 confined runner, and `scripts/run-win-gdk-oracle.py`. |
| `98F` | `DAB-1721` | `er#375` (`590ad66f`) | `crates/elysian-win-gdk-audit/` Purple-Team audit crate, `docs/security/m39-win-gdk-compat-audit.md`, and Mode-2 hardening (`M39-8`). |
| `98G` | `DAB-1722` | This chapter | Zen 5 benchmark report (`docs/benchmarks/m39-elyos-win-dx12-vs-linux.md`) and Living Book Chapter 53. |

## 53.2 Zero GPL-3.0 Contamination and License Firewall

Automated license scanning recorded in `M39-9` (`docs/security/m39-win-gdk-compat-audit.md`) verified:

- **0** GPL, LGPL, or AGPL `Cargo.toml` dependencies across both `tyler274/Elysia` and `tyler274/elysian-realm`.
- **0** GPL source code hits inside `tyler274/Elysia`.
- Only a single documentation comment in `scripts/run-win-gdk-oracle.py` noting the opt-in external binary oracle boundary, with zero bundled binaries or proprietary assets.
- Zero increase in `formal/unsafe-ratchet.json` (`blk=497, fn=155, impl=4, ln=4176, nosaf=209`).

## 53.3 Purple-Team Hardening Summary (`98F`)

Track `98F` closed `M39-8` in-place (enforcing case-insensitive denial of `/dev`, `/proc`, and `/sys` on resolved Mode-2 paths and rejecting `/./` and trailing `/.` segments in `is_confined_prefix`) and catalogued the live-wiring follow-ons:

- **Medium**: `M39-1` (fail-closed privileged `RFLAGS` check on Fast-VEH restore), `M39-3` (aggregate placeholder byte cap and `USER_VA_LIMIT_48`), and `M39-5` (`O_NOFOLLOW` ASCII case-insensitive prefix confinement).
- **Low**: `M39-2` (`fs_base != gs_base` check and `LFENCE` after `SWAPGS`), `M39-4` (IOMMU-isolated P2P domain token excluding class `0x01`), `M39-6` (48-byte DualSense output length and BT CRC32), and `M39-7` (monotonic `acquire_point` validation).

## 53.4 Zen 5 Benchmark Snapshot and Hardware Gates

On **AMD Ryzen 9 9950X3D 16-Core Processor** (`Linux 7.3.8 x86_64`, `cargo 1.100.1`, `--release --test-threads=1`):

- Clean release build across all 5 `elysian-realm` `M39` crates completed in **`0.95 s`**.
- Summed 3-run median across all 5 executable test suites was **`45.08 ms`** (**`20/20` passed**, `0` failed, `0` ignored).
- Full per-crate tables and upstream Wine/Proton host availability (`wine` present; `wine64`, `proton`, `dxvk-cache-tool`, and `vkd3d-compiler` `[env-blocked]`) live in `docs/benchmarks/m39-elyos-win-dx12-vs-linux.md`.
- Bare-metal RTX 4090 HDR10/VRR scanout, NVMe-to-VRAM P2P DirectStorage IOMMU DMA, and physical DualSense USB/Bluetooth haptics remain honestly marked **`[hardware-blocked: DAB-638]`**.
