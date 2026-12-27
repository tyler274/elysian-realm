# M39 ElyOS Native Windows & DX12 Compatibility Stack vs Linux (Zen 5)

Measured on **AMD Ryzen 9 9950X3D 16-Core Processor** (`Linux 7.3.8 x86_64`, `cargo 1.100.1`, `--release --test-threads=1`) on `elysian-realm` commit `590ad66` for Wave 98 Track `98G` (`DAB-1722`, Milestone `M39.7`).

## 1. Wave 98 / Milestone `M39` Merged Track Matrix

| Track | Ticket | PR / Commit | Scope |
| --- | --- | --- | --- |
| `98A` | `DAB-1716` | `Elysia#206` (`3f93178e`) | 6 pure-safe `#![forbid(unsafe_code)]` kernel modules (Fast-VEH/dual-GS, write-watch placeholders, DirectStorage queue, DualSense report framing, D3DKMT pacing, IOCP) |
| `98B` | `DAB-1717` | `er#370` (`72483bd9`) | `crates/elysian-win-abi/` + `nix/modules/win-compat-runtime.nix` |
| `98C` | `DAB-1718` | `er#372` (`c0d947dc`) | `crates/elysian-dx12-runtime/` |
| `98D` | `DAB-1719` | `er#371` (`c6df2a9f`) | `crates/elysian-win-io-haptics/` |
| `98E` | `DAB-1720` | `er#374` (`2d3e5129`) | `crates/elysian-win-gdk-oracle/` + `scripts/run-win-gdk-oracle.py` |
| `98F` | `DAB-1721` | `er#375` (`590ad66f`) | `crates/elysian-win-gdk-audit/` + `docs/security/m39-win-gdk-compat-audit.md` + Mode-2 hardening (`M39-8`) |
| `98G` | `DAB-1722` | This PR | This report and Living Book Chapter 53 |

All six preceding `M39` tracks are merged and verified.

## 2. Independent Zen 5 `--release` M39 Crate Benchmarks (`3` runs each)

Clean release build time across all 5 `elysian-realm` `M39` crates: **`0.95 s`**.

| Crate | Target | Kind | Tests | Run 1 | Run 2 | Run 3 | 3-Run Median |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `elysian-win-abi` | `elysian_win_abi` | `lib` | `0/0` | `4.32 ms` | `3.59 ms` | `3.88 ms` | `3.88 ms` |
| `elysian-win-abi` | `win_abi_tests` | `test` | `4/4` | `9.05 ms` | `6.38 ms` | `9.47 ms` | `9.05 ms` |
| `elysian-dx12-runtime` | `elysian_dx12_runtime` | `lib` | `0/0` | `7.19 ms` | `5.39 ms` | `7.03 ms` | `7.03 ms` |
| `elysian-dx12-runtime` | `dx12_runtime_tests` | `test` | `5/5` | `15.74 ms` | `9.25 ms` | `11.37 ms` | `11.37 ms` |
| `elysian-win-io-haptics` | `elysian_win_io_haptics` | `lib` | `0/0` | `6.37 ms` | `5.16 ms` | `4.44 ms` | `5.16 ms` |
| `elysian-win-io-haptics` | `win_io_haptics_tests` | `test` | `4/4` | `8.15 ms` | `7.82 ms` | `6.99 ms` | `7.82 ms` |
| `elysian-win-gdk-oracle` | `elysian_win_gdk_oracle` | `lib` | `0/0` | `3.48 ms` | `4.94 ms` | `7.80 ms` | `4.94 ms` |
| `elysian-win-gdk-oracle` | `win_gdk_oracle_tests` | `test` | `4/4` | `6.28 ms` | `8.23 ms` | `8.93 ms` | `8.23 ms` |
| `elysian-win-gdk-audit` | `elysian_win_gdk_audit` | `lib` | `3/3` | `7.54 ms` | `9.60 ms` | `8.61 ms` | `8.61 ms` |

Summed median across all 5 executable suites: **`45.08 ms`** (`9.05 + 11.37 + 7.82 + 8.23 + 8.61 ms`, **`20/20` passed**, `0` failed, `0` ignored).

## 3. Upstream Linux Wine / Proton Baseline Availability Matrix

| Upstream Tool / Layer | Host Path Status | Comparison Status |
| --- | --- | --- |
| `wine` | Present (`/etc/profiles/per-user/luluco/bin/wine`) | Opt-in Mode-2 differential oracle pending live unmodified binary fixture (`[env-blocked]`) |
| `wine64` | Absent on `PATH` | **`[env-blocked]`** |
| `proton` | Absent on `PATH` | **`[env-blocked]`** |
| `dxvk-cache-tool` | Absent on `PATH` | **`[env-blocked]`** |
| `vkd3d-compiler` | Absent on `PATH` | **`[env-blocked]`** |

No upstream Wine/Proton runtime FPS or frame-time numbers are fabricated or extrapolated on this host.

## 4. Hardware-Blocked Silicon Gates

| Gate | Status | Reason |
| --- | --- | --- |
| Bare-metal RTX 4090 D3DKMT HDR10 / VRR scanout | **`[hardware-blocked: DAB-638]`** | Live bare-metal GPU scanout pacing requires dedicated display silicon. |
| NVMe-to-VRAM P2P DirectStorage IOMMU DMA | **`[hardware-blocked: DAB-638]`** | Requires bare-metal PCIe P2P fabric with IOMMU isolation excluding class `0x01` host disks. |
| Physical DualSense USB/Bluetooth haptics & CRC32 | **`[hardware-blocked: DAB-638]`** | Requires physical DualSense controller on `hidraw` / BT transport. |
| Opt-in Mode-2 unmodified Windows/GDK binaries | **`[env-blocked]`** | Confined runner exists (`98E`/`98F`); proprietary game payloads are never bundled in-repo. |

## 5. Security-Invariant Preservation Audit (`#4318`)

1. **Zero New `unsafe` & Zero GPL-3.0 Contamination**: All 5 `elysian-realm` `M39` crates and all 6 `Elysia` `98A` kernel modules compile cleanly with `#![forbid(unsafe_code)]`, zero external C dependencies, and zero GPL/LGPL/AGPL `Cargo.toml` licenses (`M39-9` in `docs/security/m39-win-gdk-compat-audit.md`). Repo `unsafe-ratchet.json` remains unchanged (`blk=497, fn=155, impl=4, ln=4176, nosaf=209`).
2. **Mode-2 Confinement Hardening (`M39-8` Fixed)**: `scripts/run-win-gdk-oracle.py` and `crates/elysian-win-gdk-oracle/src/mode2.rs` enforce case-insensitive denial of `/dev`, `/proc`, and `/sys` on resolved paths and reject `/./` and trailing `/.` segments in `is_confined_prefix`.
3. **Residual Kernel-Wiring Follow-Ons Documented**: Medium items `M39-1` (strict `RFLAGS` rejection on Fast-VEH restore), `M39-3` (placeholder aggregate byte cap and `USER_VA_LIMIT_48`), and `M39-5` (`O_NOFOLLOW` ASCII case-insensitive prefix confinement) plus low items `M39-2`, `M39-4`, `M39-6`, and `M39-7` remain transparently tracked in `docs/security/m39-win-gdk-compat-audit.md` before live kernel/daemon wiring.
4. **Honesty & Artifact Hygiene**: Absent upstream binaries (`wine64`, `proton`, `dxvk-cache-tool`, `vkd3d-compiler`) are labeled `[env-blocked]`, bare-metal RTX 4090 / DirectStorage / DualSense silicon tests are labeled `[hardware-blocked: DAB-638]`, and all documents contain zero secrets, zero drive serials, zero AI attribution, and zero em/en dashes.
