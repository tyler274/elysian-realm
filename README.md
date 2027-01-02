<div align="center">

<img src="assets/elysian-realm-emblem.png" alt="Elysian-Realm - Hi♪ Love Elf♥ emblem" width="240" />

# Elysian-Realm

**Hi♪ Love Elf♥: Sovereign OS Stack CLI, Oracles, LiveUSB & Workstation Profiles**

[![Language](https://img.shields.io/badge/Rust-forbid(unsafe__code)-f4a6c6?style=for-the-badge&labelColor=2e1e48)](src/lib.rs)
[![Book](https://img.shields.io/badge/Book-As%20I've%20Written-c98cff?style=for-the-badge&labelColor=2e1e48)](docs/book/src/SUMMARY.md)
[![License](https://img.shields.io/badge/license-MIT-f5d69b?style=for-the-badge&labelColor=2e1e48)](LICENSE)

<sub>**Elysian Systems Stack:** **Elysian-Realm** (Hi♪ Love Elf♥) · [PhiLia093](https://github.com/tyler274/PhiLia093) (Hi♪ Love Elf♥) · [Elysia](https://github.com/tyler274/Elysia) (Miss Pink Elf♪) · [ElyLD](https://github.com/tyler274/ElyLD) (Miss Pink Elf♪) · [ElyMalloc](https://github.com/tyler274/ElyMalloc) (Hi♪ Love Elf♥)</sub>

</div>

**Elysian-Realm** (short name: **ElyOS**, the **Elysian-Realm Operating System**
stack) is the declarative OS stack CLI, LiveUSB builder, ZFS storage
provisioner, installer, verification oracle hub, and reference workstation
profile repository for the Elysian operating system stack. GitHub is canonical;
see [`docs/MIRRORS.md`](docs/MIRRORS.md) and [`mirrors.toml`](mirrors.toml) for
multi-forge mirroring. The emblem faithfully
depicts Elysia's **Hi♪ Love Elf♥** motif with an open starlight book (original
fan-inspired artwork, not official HoYoverse assets).

The `elysian-realm` crate enforces `#![forbid(unsafe_code)]` and keeps its
dependency footprint minimal (`clap` for CLI parsing, `ratatui` + `crossterm`
for the interactive LiveUSB installer TUI).

## Stack Components

- **Kernel**: [Elysia](https://github.com/tyler274/Elysia) *(Miss Pink Elf♪; standalone Rust kernel repository)*
- **Bootloader**: [PhiLia093](https://github.com/tyler274/PhiLia093) *(Hi♪ Love Elf♥; default Boot-on-ZFS bootloader in `elysian-realm`, derived from Edera Sprout, Apache-2.0; `elysian.boot.usePhiLia093 = true` by default, opt out to Lanzaboote with `false`, legacy `useSprout` alias preserved)*
- **Allocator**: [ElyMalloc](https://github.com/tyler274/ElyMalloc) *(Hi♪ Love Elf♥; standalone repo)*
- **Linker**: [ElyLD](https://github.com/tyler274/ElyLD) *(Miss Pink Elf♪; standalone repo)*
- **OS Stack & Tooling**: `elysian-realm` (this repository)

## Reference Workstation Hardware Matrix

| Profile | Role | Hardware Summary |
| --- | --- | --- |
| **`cyrene`** (`nix/profiles/workstations/cyrene/`) | Model AMD Zen 5 Desktop Workstation | AMD Ryzen 9 9950X3D, X870E, RTX 5090, Realtek RTL8126 5GbE, dual-NVMe ZFS mirror |
| **`thinkpad-p16-gen2`** (`nix/profiles/workstations/thinkpad-p16-gen2/`) | Model Intel + Pro NVIDIA Mobile Workstation | Lenovo ThinkPad P16 Gen 2 (`21FA002TUS`): i7-13700HX (8P+8E, 24T), Intel UHD + RTX 2000 Ada Laptop 8GB, 32GB DDR5-5600, dual M.2 PCIe 4.0×4 NVMe Opal2, 16" WQXGA 165Hz, AX211, 2× TB4, SD Express 7.0, ALC3306, 94Wh |
| **`surface-arm64`** (`nix/profiles/workstations/surface-arm64/`) | Model Qualcomm ARM64 Tablet | Microsoft Surface Pro 11th Edition (`x1e80100-microsoft-denali-oled`): Snapdragon X Elite 12-core `X1E80100` (Oryon 3×4, ARMv8.7/EL2), Adreno X1-85, FastConnect 7800 (`ath12k`), `pmic-glink` USB4/PD, `wcd9385`, SAM, `samsung,atna30dw01` OLED |

## Companion Book & Papers

- ***The Design and Implementation of the Elysian Realm Operating System - As I've Written*** by Tyler Port: [`docs/book/src/SUMMARY.md`](docs/book/src/SUMMARY.md) (`72` chapter files across `ch01`-`ch71` on `main`, including `ch14-hardware-matrix.md` and `ch14-virtualization.md`, plus the [Verified Zen 5 Benchmarks Compendium (Waves 68-73)](docs/book/src/benchmarks-w68-73.md); Foreword, Preface, Appendices, Glossary, Citation Index, Colophon)
- **Turnkey nested-virt developer environment (`M45`)**: [`docs/guides/nested-dev-environment.md`](docs/guides/nested-dev-environment.md) and [Chapter 55](docs/book/src/ch55-turnkey-nested-dev-environment.md)
- **Pure-Rust VMM parity, control plane, and audit (`M46`)**: [Chapter 56](docs/book/src/ch56-pure-rust-vmm-parity-and-audit.md), [`docs/security/m46-vmm-parity-audit.md`](docs/security/m46-vmm-parity-audit.md), and [`docs/benchmarks/m46-vmm-parity-zen5.md`](docs/benchmarks/m46-vmm-parity-zen5.md)
- **Typed `elynix` frontends, Zed LSP, and security/eval audit (`M48`)**: [`docs/security/m48-typed-elynix-security-audit.md`](docs/security/m48-typed-elynix-security-audit.md), [`docs/benchmarks/m48-typed-elynix-eval.md`](docs/benchmarks/m48-typed-elynix-eval.md), and [Chapter 57](docs/book/src/ch57-typed-elynix-frontends-and-lsp.md)
- **Pure-Rust systemd stack, ABI facades, audit, and Zen 5 benchmarks (`M47`)**: [`docs/security/m47-pure-rust-systemd-audit.md`](docs/security/m47-pure-rust-systemd-audit.md), [`docs/benchmarks/m47-rust-systemd-vs-c-systemd.md`](docs/benchmarks/m47-rust-systemd-vs-c-systemd.md), and [Chapter 58](docs/book/src/ch58-pure-rust-systemd-stack.md)
- **Zero-`libc` direct syscalls, M49 ABI parity, cross-OS corpus oracle, audit, and Zen 5 benchmarks (`M49`)**: [`docs/security/m49-abi-sys-corpus-audit.md`](docs/security/m49-abi-sys-corpus-audit.md), [`docs/benchmarks/m49-direct-syscall-and-abi-bench.md`](docs/benchmarks/m49-direct-syscall-and-abi-bench.md), and [Chapter 59](docs/book/src/ch59-zero-libc-direct-syscalls-and-cross-os-oracles.md)
- **Rattle, AnTT, formal machine models, audit, and Zen 5 benchmarks (`M50`)**: [`docs/security/m50-rattle-antt-machine-models-audit.md`](docs/security/m50-rattle-antt-machine-models-audit.md), [`docs/benchmarks/m50-rattle-antt-vs-rustc-lean.md`](docs/benchmarks/m50-rattle-antt-vs-rustc-lean.md), and [Chapter 60](docs/book/src/ch60-rattle-antt-and-formal-machine-models.md)
- **RISC-V 64 parity, formal machine model, confined `simpipe` oracle, audit, and Zen 5 benchmarks (`M51`)**: [`docs/security/m51-riscv64-and-simpipe-oracle-audit.md`](docs/security/m51-riscv64-and-simpipe-oracle-audit.md), [`docs/benchmarks/m51-riscv64-simpipe-and-qemu.md`](docs/benchmarks/m51-riscv64-simpipe-and-qemu.md), and [Chapter 61](docs/book/src/ch61-riscv64-parity-and-simpipe-oracle.md)
- **L1 dev-environment optimization, self-update, rollback, and live QEMU/KVM benchmarks (`M52`)**: [`docs/benchmarks/m52-l1-dev-env-optimization.md`](docs/benchmarks/m52-l1-dev-env-optimization.md) and [Chapter 62](docs/book/src/ch62-l1-dev-env-optimization.md)
- **Companion arXiv-ready paper drafts (P1-P8)**: [`docs/papers/`](docs/papers/)

## CLI Overview

```sh
# Print stack components and built-in hardware profiles
elysian-realm info

# Hybrid UEFI LiveUSB (dry-run by default; --elysia-efi)
elysian-realm live-usb plan [--elysia-efi PATH] [--json]
elysian-realm live-usb build [--elysia-efi PATH] [--apply]
elysian-realm live-usb flash --iso PATH --target /dev/sdX [--apply --yes-erase-target]
elysian-realm live-usb verify --iso PATH [--sha256 HEX]

# Declarative ZFS & multi-pool storage provisioner (pure Rust, dry-run default)
elysian-realm provision profiles
elysian-realm provision plan --profile cyrene [--json]
elysian-realm provision validate --spec spec.json
elysian-realm provision apply --spec spec.json [--apply --yes-erase-disks]

# Plan-first OS installation workflow (dry-run default; --enable-philia093 aliases --enable-sprout)
elysian-realm install plan --profile cyrene [--flake REF] [--enable-philia093] [--json]
elysian-realm install apply --profile cyrene [--apply --yes-erase-disks]
elysian-realm install tui [--profile cyrene] [--topology TOPO] [--with-bpool] [--enable-philia093]

# Rootless Elysia OCI containers, ZFS DatasetLeases, and GPU/P2P inspection
elysian-realm ctr list [--json]
elysian-realm ctr inspect --id ID [--json]
elysian-realm ctr validate --spec spec.json [--json]
elysian-realm ctr tui      # (also available via `elysian-ctr tui`)

# CPU topology, EPP, AMD 3D V-Cache, and ElevationBroker-gated scheduling plans
elysian-realm cpu status [--json]
elysian-realm cpu epp [--json]
elysian-realm cpu x3d-mode [--mode cache|frequency|auto] [--dry-run] [--json]
elysian-realm cpu profile --name NAME [--cpus LIST] [--epp MODE] [--dry-run] [--json]
elysian-realm cpu set-epp --value MODE [--cpus LIST] [--dry-run] [--json]

# OS stack oracles
elysian-realm oracle list
elysian-realm oracle run <live-usb|cyrene-hw|zts|abi|assurance-gate> [-- ...]

# Pure-Rust workspace verification CLI (31 commands; see crates/xtask/README.md)
cargo run --offline -p xtask -- check
cargo run --offline -p xtask -- <check-subcrate-readmes|check-flake-no-leaks|check-repo-ownership|check-zero-c-deps|verify-ledger|verify-ecosystem-matrix|verify-redeploy-playbook|audit-zero-c-elf|cuda-conformance-gate|run-zluda-differential-oracle|run-degraded-soak|compare-4fs-zen5|audit-corelibs-symbols|audit-compression-symbols|simpipe-diff-verify|pipewire-abi-oracle|sass-diff-oracle|run-dual-elysia-chaos|bench-4fs-zen5|audit-openssl-symbols|profile-l1-runtime|smoke-l1-elysia-root|verify-l1-dogfood|run-win-gdk-oracle|run-m59-dogfood-corpus|check-semver|cuda-ecosystem-ratchet|elygit-tap-ratchet|proofs verify|hooks install>
```

## Formal Verification & Live Nested-L1 Baseline

All standalone Verus proofs across the 5-repo stack have been colocated under
`crates/<domain>/<crate>/proofs/verus/` (`0` detached `formal/verus/*.rs`
files remain; tombstone [`formal/verus/README.md`](formal/verus/README.md)).
`xtask` burn-down reduced non-test scripts in `scripts/` from **`45` to `24`**
(`19` `.py` + `4` `.sh` + `stale-brand-allowlist.txt`). Current measured
ratchet counts (non-compile scripts on `main`/`master`):

| Repository | Verus `proof fn` | Kani | Loom | Miri | Escapes / `kani::assume` | `#![forbid(unsafe_code)]` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Elysia@2a152e42` | `1,610` (floor `1,603`) | `1,444` (floor `1,379`) | `246` (floor `239`) | `2,227` + `24` doctests | `0` locked | `140/148` (`94.5%`), `78.2%` LOC |
| `elysian-realm@390e9c70` | `1,495` (floor `456`) | `1,095` (floor `490`) | `303` (floor `106`) | `PendingLive` | `0` / `0` | `204` manifest fragments |

Live **`Elysia@c9434aba`** metrics inside a **virtualized / nested L1 QEMU/KVM
guest** (not bare-metal Cyrene): **`c_getpid=60.9 ns`** (`-99.2%` vs
`7,489.5 ns` at `1fa93d6b`; `125.4x` vs fast-path baseline),
**`c_raw_getpid=76.3 ns`** (`100.1x` vs fast-path baseline),
**`c_stat_proc_self_stat=19,106.1 ns`** (`-50.2%` / `2.01x` vs `38,370.8 ns` at
`1fa93d6b`), and `openat2("/run/../run/resolvconf")` **`OK`**. Prior
`Elysia@5edbf152` checks: boot **`16.079s`** (`-42.7%` vs `28.056s`), `ip
addr/link lo`, `eth0` link/addr/route, `/proc/1/stat` `52` fields, `openat2`
`4/4 PASS`. Completed on `Elysia@fb957b24`: **`fs-xfs` decomposition
(`DAB-3707`, all `11/11` PRs merged)**: `#395`, `#403`, `#420`, `#421`,
`#425`, `#426`, `#427`, `#430`, `#429`, `#399`, `#401`, plus the `#424`
(`21cfb330`) `x86_64` syscall fast-path extension (`getpgrp`, `getpgid(0)`,
`getsid(0)`, `sched_getscheduler(0)`). See
[`docs/guides/nested-dev-environment.md`](docs/guides/nested-dev-environment.md)
and [`docs/verification/proof-totals-guide.md`](docs/verification/proof-totals-guide.md).

## Safety Invariants

- **Dry-run by default**: `live-usb build`, `live-usb flash`, `provision apply`,
  and `install apply` print their plan and execute nothing unless `--apply` is
  passed.
- **Destructive erase guards**: flashing requires `--apply --yes-erase-target`
  and refuses mounted/system targets or non-block targets unless
  `--allow-image-file` is set explicitly.
- **No inline secrets**: storage specs containing inline secret fields
  (`passphrase`, `password`, `key`, `raw_key`, `key_material`, `key_bytes`,
  `key_hex`, `key_b64`, `secret`, `luks_passphrase`) or key material in CLI
  arguments are refused fail-closed.
- **Deadlock-free swap**: ZVOL swap is refused by default; profiles default to
  Tier-0 `zswap` (`zstd`/`zsmalloc`) + Tier-1 encrypted raw/RAID1 swap.
- **PhiLia093 default bootloader (opt-out to Lanzaboote)**: `nix/modules/philia093.nix` defaults
  `elysian.boot.usePhiLia093` (and its legacy `elysian.boot.useSprout`,
  `cyrene.boot.usePhiLia093`, and `cyrene.boot.useSprout` aliases) to `true` in
  `elysian-realm`; set `elysian.boot.usePhiLia093 = false` to opt out to
  Lanzaboote. Cyrene's separate `nixos` host configuration retains its own
  bare-metal Stage 1 preflight guard (`usePhiLia093Default = false`).

## Examples

Bootable NixOS example configurations live under [`nix/examples/`](nix/examples/README.md) and are exported from `nixosConfigurations`:

- **`example-full-stack-desktop`**: `PhiLia093` (Secure Boot with VM-only test keys), dual-boot `Elysia` x86_64 EFI kernel menu entry, system-wide `ElyMalloc` allocator, `elysia-elyld-probe` (`ElyLD`), OpenZFS `rpool` with `elysian.zfs.rebuildSnapshots`, and branded KDE Plasma 6 Wayland with SDDM (`elysian` user).
- **`elysian-live-usb`**: hybrid UEFI LiveUSB rescue/install ISO with `ElyMalloc`, `elysia-elyld-probe`, and the `Elysia` EFI demo binary staged at `/EFI/elysia/elysia-demo.efi`.

```sh
nix eval .#nixosConfigurations.example-full-stack-desktop.config.system.build.toplevel.drvPath
nix eval .#nixosConfigurations.elysian-live-usb.config.system.build.toplevel.drvPath
nix run .#elysian-examples-full-stack-e2e -- --results /tmp/w49a-results
```

## Self-Hosting Toolchain

- **`overlays.elyosToolchain`** (`nix/overlays/elyos-toolchain.nix`): composes `ElyLD`, `ElyMalloc` (`replaceMimalloc`), and `elyosToolchainPackages`, exposing `pkgs.selfhostCore` (core compiler/build closure linked with `ElyLD`) and opt-in `legacyPackages.x86_64-linux.pkgsElyOSWorld` / `exampleDesktopElyOSWorld`.
- **`elyos-link-audit`** (`nix/packages/elyos-link-audit/`): audits ELF `.comment` sections to verify `ElyLD` link provenance and enforce shrink-only non-`ElyLD` caps and derivation freshness against committed reports.
- **`selfhost-gap-oracle`** (`nix/packages/selfhost-gap-oracle/`): runs the 9-step self-hosting ladder inside an `Elysia` guest booted on `elysia-zfs` (`root=zfs:<dataset>`), parses serial output into `selfhost-ladder.json`, and enforces a monotonic pass-count ratchet.
- **`selfhost-fixpoint`** (`nix/packages/selfhost-fixpoint/`): compares stage1 (host-built), stage2 (built offline inside `Elysia`), and stage3 `selfhostCore` digests (with optional `diffoscope` JSON reports). Reports an honest `xfail` naming the blocking ladder step until `nix_build_sandboxed` passes.
- Companion chapter: [`docs/book/src/ch25-elyos-toolchain-and-selfhosting.md`](docs/book/src/ch25-elyos-toolchain-and-selfhosting.md).

### Recent Wave 53-74 Status & Measured Benchmarks

**Merged on `main` (Waves 53-74; all 39 `elysian-realm` PRs landed):**

- Pure-safe `elysian-bench-suite` regression ratchet (`#205`, `DAB-1037`), M18 E2E deploy oracle (`#204`, `DAB-1061`), live `vulkan-hw` CI (`#203`, `DAB-1133`), PyTorch/Triton/ONNX/first-party GPU conformance (`#194`, `#196`, `#197`, `#201`), `elygit` TAP 13/14 harness (`#200`, `DAB-1054`), declarative `zed-elyos` (`#199`, `DAB-1060`), and Whispersync book reader/renderer (`#193`, `#198`).
- **Self-hosting & ElyLD coverage (`#208`, `DAB-1151`):** Live Cyrene KVM ladder **`0/9 -> 1/9`** (`cc_hello` passing, zero `syscall nr=275`); `selfhost-core` ElyLD coverage **`86.991% -> 87.876%`** (`non_elyld`: `131 -> 125`).
- **CUDA-over-Vulkan 3-ICD perf & ER-1/ER-2 hardening (`#206`, `DAB-1150`):** AMD RADV `gemm_512` `6.437 ms -> 2.108 ms` (**`3.05x`**, `hw_gpu_cross_vendor`), `gemm_512` A/B **`2.78x`**; Mesa Lavapipe `gemm_256` A/B `3.974 ms -> 1.668 ms` (**`2.38x`**); `desc_update_skips` **`58/64` (`90.6%`)** on RTX 4090 and AMD RADV; growable descriptor pools + overflow-free GEMM tile math + fail-closed `VUID-00340`/`VUID-00341` buffer-range checks.
- **Purple-Team `PT-4` parser hardening (`#207`, `DAB-1163`):** Delimiter/sanitizer ordering (`CWE-180`), protocol v2/SSH injection checks (`CWE-93`/`CWE-88`), route base smuggling, submodule/bundle checks, and `elygit` index/symref/symlink bounds.
- **`[M22]` ZFS agent sandboxes & runtime tooling (`#209`-`#213`, `#229`, `#235`, `#239`):** `elysian-oci-oracle` (`#209`), `elysian-agent-sandbox` (`#210`), `elysian-token-broker` (`#211`), `elysian-fields` sandbox profiles (`#212`), read-only dogfood harness (`#213`), libc oracle (`#229`), `elysian-cri-runtime` (`#235`), and `elysian-companion-oracle` (`#239`).
- **Book, proof ratchet, CI routing, and default bootloader (`#226`, `#228`, `#232`, `#238`, `#241`, `#243`, `#244`):** Ecosystem matrix (`#226`), proof-narration coverage (`#228`), 16-stage redeploy playbook (`#232`), proof-ratchet CLI (`#238`), Chapter 31 + Zen 5 benchmarks + proof-URI checks (`#241`), `ubuntu-latest` non-KVM CI routing (`#243`), and `PhiLia093` default bootloader (`#244`, `DAB-1337`).

## Migrated Nix Definitions

- `nix/modules/live-usb.nix`: hybrid UEFI LiveUSB module (`elysian.liveUsb` + `cyrene.liveUsb` alias, opt-in `elysian.liveUsb.nestedDevEnv` install profile)
- `nix/modules/elysian-dev-env.nix` and `nix/modules/elysian-subhost-vm.nix`: turnkey nested-virt dev environment modules (`M45.2`; quickstart in [`docs/guides/nested-dev-environment.md`](docs/guides/nested-dev-environment.md))
- `nix/modules/philia093.nix`: portable PhiLia093 Boot-on-ZFS module (default enabled in `elysian-realm`; `elysian.boot.usePhiLia093` / `elysian.boot.philia093` + `cyrene.boot` and legacy `useSprout`/`sprout` aliases)
- `nix/examples/example-full-stack-desktop.nix`: full-stack bootable NixOS desktop example (`PhiLia093` + `Elysia` + `ElyMalloc` + `ElyLD` + ZFS/KDE)
- `nix/packages/examples-full-stack-e2e/`: automated QEMU/OVMF Secure Boot + `swtpm` + KVM boot E2E runner
- `nix/packages/live-usb-oracle/`: QEMU + OVMF Live-USB and installer oracle
- `nix/packages/zfs-provision/`: reference Python ZFS provisioner & unit tests
- `nix/packages/sandbox/`: Firecracker/QEMU/ZTS/hardware oracle tooling
- `nix/tests/cyrene-philia093-eval.nix`: PhiLia093 NixOS evaluation & OVMF tests

## Development

```sh
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo publish --dry-run
```

## Showcase Demo (`DAB-1214`)

![Elysian Realm end-to-end boot-to-desktop showcase poster](assets/demos/elysian-desktop-showcase-poster.png)

Real, unmocked QEMU/KVM end-to-end boot-to-desktop capture (`1280x800`, `99.917s`, `399` frames / `144` unique / `152` transitions, with `ich9-intel-hda` guest audio: `44.1 kHz` stereo, `21.664s` active capture, `-20.52 dBFS` RMS, `51/87` active windows; manifest at [`assets/demos/elysian-desktop-showcase-manifest.json`](assets/demos/elysian-desktop-showcase-manifest.json)):

- **Scene 1 (Boot to Desktop):** `PhiLia093` UEFI Secure Boot -> OpenZFS `rpool` -> SDDM -> KDE Plasma 6 Wayland.
- **Scene 2 (Video Playback):** `mpv 0.42.0` playing video inside the desktop.
- **Scene 3 (Music Playback):** KDE Elisa `26.12.0` with captured non-silent guest audio.
- **Scene 4 (Live Dev Loop):** `zed-editor 1.27.0` + Konsole edit + `cargo test --offline` pass.
- **Recorded media assets (published outside git):**
  - `elysian-desktop-showcase.mp4` (`1,628,859` B, H.264/AAC, SHA-256 `13260196e5e3c24dd83f8d8aae312c9b20b54263963494850c4f4804b009af2c`)
  - `elysian-desktop-showcase.webm` (`1,886,400` B, VP9/Opus, SHA-256 `c249650a8e4e42c3f9da596eba60a4e6b314ae0f73de4e2bde44796738294a7c`)
- **Planned 5-scene Boot-to-YouTube & animated WebP embedding (`DAB-3764`, Pending live capture):** Wave 56 adds a 5-scene showcase (`PhiLia093` menu with artwork -> ZFS `Elysia` -> `elysian-greeter` Vulkan -> `elysian-kwin` + PipeWire + XDG portals -> Firefox YouTube playback), a 24-bit `libwebp` animated WebP preview targeting `< 8 MiB` for inline README rendering, optional GitHub `user-attachments` `<video>` MP4 embeds alongside H.264/AAC `.mp4` and VP9/Opus `.webm` release assets, and a structured readiness-gap JSON report. See [Chapter 32](docs/book/src/ch32-zero-touch-redeploy-and-desktop-showcase.md).

## Stack Releases & Roadmap (`M1`-`M68`)

See [`ROADMAP.md`](ROADMAP.md) for the full milestone roadmap, tracking issues
(including all companion repositories on [GitHub Project V2 #1](https://github.com/users/tyler274/projects/1)),
and standing engineering standards.

| Repository | Published Release | Next / Active |
| --- | --- | --- |
| [`elysian-realm`](https://github.com/tyler274/elysian-realm) | `v0.1.0-alpha.2` | Active `main` (`xtask` `31` commands, `24` non-test scripts, `204` colocated proof manifests) |
| [`Elysia`](https://github.com/tyler274/Elysia) | `v0.1.0-alpha.4` | Active `master` (XFS v5 `11/11` slices merged, `125.4x` syscall fast path) |
| [`PhiLia093`](https://github.com/tyler274/PhiLia093) | `v0.1.0-alpha.5` | `v1.0.0` release bump in progress |
| [`ElyLD`](https://github.com/tyler274/ElyLD) | `v1.2.0` | `v1.3.0` releasing via [ElyLD#57](https://github.com/tyler274/ElyLD/pull/57) |
| [`ElyMalloc`](https://github.com/tyler274/ElyMalloc) | `v3.8.5` | Published |

*(Companion repos: [`nixos`](https://github.com/tyler274/nixos), [`agent-skills`](https://github.com/tyler274/agent-skills), and [`irontomb`](https://github.com/tyler274/irontomb).)*

### 4-Filesystem Matrix (`Elysia`)

| Filesystem | License | Status |
| --- | --- | --- |
| `elysia-zfs` | `MIT OR Apache-2.0` | Primary RW root/data filesystem |
| `fs-xfs` | `MIT OR Apache-2.0` | Complete (`11/11` decomposition slices merged plus torture/composition suites) |
| `fs-f2fs` | `MIT OR Apache-2.0` | Staged in `crates/fs/fs-f2fs` |
| `fs-bcachefs` | `MIT OR Apache-2.0` (clean-room; `bcachefs-tools` standalone `GPL-2.0-only`) | Staged in `crates/fs/fs-bcachefs` |

### Active & Upcoming Milestones (`M54`-`M68`)

- **`M54` / `M55`**: Pure-Rust PipeWire and Systemd live integration
- **`M56`**: Rattle / `simpipe` end-to-end machine model verification
- **`M57`**: ThinkPad P16 Gen 2 and Surface Pro 11 LiveUSB bring-up
- **`M65` / `M66`**: Pure-Rust SDDM greeter and Vulkan KWin Wayland compositor
- **`M67` / `M68`**: Pure-Rust C-library drop-ins, upstream C-ABI conformance, L1+ dogfooding, and Firefox golden oracle

## License

MIT, see [LICENSE](LICENSE).
