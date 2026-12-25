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
- **Bootloader**: [PhiLia093](https://github.com/tyler274/PhiLia093) *(Hi♪ Love Elf♥; opt-in Boot-on-ZFS derived from Edera Sprout, Apache-2.0; `usePhiLia093 = false` by default, legacy `useSprout` alias preserved)*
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

- ***The Design and Implementation of the Elysian Realm Operating System - As I've Written*** by Tyler Port: [`docs/book/src/SUMMARY.md`](docs/book/src/SUMMARY.md) (17 chapters, Foreword, Preface, Appendix A, Glossary, Citation Index, Colophon)
- **Companion arXiv-ready paper drafts (P1–P8)**: [`docs/papers/`](docs/papers/)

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
```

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
- **PhiLia093 opt-in gate**: `nix/modules/philia093.nix` defaults
  `elysian.boot.usePhiLia093` (and its legacy `elysian.boot.useSprout`,
  `cyrene.boot.usePhiLia093`, and `cyrene.boot.useSprout` aliases) to `false`.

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

## Migrated Nix Definitions

- `nix/modules/live-usb.nix`: hybrid UEFI LiveUSB module (`elysian.liveUsb` + `cyrene.liveUsb` alias)
- `nix/modules/philia093.nix`: portable PhiLia093 Boot-on-ZFS module (`elysian.boot.usePhiLia093` / `elysian.boot.philia093` + `cyrene.boot` and legacy `useSprout`/`sprout` aliases)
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

## License

MIT, see [LICENSE](LICENSE).
