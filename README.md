# elysian-realm

**Elysian-Realm** is the declarative OS stack CLI, LiveUSB builder, ZFS storage
provisioner, installer, and NixOS/Elysia tooling extracted from the Curie
project family.

The `elysian-realm` crate enforces `#![forbid(unsafe_code)]` and keeps its
dependency footprint minimal (`clap` for CLI parsing, `ratatui` + `crossterm`
for the interactive LiveUSB installer TUI).

## Stack Components

- **Kernel**: [Elysia](https://github.com/tyler274/moss-kernel)
- **Bootloader**: [PhiLia093](https://github.com/tyler274/sprout) (opt-in Boot-on-ZFS; derived from Edera Sprout, Apache-2.0; `useSprout = false` by default)
- **Allocator**: [ElyMalloc](https://github.com/tyler274/ElyMalloc)
- **Linker**: [ElyLD](https://github.com/tyler274/ElyLD)
- **OS Stack & Tooling**: `elysian-realm` (this repository)

## CLI Overview

```sh
# Print stack components and built-in hardware profiles
elysian-realm info

# Hybrid UEFI LiveUSB (dry-run by default; --moss-efi remains accepted as an alias)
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
elysian-realm install plan --profile cyrene [--flake REF] [--enable-sprout] [--json]
elysian-realm install apply --profile cyrene [--apply --yes-erase-disks]
elysian-realm install tui [--profile cyrene] [--topology TOPO] [--with-bpool] [--enable-sprout]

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
- **PhiLia093 opt-in gate**: `nix/modules/sprout.nix` defaults
  `elysian.boot.useSprout` (and its `cyrene.boot.useSprout` alias) to `false`.

## Migrated Nix Definitions

- `nix/modules/live-usb.nix`: hybrid UEFI LiveUSB module (`elysian.liveUsb` + `cyrene.liveUsb` alias)
- `nix/modules/sprout.nix`: portable PhiLia093 Boot-on-ZFS module (`elysian.boot` + `cyrene.boot` alias; option keys kept for backward compatibility)
- `nix/packages/live-usb-oracle/`: QEMU + OVMF Live-USB and installer oracle
- `nix/packages/zfs-provision/`: reference Python ZFS provisioner & unit tests
- `nix/packages/sandbox/`: Firecracker/QEMU/ZTS/hardware oracle tooling
- `nix/tests/cyrene-sprout-eval.nix`: PhiLia093 NixOS evaluation & OVMF tests

## Development

```sh
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo publish --dry-run
```

## License

MIT — see [LICENSE](LICENSE).
