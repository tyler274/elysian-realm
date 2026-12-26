# Chapter 3. Boot Chain, PhiLia093 UEFI & Measured Handoff

> **Status:** `[Shipped]` (OVMF/`swtpm` PCR-measured handoff); bare-metal host rollout remains `[hardware-blocked: DAB-638]`.

A trustworthy operating system begins at power-on. Any invariant proved inside
the kernel collapses if an untrusted binary can run before kernel main or alter
the command line, initrd, or early key material unobserved. Elysia establishes
its root of trust through **`PhiLia093`** (`tyler274/PhiLia093`, derived from
Edera's Apache-2.0 bootloader lineage), a `no_std` UEFI bootloader supporting
`x86_64` and `aarch64` with Secure Boot verification, SBAT revocation metadata,
Boot Loader Specification (BLS) discovery, and TPM2 PCR measurement.

## 3.1. Threat Model & Trust Anchors

The boot chain defends against four classes of early-stage compromise:

1. **Unauthorized boot binaries:** Mitigated by UEFI Secure Boot enforcing
   signatures against enrolled Platform Key (`PK`), Key Exchange Key (`KEK`),
   and Authorized Signature Database (`db`) certificates.
2. **Rollback to vulnerable bootloaders:** Mitigated by embedded **SBAT**
   (Secure Boot Advanced Targeting) generation counters (`sbat.csv` / `sbat.rs`)
   that allow firmware to revoke superseded builds without burning limited `dbx`
   slots.
3. **Tampered kernel arguments or initrd:** Mitigated by Unified Kernel Image
   (UKI) signing and TPM2 PCR measurement of every loaded artifact prior to
   execution.
4. **Silent key leakage across handoff:** Mitigated by exiting UEFI Boot
   Services cleanly, zeroizing transient passphrase or unseal buffers, and
   establishing strict `W^X` page-table mappings before running general kernel
   subsystems.

## 3.2. `PhiLia093` Workspace Architecture

`PhiLia093` is organized as a focused `no_std` UEFI workspace targeting
`x86_64-unknown-uefi` and `aarch64-unknown-uefi`:

| Crate | Role |
| --- | --- |
| `boot` | Primary UEFI entrypoint, phase executor, menu, autoconfigure, boot counter, SBAT metadata |
| `bls` | Boot Loader Specification entry parsing and deterministic version sorting |
| `config` | Serialization structures for declarative bootloader configuration |
| `eficore` | Core UEFI protocol helpers and safe wrappers over firmware services |
| `parsing` | Value stamping, template expansion, and configuration parsers |
| `build` | Build-time generation logic and embedded metadata |
| `nixos-tool` | Integration helper for declarative NixOS boot entries |
| `test-payload` | Minimal payload binary used by headless boot smoke tests |

Inside `boot/src/`, execution is structured around declarative **phases**
(`phases.rs`). Each `PhaseConfiguration` forks the current boot context,
inserts scoped configuration values, freezes the context so downstream actions
cannot silently mutate prior inputs, and runs its action list in order. Any
action error propagates immediately and halts the phase rather than falling
through to an unverified boot path.

Before control transfers to another EFI image or kernel, the explicit
`before_handoff` hook performs terminal cleanup (such as clearing display state
and releasing transient resources). Additional modules isolate boot-attempt
counting (`boot_counter.rs`), device/driver discovery (`drivers.rs`), entry
extractors and generators (`extractors.rs`, `generators.rs`), and interactive
menu logic (`menu.rs`).

## 3.3. The Kernel Boot Contract (`crates/elysia`)

On the kernel side, the minimal handoff contract lives in `crates/elysia`, a
zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` crate shared across
the kernel, bootloaders, and host tooling. It defines:

- **`ELYSIA_BOOT_MAGIC`:** `0x454C_5953_4941_0001` (ASCII `"ELYSIA"` plus
  contract revision `0x0001`), preventing misaligned or stale descriptors from
  being interpreted as valid handoff state.
- **`ELYSIA_KERNEL_NAME`:** `"elysia"`, used consistently by boot discovery,
  reporting, and tooling.
- **`ElysiaVersion`:** Structured semantic version descriptor (`major`, `minor`,
  `patch`, optional pre-release tag) encoded identically across architectures.

Because `crates/elysia` forbids `unsafe` and carries zero dependencies, any
bootloader or verification harness can parse and check boot descriptors without
pulling in architectural code, mirroring proof-carrying contract verification
{{cite:necula1997pcc}} at the firmware-to-kernel boundary.

## 3.4. Stages of Ignition

The end-to-end boot transition proceeds through five ordered stages:

```text
[1. Platform Firmware]
   Verifies PhiLia093 signature (PK / KEK / db) & SBAT epoch.
         |
         v
[2. Declarative Boot Phases & BLS Selection]
   Fork/freeze boot context; parse/sort BLS or UKI entries; enforce
   boot-counter fallback limits on repeated failed attempts.
         |
         v
[3. Measurement & Policy Check]
   Measure kernel, initrd, and command line digests into TPM2 PCR banks;
   parse security boot tokens (elysia.asi, elysia.spec_mitigations).
         |
         v
[4. Handoff & Early Kernel Hardening]
   Run before_handoff hook; ExitBootServices(); zeroize transient buffers;
   install initial W^X page tables; validate ELYSIA_BOOT_MAGIC.
         |
         v
[5. Stage 1 Encrypted Root Unlock]
   Unlock encrypted elysia-zfs root dataset via interactive passphrase or
   PCR-policy-bound TPM2 unseal, then pivot to Stage 2 userspace.
```

Stage 3 parses early security parameters fail-closed inside pure-safe policy
models (such as `SecurityBootConfig` in `memory::asi_secret`): malformed or
duplicate tokens are rejected cleanly rather than silently downgraded to an
insecure default.

## 3.5. Measured Integrity & Later Subsystems

The chain of measurements established before Stage 4 underpins Elysia's runtime
security guarantees, echoing the end-to-end integrity discipline formalized for
verified microkernels {{cite:klein2014sel4tocs}}:

- **Storage unlock:** TPM2 unsealing binds the `elysia-zfs` root key to the
  exact PCR state representing the verified bootloader, kernel, initrd, and
  command line.
- **Address Space Isolation (ASI):** Boot configuration selects whether the
  kernel operates in `strict`, `vmm-only`, or `off` ASI mode; untrusted
  partitions cannot opt out even if local override flags request it.
- **Live-system attestation:** Userspace tools can inspect measured boot state
  without trusting mutable root-filesystem files that were not part of the
  pre-boot digest chain.

## 3.6. Verification Harness & Current Boundaries

`PhiLia093` and the measured handoff path are exercised headlessly using **OVMF**
paired with a software TPM (**`swtpm`**), booting both `x86_64` and `aarch64`
images to validate signature checks, phase execution, BLS sorting, and clean
exit. On the `aarch64` side, `tyler274/PhiLia093#5` (`DAB-668`, merged
2026-12-21) adds a `philia093`/`eficore` Device Tree Blob (DTB) validator and
handoff pack targeting Surface Pro 11 (`X1E80100`, `denali-oled`). On `x86_64`,
`elysian-cyrene-vm-e2e` (`tyler274/elysian-realm#45`, `DAB-675`) exercises a
6-stage headless QEMU `q35` + enforcing Secure Boot OVMF + `swtpm` lifecycle
(LiveUSB ISO boot, dual-NVMe ZFS mirror provisioning, `zdb` verification, ISO
eject, and cold reboot), paired with the strictly read-only Cyrene bare-metal
preflight kit and runbook (`tyler274/elysian-realm#46`,
`docs/runbooks/cyrene-bare-metal-bringup.md`), the Secure Boot dual-NVMe ZFS VM
E2E soak harness (`tyler274/elysian-realm#61`, `DAB-681`,
`nix/packages/cyrene-vm-e2e-soak/`, `docs/runbooks/cyrene-vm-e2e-soak.md`), and
the read-only Stage 4a `--bootnext` and rollback preflight harness
(`tyler274/elysian-realm#62`, `DAB-638`,
`nix/packages/cyrene-bootnext-preflight/`,
`docs/runbooks/cyrene-stage4a-bootnext.md`).

Emulated firmware, however, does not reproduce vendor-specific UEFI quirks (such
as `ConOut`/GOP quirks, NVMe option ROM interactions, or platform TPM2 CRB
timing on bare-metal Zen 5 motherboards). Bare-metal Secure Boot enrollment and
NVRAM verification therefore remain tracked separately from headless CI smoke
runs.

In Wave 32, two live-emulated milestones advanced this boot path further:

- **`PhiLia093#8` (`8d84b9c4`, `DAB-647`):** Verified live OVMF enforcing Secure
  Boot + `swtpm` bootmenu rendering (`4/4` Stage 0 checks), `PHILIA_TABLE_OK`
  handoff, measured TPM2 PCR `5`/`11`/`12` and `TCG2_EVENT` digests, live QMP
  `h` high-contrast toggle (`LIVE_H_TOGGLE_OK`), `menu-core` Kani `5/5`, and
  `24,618` pure-safe LOC (`93.6%`).
- **`elysian-realm#68` (`f0b111ac`, `DAB-457`/`DAB-632`):** Completed a 3-cycle
  clean-slate live KVM encrypted ZFS mirror bring-up soak (`3/3` pass: `70.3s`,
  `69.3s`, `66.8s`; `9/9` probes/cycle; `10` VT-d IOMMU groups; decoy `agents`
  SHA-256 `86143bb484476f1b483c1ccc2d9b455db9886254468b50b750ac92e06833d48a`
  unchanged across all cycles, `anti_clobber_ok: true`).

In Wave 33G, declarative `nixos-rebuild` Secure Boot packaging and end-to-end
enforcing-OVMF verification landed across three repositories:

- **`PhiLia093#9` (`22ca856c`, `DAB-700`, merged):** Added declarative
  `philia093-efi` flake packages (`x86_64` `1,859,584` B, `aarch64`
  `1,539,072` B, plus `sprout-efi` alias) and auto-wired
  `boot.philia093.package` via `lib.mkDefault` in
  `nixosModules.{philia093,sprout}` so hosts need no manual `efiBinaryPath`.
- **`Elysia#35` (`0cf68851`, `DAB-701`, merged):** Added declarative
  `elysia-uefi` (`6,596,608` B PE32+) and `elysia-kernel-x86_64` flake packages
  using pinned `nightly-2026-12-15` and offline `importCargoLock`.
- **`elysian-realm#73` (`ce29f11f`, `DAB-702`, merged):** Added the portable
  opt-in `nix/modules/elysia-dualboot.nix` (`elysian.dualboot.enable = false`
  by default) and `philia-rebuild-oracle` (`7/7` live enforcing-OVMF + `swtpm`
  pass with ephemeral PK/KEK/db keys, unsigned `'Access Denied'` tamper refusal,
  boot-counting UKIs `+3`, `reboot-on-error auto`, `philia093 handoff table`,
  and real `elysia-x86_64.efi` handoff into 2-CPU SMP Elysia).
- **Default bootloader & alias facades (`DAB-709`, `DAB-1337`):**
  `nix/modules/philia093.nix` enables `elysian.boot.usePhiLia093` (`default = true`)
  so PhiLia093 is the default bootloader across `elysian-realm` (opt out to
  Lanzaboote via `elysian.boot.usePhiLia093 = false`), while keeping
  `useSprout`/`sprout` compatibility via `lib.mkRenamedOptionModule` and
  `lib.mkAliasOptionModule`. Cyrene's separate `nixos` host configuration
  retains its own bare-metal Stage 1 preflight gate (`usePhiLia093Default = false`).
  The `#![no_std]` `#![forbid(unsafe_code)]` `philia` and `demiurge` crates.io
  re-export facades mirror `PhiLia093`.

For rollback beyond bootloader generation selection, the opt-in
`elysian.zfs.rebuildSnapshots` module (`nix/modules/zfs-rebuild-snapshots.nix`)
pairs `PhiLia093` boot-counting fallback with recursive ZFS checkpoints taken
via `elysian-rebuild` (`phase=pre-rebuild`) and NixOS activation
(`phase=switch`), inspected and recovered with `elysian-zfs-rollback`
(`list`, `diff`, dry-run-by-default `rollback`, and live-safe `clone-boot`).
See [Chapter 10, Section 10.6](ch10-elysia-zfs.md#106-pre-rebuild-snapshots--safe-rollback-elysianzfsrebuildsnapshots)
for options and retention guarantees.

## 3.7 Minimal Disaster Recovery UKI (`elysian.recovery`)

When even the primary NixOS generation and its initrd cannot mount root ZFS,
the opt-in `elysian.recovery` module (`nix/modules/disaster-recovery.nix`,
default `enable = false`) defines a dedicated, root-ZFS-independent
`Elysian Disaster Recovery (Minimal)` PhiLia093 boot menu entry. It bundles
OpenZFS (`zpool`, `zfs`, `zdb`), `cryptsetup`, `nvme-cli`, `smartctl`,
`gptfdisk`, `efibootmgr`, `sbctl`, network/SSH rescue tooling, multi-filesystem
`fsck` utilities, and the pure-safe `elysian-recovery-ctl` controller
(`crates/elysian-recovery-ctl/`).

`elysian-recovery-ctl` enforces read-only forensic inspection first
(`zpool import -N -o readonly=on`, `zdb -e`, `efibootmgr -v`) across four guided
playbooks (`broken-initrd`, `failed-zfs-rollback`, `locked-encrypted-pool`,
and `corrupted-efi-bls`). Zero-`kani::assume` Kani proofs guarantee that
read-only mode never authorizes mutations, protected pools (`agents` and
`rpool`) require explicit double-confirmation plus matching typed pool name
for any mutating repair, and pool destruction on protected pools is
unconditionally denied.

`nix/packages/recovery-chaos-e2e/` validates the full flow against disposable
`/tmp` disk images under headless QEMU/KVM: injecting a truncated initrd, an
unbootable primary BLS generation, and a locked encrypted pool; booting the
minimal recovery kernel/initrd independently; performing read-only forensics;
unlocking and importing under `-R /mnt`; repairing the boot entry; confirming
zero data loss by SHA-256 on the user dataset; and cleanly rebooting.

## 3.8 Full-Stack Bootable Examples (`nix/examples/`)

`nix/examples/example-full-stack-desktop.nix` demonstrates the complete stack
wired together in a single NixOS configuration: `PhiLia093` Secure Boot with
VM-only test keys, dual-boot `Elysia` x86_64 EFI chainloading, system-wide
`ElyMalloc` allocation (`elymalloc.nixosModules.memoryAllocator`),
`elysia-elyld-probe` linked with `ElyLD`, OpenZFS `rpool` with
`elysian.zfs.rebuildSnapshots`, and branded KDE Plasma 6 Wayland with SDDM.
The `elysian-live-usb` ISO configuration layers `ElyMalloc`,
`elysia-elyld-probe`, and the staged `Elysia` EFI demo binary onto the
existing hybrid UEFI LiveUSB image without altering the ISO bootloader.

`nix/packages/examples-full-stack-e2e/` exercises the desktop example under
QEMU `q35` with OVMF enforcing Secure Boot, `swtpm`, and KVM (with a `--fast`
CI mode skipping KDE/HID steps) and checks menu rendering, `SecureBoot`,
`LoaderInfo`, `ElyMalloc` mappings, `elysia-elyld-probe`, ZFS health and
rebuild snapshots, and `Elysia` kernel boot over serial.

### Waves 48-52 Branding Guards & `root=zfs:<dataset>` Boot Addendum

- **`Elysia#75` (`0d2801a7`, `DAB-775`, merged):** Standardized the kernel exit
  marker on `ELYSIA_EXIT=`, updated keyring and boot-protocol types to
  `PhiLia093Sbctl` / `BootProtocol::UefiPhilia093`, and replaced older brand
  checks with shrink-only `scripts/check-no-stale-brand-refs.sh` (3-entry
  allowlist in `Elysia`).
- **`PhiLia093#34` (`ad77c31a`, `DAB-776`, merged):** Emits `PhiLia093` in UEFI
  `LoaderInfo` and enforces `scripts/check-no-stale-brand-refs.sh`
  (`--self-test` PASS).
- **`elysian-realm#159` (`a43d42ce`, `DAB-774`) & `#160` (`0e91c770`,
  `DAB-777`, merged):** Locked `flake.lock` onto `Elysia#75` and
  `PhiLia093#34`; tightened `examples-full-stack-e2e` to require
  `^PhiLia093\b` in `LoaderInfo` and `ELYSIA_EXIT=0` on serial; wired
  `desktopSeed` + `liveIso` cold `rpool` provisioning inside an ephemeral KVM
  guest; and enabled the shared stale-brand guard in CI.
- **`Elysia#76` (`64138383`, `DAB-782`, merged):** Added unencrypted
  `root=zfs:<dataset>` kernel command-line parsing on `x86_64`, validating the
  dataset name fail-closed via `elysia_zfs::validate_root_dataset_name` while
  keeping ext4 `root=/dev/vd*` and encrypted `elysia.zfs_root=` paths intact.
  The pure-safe generator `make_root_smoke_pool` and
  `scripts/test_x86_64_zfs_root_smoke.sh` passed KVM (`ELYSIA_EXIT=0`,
  `0.71s`), TCG (`1.79s`), and a multi-segment OpenZFS 2.4 `rpool/elysia/root`
  NixOS smoke (`67.3s`). Whole-disk GPT scanning on `virtio-blk` and
  bare-metal `root=zfs:` boot remain pending follow-up work.
