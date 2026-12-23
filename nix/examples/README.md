# Elysian Realm Full-Stack Examples

Bootable NixOS example configurations exported by this flake under `nixosConfigurations`:

| Configuration | Purpose |
| --- | --- |
| `example-full-stack-desktop` | Full-stack desktop combining `PhiLia093` (Secure Boot with VM-only test keys), dual-boot `Elysia` x86_64 EFI entry, system-wide `ElyMalloc` allocator, `elysia-elyld-probe` (linked with `ElyLD`), OpenZFS `rpool` with `elysian.zfs.rebuildSnapshots`, and branded KDE Plasma 6 Wayland with SDDM (`elysian` user). |
| `elysian-live-usb` | Hybrid UEFI LiveUSB rescue/install ISO with `ElyMalloc`, `elysia-elyld-probe`, and the `Elysia` EFI demo binary staged at `/EFI/elysia/elysia-demo.efi` (the ISO bootloader itself is unchanged). |

## Quick Evaluation

```sh
nix eval .#nixosConfigurations.example-full-stack-desktop.config.system.build.toplevel.drvPath
nix eval .#nixosConfigurations.elysian-live-usb.config.system.build.toplevel.drvPath
```

## Automated QEMU/OVMF Boot E2E

`elysian-examples-full-stack-e2e` boots `example-full-stack-desktop` in QEMU q35 with OVMF Secure Boot, `swtpm`, and KVM using strictly ephemeral test keys generated inside a temporary workspace (never real keys or host `/var/lib/sbctl`).

```sh
# Full run (includes SDDM login, KDE Plasma desktop, ElyMalloc in /proc/*/maps, ElyLD probe, ZFS snapshot, Elysia boot)
nix run .#elysian-examples-full-stack-e2e -- --results /tmp/w49a-results

# Fast CI mode (skips KDE/HID interaction while still verifying boot, Secure Boot, ZFS, and Elysia kernel boot)
nix run .#elysian-examples-full-stack-e2e -- --fast --results /tmp/w49a-results-fast
```
