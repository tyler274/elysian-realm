# Cyrene Bare-Metal Pre-Flight & Safe Bring-Up Runbook (`Refs #41`)

This runbook documents a **zero-risk, read-only** pre-flight audit and
secondary-ESP / LiveUSB bring-up workflow for the **Cyrene** workstation
(AMD Ryzen 9 9950X3D, X870E, NVIDIA RTX 5090 reference / RTX 4090 host,
Realtek RTL8126 5GbE, dual-NVMe encrypted ZFS `rpool`).

## Safety Invariants (Non-Negotiable)

- **`elysian.boot.usePhiLia093 = false`** (legacy alias **`cyrene.boot.useSprout = false`**) remains the default in `hosts/cyrene/default.nix`.
- **Never** modify or delete Lanzaboote's existing NVRAM `BootXXXX` entry or
  `/EFI/systemd/systemd-bootx64.efi`.
- **Never** read or copy private key material under `/var/lib/sbctl/keys/*`.
- All tooling in `elysian-cyrene-preflight` is **strictly read-only** (`read_only: true`,
  `mutated_paths: []`, `secrets_read: false`).

## 1. Read-Only Pre-Flight Audit

Run on Cyrene before touching any secondary ESP or LiveUSB:

```bash
nix run .#elysian-cyrene-preflight -- audit --out ~/cyrene-preflight.json
```

Verify in `~/cyrene-preflight.json`:
- `read_only: true`, `secrets_read: false`, `accounting_ok: true`, `safety_gate_ok: true`.
- `cpu-zen5-9950x3d`, `chipset-x870e-dmi`, `gpu-nvidia-amd-pci`, `nic-rtl8126-5gbe`,
  `storage-nvme`, `secure-boot-state`, `sbctl-dir-metadata`, `tpm2-device`,
  `iommu-amd-vi`, `zfs-rpool-readonly`, `pstore-crash-logs`, and `kernel-cmdline-readonly`
  match expected hardware.
- Note: the reference profile targets `RTX 5090`; an existing `RTX 4090` host reports
  its actual PCI device ID honestly under `gpu-nvidia-amd-pci`.

Also record a read-only snapshot of current NVRAM boot entries and ZFS health:

```bash
efibootmgr -v > ~/pre-trial-efibootmgr.txt
zpool status -x rpool
```

## 2. Zero-Risk Secondary-ESP / LiveUSB Trial Boot

1. **Snapshot `rpool` root first** (owner action, manual):
   ```bash
   sudo zfs snapshot rpool/nixos/root@pre-elysia-trial
   ```
2. **Stage on a separate USB LiveUSB or secondary FAT32 ESP** — do **not**
   overwrite Cyrene's primary ESP or default `BootOrder`.
3. **Trial one-shot via `BootNext` only**:
   ```bash
   sudo efibootmgr --bootnext <TrialBootNum>
   ```
   A single power cycle or hard reset clears `BootNext` and automatically
   returns to Cyrene's untouched Lanzaboote installation.

## 3. Crash-Bundle Collection (Serial / Netconsole / `pstore`)

Capture diagnostics without touching source files or reading key material:

```bash
nix run .#elysian-cyrene-preflight -- collect-crash-bundle \
  --out-dir ~/elysia-crash-bundle \
  --pstore-dir /sys/fs/pstore \
  --serial-file /path/to/serial.log \
  --netconsole-file /path/to/netconsole.log
```

The collector:
- Refuses symlinks (`symlink-refused`).
- Refuses paths resembling private keys/certificates (`forbidden-secret-path`).
- Writes `manifest.json` containing SHA-256 digests and sizes for every collected file.
- Supports `--dry-run` to preview without creating files.

## 4. Instant Rollback Checklist

1. Reboot / power-cycle (clears one-shot `BootNext`) — or select Lanzaboote's
   preserved `\EFI\systemd\systemd-bootx64.efi` entry in UEFI setup.
2. Confirm `efibootmgr -v` matches `~/pre-trial-efibootmgr.txt`.
3. Confirm `zpool status -x rpool` reports `pool 'rpool' is healthy`.
4. Confirm `elysian.boot.usePhiLia093 = false` (or legacy `cyrene.boot.useSprout = false`) remains intact in `hosts/cyrene/default.nix`.
