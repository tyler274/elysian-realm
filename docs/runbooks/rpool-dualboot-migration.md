# `rpool` Dual-Boot Migration Readiness & Virtualization Parity Runbook (`DAB-684`, `Refs #41`, `Refs #42`)

This runbook documents the **non-destructive** gating procedure required before
authorizing any one-shot `BootNext` dual-boot trial against Cyrene's live
encrypted ZFS `rpool`, plus read-only Hyper-V/KVM/SVM nested virtualization
parity checks.

## Non-Negotiable Safety Invariants

- **`rpool` stays strictly read-only** (`readonly=on`, `sectors_written_delta == 0`).
- **NixOS fallback remains the primary default boot target** (`nixos_default_boot: true`,
  `bootnext_only: true`, `elysian.boot.usePhiLia093 = false` / legacy `cyrene.boot.useSprout = false`).
- **Never** modify `BootOrder`, delete existing Lanzaboote NVRAM entries, or read
  private key material under `/var/lib/sbctl/keys/*`.
- **Both** a **Tier D scratch soak** certificate (`RPOOL_19_FEATURES` parity) and
  a **Tier C `agents` RO** certificate (`AGENTS_18_FEATURES` parity,
  `writes_performed: 0`) must pass before `dualboot_authorized: true`.
- Simulated or `--dry-run` certificates are **refused by default**.

## 1. Review the 10-Gate Checklist

```bash
python3 -B nix/packages/rpool-dualboot-gate/elysian_rpool_dualboot_gate.py plan
```

Returns exit code `2` (`overall: "skipped"`, `dualboot_authorized: false`) until
real manifest and certificate evidence are supplied.

## 2. Collect Prerequisites (Owner Actions)

1. Snapshot NVRAM entries (read-only) and record the SHA-256 digest:
   ```bash
   efibootmgr -v > ~/pre-dualboot-efibootmgr.txt
   sha256sum ~/pre-dualboot-efibootmgr.txt
   ```
2. Complete **Tier D scratch soak** against an isolated scratch NVMe/USB target
   and save its `elysian-cert/v1` JSON (`tier: "tier-d-scratch-soak"`, exact 19
   features matching `rpool`).
3. Complete **Tier C `agents` RO** probe (`readonly=on,snapshot=on`,
   `writes_performed: 0`) and save its `elysian-cert/v1` JSON
   (`tier: "tier-c-agents-ro"`, exact 18 features matching `agents`).
4. Populate a manifest JSON recording:
   - `nixos_default_boot: true`
   - `bootnext_only: true`
   - `use_sprout_default: false`
   - `rpool_readonly: true`
   - `rpool_sectors_written_delta: 0`
   - `rpool_active_features` (exact 19 active features)
   - `agents_active_features` (exact 18 active features)
   - `nvram_snapshot_sha256` (64 lowercase hex characters)

## 3. Evaluate the Gate (Read-Only)

```bash
python3 -B nix/packages/rpool-dualboot-gate/elysian_rpool_dualboot_gate.py evaluate \
  --manifest ~/rpool-manifest.json \
  --tier-d-cert ~/tier-d-scratch-soak.json \
  --tier-c-cert ~/tier-c-agents-ro.json \
  --live-zpool \
  --out ~/rpool-dualboot-report.json
```

The command fails closed if:
- `zpool` is missing, times out, fails, or `zpool status -x rpool` does not
  report `pool 'rpool' is healthy` (`--live-zpool`); live `zpool get` feature
  cross-checking is validated from the manifest and Tier D/C certificates;
- any input or `--out` path is a symlink or targets `/dev/nvme*`, `/dev/sd*`,
  `/dev/vd*`, `/dev/hd*`, `/dev/disk`, `/boot`, `/efi`, `/var/lib/sbctl`,
  `/etc/secureboot`, or key/secret filename patterns;
- either certificate is missing, failed, `dry_run: true`, `simulated: true`, or
  violates exact 18/19 ZFS feature parity.

## 4. Check Hyper-V / KVM / SVM Nested Virtualization Parity

```bash
python3 -B nix/packages/rpool-dualboot-gate/elysian_rpool_dualboot_gate.py \
  check-virt-parity \
  --hyperv-checklist ~/hyperv-enlightenments.json \
  --svm-checklist ~/svm-npt-vmcb.json \
  --out ~/virt-parity-report.json
```

Reports read-only status for `/dev/kvm`, CPU `svm`/`vmx` flags, nested
parameter enablement, Hyper-V enlightenments (`vp_index`, `synic`, `stimer`,
`hv_tlbflush`, `hv_ipi`, `hv_time`), and SVM/NPT/VMCB parity (`npt`,
`decode_assists`, `flush_by_asid`, `vgif`, `avic`, `nested_vmexit_roundtrip`).
No VMs are launched and no sysfs nodes are modified.

## 5. Instant Rollback

1. Power-cycle or reboot (one-shot `BootNext` clears automatically, returning to
   NixOS / Lanzaboote).
2. Confirm `efibootmgr -v` matches `~/pre-dualboot-efibootmgr.txt`.
3. Confirm `zpool status -x rpool` reports `pool 'rpool' is healthy`.
