# Cyrene Secure Boot Dual-NVMe ZFS VM E2E Soak Runbook (`DAB-681`, `Refs #40`)

Runbook for the standalone, ephemeral, fail-closed **Cyrene VM E2E soak**
orchestrator in `nix/packages/cyrene-vm-e2e-soak/`.

## Safety Invariants

- **Zero host mutation**: `read_only_host: true`, `secrets_read: false`,
  `host_devices_touched: []`.
- **Symlink-aware path guard**: every input and output path is validated both
  as-passed and after `os.path.realpath`, blocking `/dev/nvme*`, `/dev/sd*`,
  `/dev/hd*`, `/dev/vd*`, `/dev/zd*`, `/dev/loop*`, `/dev/dm-*`, `/dev/mapper`,
  `/dev/disk`, `/dev/zfs`, `/var/lib/sbctl`, `/boot`, `/etc`, `/sys`, `/proc`,
  `/run/secrets`, `~/.ssh`, `~/.cargo/credentials*`, and protected checkouts.
- **No fabricated passes**: missing VM images, OVMF firmware, `swtpm`, QEMU, or
  KVM produce honest `skipped:<reason>` stages with `overall.verdict =
  "incomplete"` (`exit_code = 2`), never synthetic passes.

## Stages (`elysian-cyrene-vm-e2e-soak/v1`)

1. `guard_ephemeral_workspace`
2. `philia093_secureboot_ovmf_swtpm`
3. `dual_nvme_synthetic_zfs_mirror`
4. `liveusb_boot_and_installer_dry_run`
5. `iso_eject_and_cold_reboot`
6. `gui_tty_xhci_input_smoke`
7. `network_fw_wireguard_ssh_smoke`
8. `repeated_soak_cycles`
9. `report_accounting_and_cleanup`

## Usage

```bash
# Deterministic stage plan
python3 -B nix/packages/cyrene-vm-e2e-soak/elysian_cyrene_vm_e2e_soak.py plan --cycles 3

# Offline guard, QEMU command, and validator self-tests
python3 -B nix/packages/cyrene-vm-e2e-soak/elysian_cyrene_vm_e2e_soak.py self-test

# Inspect deterministic swtpm + QEMU q35 argv without launching a VM
python3 -B nix/packages/cyrene-vm-e2e-soak/elysian_cyrene_vm_e2e_soak.py dry-run-qemu \
  --workdir /tmp/elysian-soak-dry --accel tcg

# Probe prerequisites and emit a strictly validated JSON report
python3 -B nix/packages/cyrene-vm-e2e-soak/elysian_cyrene_vm_e2e_soak.py run \
  --workdir /tmp/elysian-soak-run --out /tmp/elysian-soak-run/report.json

# Strictly validate an existing report JSON file
python3 -B nix/packages/cyrene-vm-e2e-soak/elysian_cyrene_vm_e2e_soak.py validate-report \
  --report /tmp/elysian-soak-run/report.json
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | `pass` (or valid report / clean self-test / dry-run) |
| `1` | `fail` (or invalid report / I/O error) |
| `2` | `incomplete` (one or more honest `skipped:*` stages) |
| `3` | `SafetyError` (forbidden device, secret, symlink escape, or invalid resource bound) |

## Next Steps

- Connect live guest execution (`vm_execution`) once the Stage 3 `PhiLia093`
  OVMF + `Elysia` dual-NVMe mirror VM artifact pipeline is wired in CI.
