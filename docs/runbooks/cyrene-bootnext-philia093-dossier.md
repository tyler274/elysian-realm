# Cyrene `efibootmgr --bootnext` `PhiLia093` Dry-Run & Rollback Dossier (`DAB-717`)

Zero-mutation operator dossier accompanying
[`cyrene-stage4a-bootnext.md`](cyrene-stage4a-bootnext.md) and
[`nix/packages/cyrene-bootnext-preflight/elysian_cyrene_bootnext_preflight.py`](../../nix/packages/cyrene-bootnext-preflight/elysian_cyrene_bootnext_preflight.py).

## Hard Zero-Mutation Guarantees

- No automated script, CI job, or agent writes to `/boot`, any EFI System Partition (ESP), `rpool`, `agents`, `/var/lib/sbctl`, `hosts/cyrene/default.nix`, or UEFI NVRAM (`BootNext` / `BootOrder`).
- `elysian.boot.usePhiLia093 = false` remains unchanged in `hosts/cyrene/default.nix`.
- Primary Lanzaboote (`\EFI\systemd\systemd-bootx64.efi`) remains the permanent default entry in `BootOrder`.
- Zero hardware serial numbers, UUIDs, PARTUUIDs, WWNs, or signing keys are stored in this dossier or emitted by the preflight tool.

## Verified Read-Only Preflight Evidence

Executed read-only against the host without touching `/boot`, NVRAM, or `/var/lib/sbctl/keys/*`:

| Check | Command | Observed Result |
| --- | --- | --- |
| Plan schema | `elysian_cyrene_bootnext_preflight.py plan` | `planned: 7`, `read_only: true`, `nvram_mutated: false`, `primary_esp_untouched: true` |
| Self-test suite | `elysian_cyrene_bootnext_preflight.py self-test` | `passed: 7`, `failed: 0`, `writes_performed: 0`, `secrets_read: false`, `serials_emitted: false` |
| Host probe | `elysian_cyrene_bootnext_preflight.py probe-host` | `efi_present: true`, `secure_boot_enabled: true`, `tpm2_present: true`, `sbctl_dir_present: true`, `zpool_bin_present: true`, `efibootmgr_present: false`, `hardware_stage4a_status: "skipped:operator-gated"` |
| Report validator | `elysian_cyrene_bootnext_preflight.py validate-report` | `ok: true`, `errors: []` |

`efibootmgr` is not installed on the default agent `PATH`, so live NVRAM entry enumeration (`boot_entry_count`, `has_boot_order`, `has_boot_next`) stays `null` and `hardware_stage4a_status` honestly remains `"skipped:operator-gated"`.

## Operator-Gated One-Shot `BootNext` Dry-Run Checklist

Execute only manually in an interactive operator shell with a **separate secondary FAT32 ESP or USB stick**:

1. **Snapshot `rpool` and capture baseline NVRAM state locally** (keep output files outside git):
   ```sh
   sudo zfs snapshot rpool/nixos/root@pre-philia093-bootnext
   efibootmgr -v > ~/pre-philia093-efibootmgr.txt
   zpool status -x rpool
   ```
2. **Confirm target isolation**: verify the `PhiLia093` trial image sits on the secondary ESP/USB device and confirm Cyrene's primary ESP (`\EFI\systemd\systemd-bootx64.efi`) is untouched.
3. **Confirm Secure Boot enrollment**: verify the `PhiLia093` EFI binary signature is enrolled under the existing machine `db` key without reading or exporting any private key.
4. **Stage one-shot `BootNext` (manual only)**: substitute the placeholder `<SECONDARY_BOOT_NUM>` with the exact four-digit hex entry for the secondary device:
   ```sh
   sudo efibootmgr --bootnext <SECONDARY_BOOT_NUM>
   ```
   Never pass `--bootorder`, `--delete-bootnum`, or `--create` against the primary entry.
5. **Single trial reboot**: verify `PhiLia093` boots the trial kernel, advances `/proc/sys/kernel/random/boot_id`, and keeps `rpool` healthy (`zpool status -x rpool`).

## Deterministic Automatic Rollback Procedure

UEFI firmware clears the one-shot `BootNext` variable **before** transferring control to the trial bootloader. If `PhiLia093` hangs, fails signature verification, panics, or misses its health check:

1. Power-cycle or hard-reset Cyrene once.
2. Firmware automatically falls back to the untouched primary Lanzaboote entry in `BootOrder`.
3. Verify post-rollback invariants:
   ```sh
   zpool status -x rpool
   efibootmgr
   ```
4. Diff `efibootmgr` output against `~/pre-philia093-efibootmgr.txt` to confirm `BootOrder` and the primary Lanzaboote entry are byte-identical and `BootNext` is absent.
5. If any unintended root mutation occurred during a later post-Stage-4a test, roll back manually to the snapshot:
   ```sh
   sudo zfs rollback rpool/nixos/root@pre-philia093-bootnext
   ```

## Exit Criteria & Status

| Gate | Status |
| --- | --- |
| Read-only preflight `plan` / `self-test` / `probe-host` / `validate-report` | `PASS` (`0` writes, `nvram_mutated: false`) |
| Primary ESP & `hosts/cyrene/default.nix` untouched | `PASS` |
| Live physical `BootNext` reboot on Cyrene | `operator-gated` (never executed by agents) |
