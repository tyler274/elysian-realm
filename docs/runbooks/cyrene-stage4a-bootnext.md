# Cyrene Stage 4a `--bootnext` & Automatic Rollback Runbook (`DAB-638`, `Refs #41`)

Companion to [`cyrene-bare-metal-bringup.md`](cyrene-bare-metal-bringup.md).
This runbook covers the **operator-gated** Stage 4a one-shot `BootNext` trial
against a **separate secondary ESP or LiveUSB** without touching Cyrene's
primary ESP, `rpool`, `agents`, `/var/lib/sbctl`, or `hosts/cyrene/default.nix`.

## Hard Safety Invariants

- **`elysian.boot.usePhiLia093 = false`** (legacy alias **`cyrene.boot.useSprout = false`**) remains unchanged in `hosts/cyrene/default.nix`.
- Primary Lanzaboote (`\EFI\systemd\systemd-bootx64.efi`) stays untouched and
  remains the permanent default in `BootOrder`.
- Never run `efibootmgr --bootnext`, `--create`, `--delete-bootnum`, or
  `--bootorder` from automated CI or agent scripts.
- Never commit or log real hardware serials, UUIDs, PARTUUIDs, WWNs, or
  private keys under `/var/lib/sbctl/keys/*`.

## 1. Automated Read-Only Preflight

```bash
python3 -B nix/packages/cyrene-bootnext-preflight/elysian_cyrene_bootnext_preflight.py plan
python3 -B nix/packages/cyrene-bootnext-preflight/elysian_cyrene_bootnext_preflight.py self-test
python3 -B nix/packages/cyrene-bootnext-preflight/elysian_cyrene_bootnext_preflight.py probe-host \
  --out /tmp/cyrene-bootnext-probe.json
python3 -B nix/packages/cyrene-bootnext-preflight/elysian_cyrene_bootnext_preflight.py validate-report \
  --report /tmp/cyrene-bootnext-probe.json
```

Confirm in `/tmp/cyrene-bootnext-probe.json`:

- `read_only: true`
- `nvram_mutated: false`
- `primary_esp_untouched: true`
- `writes_performed: 0`
- `secrets_read: false`
- `serials_emitted: false`

## 2. Operator-Gated One-Shot `BootNext` Trial (Manual Only)

1. Snapshot `rpool` root and record current NVRAM state locally (do **not**
   commit these files):

   ```bash
   sudo zfs snapshot rpool/nixos/root@pre-stage4a-trial
   efibootmgr > ~/pre-stage4a-efibootmgr.txt
   zpool status -x rpool
   ```

2. Verify the trial image is staged on a **separate USB stick or secondary
   FAT32 ESP** — never overwrite Cyrene's primary ESP.

3. Set a **one-shot** `BootNext` entry (replace `<SECONDARY_BOOT_NUM>` with
   the secondary entry number shown by `efibootmgr`):

   ```bash
   sudo efibootmgr --bootnext <SECONDARY_BOOT_NUM>
   ```

4. Reboot once and check for the trial health sentinel and an advanced
   `/proc/sys/kernel/random/boot_id`.

## 3. Automatic Rollback Guarantee

UEFI consumes and clears the one-shot `BootNext` variable **before** handing
control to the trial image. On any hang, crash, failed health check, or missing
sentinel:

1. Power-cycle or hard-reset Cyrene.
2. Firmware automatically boots the preserved primary Lanzaboote entry from
   `BootOrder` with `rpool` untouched.
3. Confirm health after rollback:

   ```bash
   zpool status -x rpool
   efibootmgr
   ```

4. Compare `efibootmgr` against `~/pre-stage4a-efibootmgr.txt` to verify
   `BootOrder` and the primary Lanzaboote entry are unchanged.
