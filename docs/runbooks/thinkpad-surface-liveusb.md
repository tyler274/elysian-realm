# ThinkPad P16 Gen 2 & Surface Pro 11 LiveUSB Runbook (`DAB-3468`, `M57.3`)

Operational and security guide for the portable Elysian-Realm LiveUSB media
and workstation profiles:

- **Lenovo ThinkPad P16 Gen 2 (SKU `21FA002TUS`, `x86_64-linux`)**:
  - LiveUSB ISO module: `nix/modules/thinkpad-dev-live-iso.nix`
  - Hardware profile: `nix/hardware/thinkpad-p16-gen2.nix`
  - Workstation reference profile: `nix/profiles/workstations/thinkpad-p16-gen2/default.nix`
- **Microsoft Surface Pro 11th Edition (`X1E80100`, `denali-oled`, `aarch64-linux`)**:
  - Hardware profile: `nix/hardware/surface-x1e80100.nix`
  - Workstation reference profile: `nix/profiles/workstations/surface-arm64/default.nix`
- **Shared LiveUSB base**: `nix/modules/live-usb.nix`

Physical bare-metal boot verification on ThinkPad P16 Gen 2 and Surface Pro 11
remains `[hardware-blocked: DAB-638]` until captured directly on those devices.

## 1. Security Audit Summary (`DAB-1213`)

Fixes enforced on the portable LiveUSB and workstation modules:

| Finding | Location | Remediation |
| --- | --- | --- |
| Unescaped `antigravityInstallHint` inside shell double quotes | `nix/modules/thinkpad-dev-live-iso.nix` | Escaped via `lib.escapeShellArg` and printed with `printf 'Hint: %s\n'`. |
| Unvalidated `hostName` on LiveUSB ISO | `nix/modules/thinkpad-dev-live-iso.nix` | Added RFC 1123 hostname label assertion (`isSafeHostName`). |
| Trailing `/.` and control characters bypassed `isSafeStateDir` / `isSafeDevStateDir` | `nix/modules/{thinkpad-dev-live-iso,live-usb}.nix` | Rejects `"."` segment alongside `".."`, `".zfs"`, `"rpool"`, plus `\n`, `\r`, `\t`. |
| Incomplete runtime `M28.6` denylist and missing-value flag handling | `nix/modules/live-usb.nix` (`nestedDevEnvInstaller`) | Validates `--target-disk`, `--state-dir`, and `--key-path` arity; rejects relative/empty/`/`/`/./`/trailing `/.`/backslash/comma/`rpool`/`.zfs`/`/boot`/`/etc/nixos`/`/var/lib/sbctl`/`/nix/store`/`/dev/sdd`/`144d:a80a`/`144d:a80c`. |
| Default `PermitRootLogin = "yes"` on LiveUSB OpenSSH | `nix/modules/live-usb.nix` | Changed defaults to `PermitRootLogin = "prohibit-password"` and `PasswordAuthentication = false` (local console/serial autologin unchanged). |
| Unvalidated `intelBusId` / `nvidiaBusId` | `nix/profiles/workstations/thinkpad-p16-gen2/default.nix` | Added `PCI:<bus>:<dev>:<func>` decimal format assertions. |
| Unvalidated `dtbPath` passed toward `PhiLia093` | `nix/profiles/workstations/surface-arm64/default.nix` | Added `isSafeDtbRelPath` assertion (relative `.dtb`, no traversal, control chars, `.zfs`, or `rpool`). |
| Unvalidated `waylandScale` session env value | `nix/hardware/{thinkpad-p16-gen2,surface-x1e80100}.nix` | Added positive decimal regex assertion (`[0-9]+(\.[0-9]+)?`). |

## 2. M28.6 Safety Invariants

- Zero private SSH keys, bearer tokens, or credentials are embedded in `/nix/store` or the ISO.
- Live media uses deterministic ZFS `hostId = "c0de1001"`, distinct from Cyrene's installed `hostId` (`69e5e3ea`). Always pass `-f` when importing an existing pool from rescue media.
- Protected paths and devices remain unconditionally denied: `/boot`, `/etc/nixos`, `/var/lib/sbctl`, `/dev/sdd`, `/tmp`, `/var/tmp`, `/nix/store`, `.zfs`, `rpool`, `144d:a80a`, and `144d:a80c`.
- `elysian-install-nested-dev-env` runs dry-run by default and requires both `--apply` and `--confirm-erase` after M28.6 validation.
- Default `zswap` uses `zstd`/`zsmalloc` with `vm.swappiness = 10` and no backing ZVOL swap.

## 3. ThinkPad P16 Gen 2 LiveUSB Workflow (`x86_64-linux`)

### 3.1 Build

```sh
nix build .#packages.x86_64-linux.thinkpad-dev-live-iso
```

The built ISO uses volume ID `ELYSIAN_TP_DEV`, enables hybrid BIOS + UEFI boot
(`makeEfiBootable = true`, `makeUsbBootable = true`), loads `kvm_intel`,
`kvm_amd`, `vhost_vsock`, and `vhost_net` (with nested VMX via
`laptop-thinkpad-p16` and nested SVM via `options kvm_amd nested=1`), and
defaults the L1 sub-host preset to `vcpus = 4`, `memoryMiB = 16384`,
`stateDir = "/agents/elysian/vms"`.

### 3.2 Flash to External USB Media (Never Internal NVMe)

1. Identify the dedicated USB block device (verify model/size/bus with `lsblk -o NAME,SIZE,TRAN,MODEL,SERIAL` and confirm it is not `/dev/sdd` or an `rpool` member).
2. Write the ISO image strictly to the verified USB device:

```sh
sudo dd if=result/iso/*.iso of=/dev/disk/by-id/usb-<verified-device> bs=4M status=progress conv=fsync
```

3. Boot once via the ThinkPad UEFI boot menu (`F12`) or one-shot `efibootmgr --bootnext <Num>` without modifying `BootOrder`.

### 3.3 Post-Boot Developer Setup

```sh
# 1. Inspect staged readme and setup instructions
cat /etc/elysian/thinkpad-dev-live-iso.txt
elysian-antigravity-setup

# 2. Generate a passphrase-protected developer SSH key (never stored in /nix/store)
elysian-dev-env keygen --key-path "$HOME/.ssh/elysian_dev_ed25519"

# 3. Review the nested-virt L1 install plan (dry-run by default)
elysian-install-nested-dev-env --state-dir /agents/elysian/vms
```

See also [thinkpad-p16-gen2-bringup.md](thinkpad-p16-gen2-bringup.md) for the
read-only 13-gate `elysian-thinkpad-p16-oracle` bare-metal checklist.

## 4. Surface Pro 11 (`X1E80100`, `denali-oled`) Workflow (`aarch64-linux`)

1. Stage the matching Device Tree blob relative to the `PhiLia093` `aarch64-unknown-uefi` boot partition (`qcom/x1e80100-microsoft-denali-oled.dtb` by default; `isSafeDtbRelPath` rejects absolute or traversal paths).
2. Verify `elysian.workstations.surfaceArm64.requireModelSpecified = true` and `surfaceModel` matches the target SKU (`x1e80100-microsoft-denali-oled`, `x1e80100-microsoft-denali-lcd`, or `surface-laptop-7-x-elite`).
3. Note that `nix/profiles/workstations/surface-arm64/default.nix` sets `clk_ignore_unused` and `pd_ignore_unused` for early Snapdragon X Elite mainline bring-up; remove only after full clock/power-domain validation on physical hardware (`[hardware-blocked: DAB-638]`).
4. Verify `ath12k_pci`, `msm`, `surface_aggregator`, `surface_hid`, `i2c_hid_of`, and `qcom_q6v5_pas` load cleanly, and confirm `mem_sleep_default=s2idle` plus `ELYSIAN_DISPLAY_SCALE=1.75`.
5. Keep USB/Live media boot strictly external via UEFI boot menu or one-shot `BootNext`; never overwrite the factory Windows/Recovery ESP.

## 5. Offline Verification Checks

```sh
python3 -W error -B -m unittest -v nix/tests/test_thinkpad_dev_live_iso.py
python3 -W error -B -m unittest -v nix/tests/test_workstation_profiles.py
nixfmt --check nix/modules/thinkpad-dev-live-iso.nix nix/modules/live-usb.nix \
  nix/hardware/thinkpad-p16-gen2.nix nix/hardware/surface-x1e80100.nix \
  nix/profiles/workstations/thinkpad-p16-gen2/default.nix \
  nix/profiles/workstations/surface-arm64/default.nix
```

SSH hardening check after boot: confirm `sshd -T` reports
`permitrootlogin prohibit-password` and `passwordauthentication no`.
