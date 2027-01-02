# Chapter 67. ThinkPad P16 Gen 2 & Surface Pro 11 LiveUSB Hardening (`M57`)

Milestone `M57` (`DAB-3467`, `DAB-3468`) delivers the portable developer
LiveUSB ISO module, workstation reference profiles, and `DAB-1213` security
hardening summarized in `docs/runbooks/thinkpad-surface-liveusb.md`.

## 67.1 Covered Hardware & Modules

- **ThinkPad P16 Gen 2 (`21FA002TUS`, `x86_64-linux`)**:
  `nix/modules/thinkpad-dev-live-iso.nix`,
  `nix/hardware/thinkpad-p16-gen2.nix`, and
  `nix/profiles/workstations/thinkpad-p16-gen2/default.nix`.
- **Surface Pro 11th Edition (`X1E80100`, `aarch64-linux`)**:
  `nix/hardware/surface-x1e80100.nix` and
  `nix/profiles/workstations/surface-arm64/default.nix`.
- **Shared LiveUSB base**: `nix/modules/live-usb.nix`.

## 67.2 Security Audit Fixes (`M57.3`, `DAB-3468`)

- Escaped `antigravityInstallHint` via `lib.escapeShellArg` + `printf`.
- Added RFC 1123 `isSafeHostName` assertions on the LiveUSB ISO.
- Hardened `isSafeStateDir` / `isSafeDevStateDir` to reject `"."` segments and
  `\n`, `\r`, `\t` alongside `".."`, `".zfs"`, and `"rpool"`.
- Hardened `nestedDevEnvInstaller` argument-arity checks and runtime `M28.6`
  denylist validation.
- Changed LiveUSB OpenSSH defaults from `PermitRootLogin = "yes"` to
  `PermitRootLogin = "prohibit-password"` and `PasswordAuthentication = false`
  (using `lib.mkForce` to override `installation-device.nix`).
- Added format assertions for `intelBusId`/`nvidiaBusId` (`PCI:<bus>:<dev>:<func>`),
  `dtbPath` (relative `.dtb`, no traversal/control chars/`.zfs`/`rpool`), and
  `waylandScale` (positive decimal regex).

## 67.3 M28.6 Safety Invariants & Verification

- Zero private keys or bearer tokens embedded in `/nix/store` or the ISO.
- Deterministic LiveUSB ZFS `hostId = "c0de1001"` (distinct from Cyrene's
  `69e5e3ea`); `elysian-install-nested-dev-env` defaults to dry-run.
- Contract tests live in `nix/tests/test_thinkpad_dev_live_iso.py`.
- Physical bare-metal boot on ThinkPad P16 Gen 2 and Surface Pro 11 remains
  `[hardware-blocked: DAB-638]`.
