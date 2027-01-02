# Turnkey Nested-Virt Developer Environment Guide

This guide deploys the Elysian Stack nested-virtualization developer
environment (`M45`, `DAB-1846` / `DAB-1847`) on any `x86_64-linux` or
`aarch64-linux` NixOS host, from a Live-USB bare-metal install, or directly via
`nix run`.

## Prerequisites

- An `x86_64-linux` or `aarch64-linux` host running NixOS with flakes enabled.
- Hardware virtualization enabled in firmware (`AMD-V`/`SVM` or `Intel VT-x`)
  with nested virtualization enabled (`kvm_amd.nested=1` or `kvm_intel.nested=1`).
- A dedicated mutable state directory outside protected paths (for example
  `/agents/elysian/vms/subhost-l1` on an `agents` ZFS pool, or another host path
  outside `/tmp`, `/var/tmp`, `rpool`, `/boot`, `/etc/nixos`, `/var/lib/sbctl`,
  and `/dev/sdd`).

## 1. 3-Line NixOS Flake Import

Add `elysian-realm` to your flake inputs, then enable `elysianDevEnv` in your
host module:

```nix
imports = [ inputs.elysian-realm.nixosModules.elysianDevEnv ];
services.elysianDevEnv.enable = true;
services.elysianDevEnv.devUsers = [ "alice" ];
```

This pulls in `nixosModules.elysianSubhostVm`, enables the Polkit-aware
`ssh-agent` (`SSH_ASKPASS_REQUIRE=prefer`), installs desktop askpass with
automatic headless CLI/TUI fallback, grants `alice` membership in the
`elysian-subhost` group, and pins Polkit action
`moe.dabney.elysian.subhost.manage` to an exact `/nix/store/...` helper.

Optional overrides:

```nix
services.elysianDevEnv = {
  stateDir = "/agents/elysian/vms/subhost-l1";
  vcpus = 8;
  memoryMiB = 32768;
  enableDesktopAskpass = true; # automatically falls back to CLI/TUI when headless
};
```

## 2. Live-USB Bare-Metal Install Option

When building the Elysian Live-USB ISO, enable the opt-in
**"Elysian Stack Nested-Virt Development Environment"** profile in
`nix/modules/live-usb.nix`:

```nix
elysian.liveUsb.nestedDevEnv = {
  enable = true;
  devUsers = [ "alice" ];
  stateDir = "/agents/elysian/vms/subhost-l1";
  devEnvPackage = inputs.elysian-realm.packages.${system}.elysian-dev-env;
};
```

On the booted Live-USB, the profile summary is staged at
`/elysian/profiles/nested-dev-env.txt` and `/etc/elysian/nested-dev-env-profile.txt`.
Run the installer helper in dry-run mode first:

```sh
elysian-install-nested-dev-env --target-disk /dev/disk/by-id/<target>
```

After verifying the target disk is not on the M28.6 storage denylist
(`144d:a80a`, `144d:a80c`, `rpool`, `/boot`, `/etc/nixos`, `/var/lib/sbctl`,
`/dev/sdd`), run with explicit confirmation:

```sh
elysian-install-nested-dev-env \
  --target-disk /dev/disk/by-id/<target> \
  --apply --confirm-erase
```

Key generation runs `elysian-dev-env keygen` using a GUI Polkit/askpass dialog
on desktop sessions or a headless TUI passphrase prompt over serial/SSH. No
private keys or passphrases are ever written into `/nix/store`.

## 3. Running Directly via `nix run`

You can invoke the clean-room `elysian-dev-env` CLI on any flake-enabled host
without installing it system-wide:

```sh
# Dry-run keygen preview
nix run github:tyler274/elysian-realm#elysian-dev-env -- keygen --dry-run

# Create a passphrase-encrypted ED25519 keypair (mode 0600 private, 0644 public)
nix run github:tyler274/elysian-realm#elysian-dev-env -- keygen \
  --key-path "$HOME/.ssh/elysian_dev_ed25519"

# Unlock via Polkit-aware ssh-agent and stage the .pub key into runtime seedDir
nix run github:tyler274/elysian-realm#elysian-dev-env -- init \
  --key-path "$HOME/.ssh/elysian_dev_ed25519" \
  --seed-dir /run/elysian-subhost/seed
```

## 4. Single-`sudo` L0 -> Self-Updating L1 -> L2+ Chaos Workflow

Once your NixOS host configuration is switched once (single-`sudo` L0 setup),
day-to-day L1 and L2 operations run unprivileged through Polkit delegation and
loopback SSH:

1. **Check status (read-only):**
   ```sh
   elysian-dev-env status --state-dir /agents/elysian/vms/subhost-l1
   ```
2. **Connect into L1 over loopback SSH:**
   ```sh
   elysian-dev-env ssh --port 2222 --user elysian \
     --key-path "$HOME/.ssh/elysian_dev_ed25519"
   ```
3. **Reset L1 via Polkit (`moe.dabney.elysian.subhost.manage`):**
   ```sh
   elysian-dev-env reset --helper /nix/store/<hash>-elysian-subhost-reset/bin/elysian-subhost-reset
   ```
4. **Self-update L1 from inside L1 (no L0 `sudo`):**
   ```sh
   elysian-dev-env l1-update --flake path:.#subhost-l1 --dry-run
   elysian-dev-env l1-update --flake path:.#subhost-l1
   ```
5. **Run L1-driven L2+ degraded-hardware and power-failure chaos tests:**
   ```sh
   elysian-dev-env l2-chaos --scenario power-loss \
     --target /agents/elysian/vms/subhost-l1/chaos --dry-run
   ```
   Supported scenarios: `power-loss`, `degraded-storage`,
   `flush-interruption`, and `link-flap`.

## Live Nested-L1 Reference Baseline (`Elysia@1fa93d6b` -> `Elysia@c9434aba`)

Measured inside a **virtualized / nested L1 QEMU/KVM guest** (not bare-metal
Cyrene):

| Metric | `Elysia@1fa93d6b` | `Elysia@5edbf152` | `Elysia@c9434aba` | Delta / Speedup |
| --- | ---: | ---: | ---: | --- |
| Boot time | `28.056s` | `16.079s` | - | **`-42.7%`** (`1fa93d6b` -> `5edbf152`) |
| `c_getpid` | `7,489.5 ns` | - | **`60.9 ns`** | **`-99.2%`** (`125.4x` vs fast-path baseline) |
| `c_raw_getpid` | - | - | **`76.3 ns`** | **`100.1x`** vs fast-path baseline |
| `c_stat_proc_self_stat` | `38,370.8 ns` | `20,981.4 ns` | **`19,106.1 ns`** | **`-50.2%` (`2.01x`)** vs `1fa93d6b` |
| `openat2("/run/../run/resolvconf")` | - | `4/4 PASS` | **`OK`** | Virtualized / nested L1 |
| `ip addr/link lo` | - | PASS | - | Virtualized / nested L1 |
| `eth0` link/addr/route | - | PASS | - | Virtualized / nested L1 |
| `/proc/1/stat` | - | `52` fields | - | Virtualized / nested L1 |
| Enumerated PCI devices | `9` | - | - | Virtualized / nested L1 |
| `KVM_CAP_INTERNAL_ERROR_DATA` | `1` | - | - | Virtualized / nested L1 KVM probe |
| `KVM_CAP_NR_VCPUS` | `8` | - | - | Virtualized / nested L1 KVM probe |
| `QEMU_KVM_SMP2_RUNNING` | `OK` | - | - | Virtualized / nested L1 L2 SMP check |

Merged kernel milestones on `Elysia@fb957b24` (post-`c9434aba`, live L1 re-probe
pending): `#424` (`21cfb330`) extends the guarded synchronous `x86_64` syscall
fast path to `getpgrp`, `getpgid(0)`, `getsid(0)`, and `sched_getscheduler(0)`;
`fs-xfs` decomposition (`DAB-3707`) is **complete (`11/11` PRs merged)**:
`#395`, `#403`, `#420`, `#421`, `#425`, `#426`, `#427`, `#430`, `#429`, `#399`,
and `#401`.

## Safety Invariants

- **Zero `/nix/store` secrets:** private keys stay strictly in user-owned
  `~/.ssh/elysian_dev_ed25519` (`0600` private / `0644` public); only validated
  `ssh-ed25519` public keys are staged at runtime into `/run/elysian-subhost/seed`.
- **M28.6 storage denylist:** PCI IDs `144d:a80a` and `144d:a80c`, `rpool`,
  `/boot`, `/etc/nixos`, `/var/lib/sbctl`, `/dev/sdd`, `/tmp`, and `/var/tmp`
  are rejected unconditionally by both NixOS assertions and the Rust CLI.
- **Passphrase hygiene:** `elysian-dev-env keygen` enforces OpenSSH KDF rounds
  (`>= 100`), never passes passphrases on `argv`, and rejects control bytes or
  short passphrases (`< 12` characters).
- **Scoped Polkit authority:** `moe.dabney.elysian.subhost.manage` defaults to
  `auth_admin`, pins `org.freedesktop.policykit.exec.path` under `/nix/store/`,
  and grants `AUTH_SELF_KEEP` only to active local `devUsers` or members of
  `elysian-subhost`.
