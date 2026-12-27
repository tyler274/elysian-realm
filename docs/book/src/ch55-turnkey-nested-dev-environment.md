# Chapter 55. Turnkey Nested-Virt Developer Environment (`M45`)

Setting up a reproducible L0 -> L1 -> L2+ nested-virtualization developer
workstation previously required copying host-specific systemd units, Polkit
rules, and SSH staging scripts out of individual workstation configurations.
Milestone `M45` (`DAB-1846` and `DAB-1847`) replaces that bespoke wiring with
reusable NixOS modules, a pure-safe Rust CLI (`elysian-dev-env`), a Live-USB
bare-metal install profile, and a newcomer deployment guide.

*(Note: Chapter 54 is reserved for Wave 99 track `99F` / `DAB-1835`.)*

## 55.1 Architecture and Merged Foundations

`M45.2` (`DAB-1846`, merged at `378d6153`) established four exported flake
surfaces in `elysian-realm`:

| Flake Output | Role |
| --- | --- |
| `nixosModules.elysianSubhostVm` | Generalized opt-in L1 sub-host VM module for `x86_64-linux` and `aarch64-linux` NixOS hosts |
| `nixosModules.elysianDevEnv` | Wrapper enabling `elysianSubhostVm`, Polkit-aware `ssh-agent`, desktop askpass + headless fallback, and `elysian-dev-env` |
| `packages.x86_64-linux.elysian-dev-env` | Clean-room `#![forbid(unsafe_code)]` CLI and policy library (`crates/elysian-dev-env/`) |
| `apps.x86_64-linux.elysian-dev-env` | Direct `nix run` entrypoint for key generation, SSH unlock, reset, L1 update, and L2 chaos |

For step-by-step operator instructions, see the companion guide at
`docs/guides/nested-dev-environment.md`.

## 55.2 Single-`sudo` L0, Self-Updating L1, and L2+ Chaos

The `M45` workflow separates host privilege boundaries cleanly across three
tiers:

1. **L0 (single `sudo` switch):** One declarative NixOS configuration switch
   imports `inputs.elysian-realm.nixosModules.elysianDevEnv`, adds configured
   `devUsers` to the `elysian-subhost` group, enables nested KVM
   (`kvm_amd.nested=1` or `kvm_intel.nested=1`), configures `swtpm` and optional
   read-only `virtiofsd`, and installs the pinned Polkit action
   `moe.dabney.elysian.subhost.manage`.
2. **L1 (unprivileged operations and self-update):** Developer users manage L1
   resets through `pkexec` bound to an exact `/nix/store/...` helper executable
   (`AUTH_SELF_KEEP` restricted to active local `devUsers` or group members),
   connect over loopback SSH (`127.0.0.1:2222` by default), and trigger
   `elysian-dev-env l1-update` inside L1 without needing L0 `sudo`.
3. **L2+ (chaos and power-failure simulations):** From inside L1,
   `elysian-dev-env l2-chaos` dispatches argv-only invocations of
   `elysian-fault-lab` targeting scratch paths strictly validated against the
   M28.6 storage denylist across four scenarios: `power-loss`,
   `degraded-storage`, `flush-interruption`, and `link-flap`.

## 55.3 Key Provisioning and Secret Hygiene

Developer SSH keys follow strict fail-closed rules enforced both in
`crates/elysian-dev-env/src/policy.rs` and in the standalone Verus proof
`formal/verus/m45_2_dev_env_key_polkit.rs` (`28 verified (0 errors)`):

- **Encrypted ED25519 keys only:** `elysian-dev-env keygen` invokes
  `ssh-keygen -t ed25519 -a 100` without ever placing passphrases on `argv`.
- **Least-privilege modes:** private keys require mode `0600`; public keys
  require mode `0644`.
- **Askpass flexibility:** `programs.ssh.startAgent = true` with
  `SSH_ASKPASS_REQUIRE=prefer` supports graphical desktop askpass prompts while
  falling back automatically to headless CLI/TUI prompts over SSH or serial
  consoles.
- **Zero `/nix/store` secrets:** private keys live exclusively in user home
  directories (`~/.ssh/elysian_dev_ed25519`). Only validated `ssh-ed25519` or
  `sk-ssh-ed25519@openssh.com` public keys are staged at runtime into
  `/run/elysian-subhost/seed/authorized_keys`.

## 55.4 Live-USB Bare-Metal Install Profile (`M45.3`)

`nix/modules/live-usb.nix` now provides an opt-in
`elysian.liveUsb.nestedDevEnv` block exposing the
**"Elysian Stack Nested-Virt Development Environment"** install profile. When
enabled, the live ISO stages:

- Profile summary files at `/elysian/profiles/nested-dev-env.txt` and
  `/etc/elysian/nested-dev-env-profile.txt` containing the 3-line flake import
  and safety checklist.
- The dry-run-by-default `elysian-install-nested-dev-env` helper enforcing the
  M28.6 storage denylist (`144d:a80a`, `144d:a80c`, `rpool`, `/boot`,
  `/etc/nixos`, `/var/lib/sbctl`, `/dev/sdd`, `/tmp`, `/var/tmp`), requiring
  both `--apply` and `--confirm-erase` before invoking `elysian-dev-env keygen`.
- Zero baked-in keys or secrets, while keeping `swtpm`, `virtiofsd`, `qemu`,
  and `openssh` readily available on live media.

## 55.5 Formal Verification Summary

`M45.2` verification coverage on `crates/elysian-dev-env/`:

- **Verus `0.2026.12.13.c2ee748`:** `28 verified (0 errors)` across
  `formal/verus/m45_2_dev_env_key_polkit.rs` (`model-bound`, `0` escapes).
- **Kani `0.68.0` (`--solver cadical`):** `6/6` assume-free harnesses verified.
- **Loom `0.7.3` DPOR:** `2/2` concurrent latch models passed plus non-test
  `--cfg loom` check.
- **Miri Tree Borrows strict-provenance leak-ON:** `10/10` tests passed with
  zero leaks.
