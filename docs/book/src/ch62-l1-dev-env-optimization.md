# Chapter 62. L1 Dev-Environment Optimization, Self-Update, and Rollback (`M52`)

Milestone M52 eliminates the main performance and usability bottlenecks on the
nested `uefi-philia093` Elysia L1 development environment, introduces narrow
passwordless maintenance helpers for in-L1 updates, and validates the live boot
path end-to-end against an isolated `127.0.0.1:2223` QEMU/KVM instance.

## 62.1 Milestone M52 Tracks (`M52.1`-`M52.5`)

| Track | Repository / PR | Highlight |
| --- | --- | --- |
| `M52.1` (`DAB-3448`) | `tyler274/Elysia#253` (`3b25e0b5`) | Idle poll reaping and epoll/pipe wakeup cleanup |
| `M52.2` (`DAB-3449`) | `tyler274/Elysia#256` | Real `/proc`, `statfs`, and `sched_getaffinity` (`nproc`) reporting |
| `M52.3` (`DAB-3450`) | `tyler274/Elysia#255` (`ac152181`) | NVMe GPT partition nodes, `/dev/disk/by-label`, FAT32 RW, `virtiofs`/SLIRP wiring |
| `M52.4` (`DAB-3451`) | `tyler274/elysian-realm#437` (`fbb60a86`) | `elysian-l1-self-update`, SSH mux defaults, and `elysia-prev` design |
| `M52.5` fix #1 (`DAB-3452`) | `tyler274/Elysia#259` (`f1c7f169`) | `fs-tmpfs` `MAX_BLOCKS` (`512 -> 65_536`), idle wakeup re-check, `net-fw` `max_per_src_ip` (`16 -> 32`) |
| `M52.5` fix #2 (`DAB-3452`) | `tyler274/Elysia#260` (`3886926a`) | Magic-link bind mounts (`dbus-broker`), volume-label priority, `.`/`..` links, POSIX `S_ISUID`/`S_ISGID` + per-mount `MS_NOSUID` |
| `M52.5` (`DAB-3452`) | This chapter | Narrow `sudoers`, `elysian-boot-mount`, `/boot` guard in `elysian-l1-self-update`, live L1 benchmark & audit |

## 62.2 In-L1 Self-Update Hardening

In `nix/subhost-l1-system.nix`:

- `security.sudo.extraRules` grants `NOPASSWD` to `elysian` strictly for five
  explicit absolute paths (`elysian-l1-self-update`, `nixos-rebuild`,
  `systemctl`, `mount`, `umount`). No blanket `ALL` rule is permitted.
- `systemd.services.elysian-boot-mount` runs as a `oneshot` (`RemainAfterExit`)
  unit gated by `ConditionPathExists = "/dev/disk/by-label/ESP"`, mounting
  `/dev/disk/by-label/ESP` read-write onto `/boot` even when
  `systemd-fstab-generator` omits `/run/systemd/generator/boot.mount`.
- `elysian-l1-self-update` (`--kernel-efi` mode) includes `pkgs.util-linux` and
  fails closed unless `mountpoint -q /boot` succeeds after mounting
  `/dev/disk/by-label/ESP`, before creating or swapping any EFI files.

## 62.3 Live L1 Benchmark Summary

On the isolated `127.0.0.1:2223` `uefi-philia093` L1 VM (`Elysia@3886926a`,
`-smp 8 -m 16384M`, full table in
`docs/benchmarks/m52-l1-dev-env-optimization.md`):

- **Host QEMU idle CPU**: **`4.80%`** (10s `/proc/<pid>/stat` sample; **`2.40%`** settled 5s) vs ~`800%` baseline.
- **Idle `/proc/elysia_perf` rates**: **`909.5` syscalls/s** and **`46.0` VFS ops/s** (2s delta including guest shell overhead) vs ~`84,000` syscalls/s baseline.
- **Fidelity**: `nproc = 8`, `df -h /` reports `ext4 32G (14G used, 17G avail, 46%)`, `df -i /run` reports `4718087` free inodes (`1%`), `/boot` mounted `rw` (`fat32fs`), `0` `<defunct>` zombies, `9/9` core units `active`, `ELYLD_PROBE_OK ... elymalloc=yes`, `ls (uutils coreutils) 0.13.0`.
- **Reboot durability**: QMP reset transitioned `boot_id` from `3cedb775-...` to `5f7ca3d1-...` with `/boot` auto-mounted and `philia093.toml` preserved verbatim (`sshd` listen at `257.4s` Boot 1 / `286.0s` Boot 2).

## 62.4 Remaining Open Follow-Ups

Live testing honestly surfaced follow-ups outside the scope of `M52.5`
(tracked in `docs/benchmarks/m52-l1-dev-env-optimization.md`):

1. `sudo` `use_pty` blocks non-PTY `sudo -n elysian-l1-self-update` (`unable to allocate pty: No such device`).
2. `net-fw` dropped IPv4 TX frames after ~8 repeated SSH logins from `10.0.2.2`, preventing the 20-rapid warm `ControlMaster` latency loop.
3. Boot/SSH latency (`257-286s` to `sshd`, ~`55-65s` cold SSH), `df -h /boot` reporting `100%` on `fat32fs`, missing guest probe for `vhost-user-fs-pci` (`elysian-cache`), and `7` failed non-core systemd units (`dhcpcd`, `elysian-l1-readiness`, `elysian-l1-seed`, `systemd-machine-id-commit`, `systemd-tmpfiles-clean`, `systemd-update-utmp`, `user@1000.service`).
