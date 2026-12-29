# Milestone M52 Live L1 Development Environment Optimization & Self-Update Benchmark

Live isolated QEMU/KVM `uefi-philia093` L1 benchmark and self-update durability
audit (`DAB-3452`, Milestone M52.5).

## Test Configuration

- Host: `AMD Ryzen 9 9950X3D` (`32` threads), isolated QEMU `11.1.2` + `swtpm 0.10.1` + `virtiofsd 1.14.0` + `OVMF-202611`.
- Guest image: `nixosConfigurations.subhost-l1.config.system.build.subhostL1Image` (`l1-root.raw`, `32G` sparse / `4.2G` allocated, `-smp 8 -m 16384M`, `nvme` GPT ESP+ext4, `virtio-net` SLIRP `10.0.2.15/24` gw `10.0.2.2`, `127.0.0.1:2223-:22`).
- Pinned inputs:
  - `Elysia`: `3886926a2e3f00008518411729384c6164843e74` (`#252`, `#253`, `#255`, `#256`, `#258`, `#259`, `#260`).
  - `PhiLia093`: `96dd37f9f2a9b344bd43b366a3e962026f9e97cb`.
  - `ElyLD`: `9f4264a88425d2696861e9a78df3cbdadddbe9e3`.
  - `ElyMalloc`: `439b46e7a1a12e7cfee5efcd5c98f65b44f303e1`.

## Before / After Live L1 Measurements

| Metric | Pre-M52 Baseline | M52.5 (`Elysia@3886926a`) | Result |
| --- | --- | --- | --- |
| Host QEMU idle CPU (10s `/proc/<pid>/stat`) | ~`800%` | **`4.80%`** (10s), **`2.40%`** (5s settled) | **~166x-333x reduction** |
| `/proc/elysia_perf` syscall rate (2s delta) | ~`84,000`/s | **`909.5`/s** (`+1819 / 2s`, incl. shell) | **~92x reduction** |
| `/proc/elysia_perf` VFS op rate (2s delta) | unmeasured | **`46.0`/s** (`+92 / 2s`, incl. shell) | Bounded |
| `nproc` / `/proc/cpuinfo` CPUs | `256` | **`8`** | Exact match (`-smp 8`) |
| `df -h /` (`stat -f /`) | synthetic | **`ext4 32G / 14G used / 17G avail (46%)`** | Real ext4 (`4096B`, `8226304` blocks) |
| `df -h /run` / `df -i /run` | `2 MiB` cap (`files_free=0`) | **`tmpfs 18G (2.6G used, 15%)`**, **`4718087` free inodes (`1%`)** | Fixed (`#259`) |
| `/boot` auto-mount (`elysian-boot-mount`) | absent | **`fat32fs on /boot type fat32fs (rw)`** (`active`) | Auto-mounted both boots |
| `<defunct>` zombie threads (`ps aux`) | present | **`0`** | Clean |
| Core units `active` | partial (`journald`/`dbus-broker` loops) | **`9/9` `active`** (`dbus-broker`, `systemd-journald`, `sshd`, `systemd-logind`, `systemd-udevd`, `systemd-timesyncd`, `firewall`, `systemd-random-seed`, `elysian-boot-mount`) | All active, 0 restarts |
| `ElyLD` + `ElyMalloc` probe | N/A | `ELYLD_PROBE_OK pid=672 sys=Elysia rel=7.4.0-elysia arch=x86_64 elymalloc=yes mi_version=0 preload_only=yes alloc_check=ok` | Pass |
| `ls --version` | N/A | `ls (uutils coreutils) 0.13.0` | Pass |
| Device & sysfs nodes | missing | `/dev/nvme0n1{,p1,p2}`, `/dev/disk/by-label/{ESP,nixos}`, `/sys/block/{nvme0n1,nvme0n1p1,nvme0n1p2,zram0}`, `/sys/class/block/*`, `/sys/class/net/eth0` | Pass |
| DNS resolver config | missing | `/etc/resolv.conf`: `nameserver 10.0.2.3` | Configured |
| Narrow `sudo -n -l` | blanket or absent | `NOPASSWD` only on `elysian-l1-self-update`, `nixos-rebuild`, `systemctl`, `mount`, `umount` | Pass |
| Boot 1 `sshd` listen time | N/A | `257.4s` (QMP boot `0s` -> `listen 0.0.0.0:22`) | Recorded |
| Boot 2 `sshd` listen time (post QMP reset) | N/A | `286.0s` (`boot_id` changed `3cedb775...` -> `5f7ca3d1...`) | Durability verified |

## Benchmark Audit (4-Point Check)

1. **Measurement isolation**: Ran on an ephemeral sparse copy of `l1-root.raw` on isolated port `127.0.0.1:2223` with dedicated `swtpm`, `virtiofsd`, and `OVMF_VARS.fd`; live port `2222` and `/agents/elysian/vms/subhost-l1` were never touched.
2. **Cold vs warm separation**: First-boot (`257.4s`, `boot_id=3cedb775-...`) and second-boot (`286.0s`, `boot_id=5f7ca3d1-...`) timings are reported separately. Host QEMU idle CPU was sampled over `10s` (`4.80%`) and `5s` settled (`2.40%`) via `/proc/<pid>/stat` ticks.
3. **Counter provenance**: Syscall and VFS counts came directly from `/proc/elysia_perf` (`syscall: 543636 -> 545455`, `vfs: 18620 -> 18712` over `2s` including the guest `cat`/`grep`/`sleep` invocation; `sched: 12`, `p50_ns=80`, `ring dropped=0`).
4. **Honest unverified gaps**: No numbers are extrapolated or fabricated; failed or blocked live probes are itemized below.

## Live Bugs Discovered During M52.5

Two live-boot regressions caught on `Elysia@ac152181` were fixed and merged before the final capture:

- `tyler274/Elysia#259` (`f1c7f169`): fixed `systemd-journald` crash loop (`fs-tmpfs` fossil `MAX_BLOCKS = 512` -> `65_536` + `statfs()` `files_free = 0`), idle wakeup race (`~800%` -> `6.5%`), and `net-fw` `max_per_src_ip` (`16` -> `32`).
- `tyler274/Elysia#260` (`3886926a`): fixed `dbus-broker` `-ENOPKG` magic-link bind mount, NVMe `/dev/disk/by-label/` volume-label priority (`nixos` + `ESP`), `fs-dev`/`fs-tmpfs` `.`/`..` parent links, and POSIX `S_ISUID`/`S_ISGID` with per-mount `MS_NOSUID` and `SECBIT_NOROOT`.

Remaining open follow-ups observed on the final `Elysia@3886926a` capture:

1. **`sudo` `use_pty` blocks non-PTY `sudo -n elysian-l1-self-update`**: returns `sudo: unable to allocate pty: No such device` (`rc=1`) over non-PTY SSH, preventing live completion of `--kernel-efi` writing `elysia-x86_64-prev.efi` and `systemctl reboot`.
2. **`net-fw` TX drops under repeated SSH connections**: after ~8 SSH logins from `10.0.2.2`, `serial.log` recorded `net: firewall dropped tx frame (ethertype=0x0800, len=1514/918/770/202/54)`, stalling subsequent SSH handshakes and blocking the 20-rapid warm `ControlMaster` benchmark.
3. **Boot & cold-SSH latency**: `sshd` listens at `257.4s` (Boot 1) / `286.0s` (Boot 2); cold SSH logins take ~`55-65s` with `Unhandled x86_64 syscall` notices for `nr=155` (`pivot_root`), `nr=443` (`quotactl_fd`), `nr=251` (`ioprio_set`), and `setsockopt(1, 26)`.
4. **`df -h /boot` free-space reporting**: reports `249M 249M 0 100%` despite `/boot` mounting `rw` (`fat32fs` `statfs` reporting gap).
5. **`philia093.toml` fallback entry**: fresh images list `[entries.elysia]` and `[entries.linux-618-fallback]` without `[entries.elysia-prev]` until added by the installer/update flow.
6. **`systemctl --failed` (`7` non-core units)**: `dhcpcd`, `elysian-l1-readiness`, `elysian-l1-seed` (keys still installed to `/home/elysian/.ssh/authorized_keys`), `systemd-machine-id-commit`, `systemd-tmpfiles-clean`, `systemd-update-utmp`, and `user@1000.service`.
7. **`vhost-user-fs-pci` (`tag=elysian-cache`)**: `virtiofsd` connected cleanly on the host side, but `drivers::virtio` did not emit a guest probe line for `pci:0:5.0`.
8. **Misc non-fatal logs**: `..` lookup errors on `/boot`, `/sys/class/block`, `/sys/class/net`; one `fs_ext4: Unmapped EXT4 error: NoSpace` at `165.1s` during Boot 1 (with `17G` free on `/`).
