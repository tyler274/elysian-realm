# Chapter 56. Pure-Rust VMM Parity, Control Plane, and Audit (`M46`)

Milestone `M46` replaces ad-hoc hypervisor glue with clean-room,
`#![forbid(unsafe_code)]`, `MIT OR Apache-2.0` Rust device models, an
authenticated Unix-socket RPC control plane, and an opt-in NixOS backend selector
(`services.elysianSubhostVm.backend = "elysian-vmm"`).

## 56.1 Composed Architecture

| Crate | Responsibility |
| --- | --- |
| `elysian-vmm-faultblk` | Deterministic fault-injectable block storage with power-cut rollback |
| `elysian-vmm-seedfat` | Read-only GPT+FAT32 seed image synthesizer with strict `authorized_keys` checks |
| `elysian-vmm-usernet` | Unprivileged userspace NAT switch with loopback SSH `hostfwd` |
| `elysian-vmm-nvme` | Virtual NVMe 2.0 controller with `0xFFFF_FFFF` MMIO poison and surprise-pull abort |
| `elysian-vmm` | Unified VMM composition, `0600` Unix-socket RPC server, and M28.6 validation |
| `elysian-vmm-parity` | `rutabaga_gfx` GPU, xHCI USB, SMM `pflash` parity models, audit evaluator, and benchmarks |

## 56.2 Security Boundaries

- **M28.6 storage denylist:** Protected host NVMe IDs (`144d:a80a`,
  `144d:a80c`), `rpool`, `.zfs`, `/boot`, `/etc/nixos`, `/var/lib/sbctl`,
  `/dev/sdd`, `/tmp`, `/var/tmp`, and `/nix/store` are unconditionally rejected
  (ASCII case-insensitive prefix checks).
- **Authenticated RPC:** `elysian-vmm` enforces constant-time 32-byte bearer
  token authentication, `0600`/`0400` token files opened with
  `O_NOFOLLOW | O_NONBLOCK` and post-open `(dev, ino)` verification, socket
  parent checks forbidding world access bits (`mode & 0o007 == 0`), bounded
  `1024`-byte lines, and an absorbing 8-failure lockout.
- **Absorbing detach and tamper resistance:** `NVME_SURPRISE_PULL`,
  `NVME_HOT_UNPLUG`, `gfx::detach`, `xhci::surprise_detach`, and
  `pflash::lock_down` are modeled as irreversible transitions in single-word
  atomic latches while preserving clean `SHUTDOWN` exit semantics.

## 56.3 Audit Status and Zen 5 Release Measurements

Full 4-point audit details live in
[`docs/security/m46-vmm-parity-audit.md`](../../security/m46-vmm-parity-audit.md),
and measured Zen 5 (`AMD Ryzen 9 9950X3D`) release timings live in
[`docs/benchmarks/m46-vmm-parity-zen5.md`](../../benchmarks/m46-vmm-parity-zen5.md).

- `M46-A1` (storage denylist, RPC confinement, loopback `hostfwd`): `PASS`.
- `M46-A2` (GPU capset allowlist, overflow checks, xHCI DMA bounds): `PASS`.
- `M46-A3` (SMM `pflash` write gating and lock-down latch): `PASS`.
- `M46-A4` (live KVM vCPU ioctl boot, real GPU passthrough, host USB silicon):
  `DEFERRED_HARDWARE`.

Steady-state policy checks in `--release` measure `2.46 ns/op` (`gfx`),
`2.15 ns/op` (`xhci`), `1.31 ns/op` (`pflash` SMM gate), and `0.65 ns/op`
(`pflash` post-lockdown denial).
