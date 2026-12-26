# Milestone M32 Live Nested-SVM Escape-Surface Audit (`DAB-1580`, `DAB-1213`)

Independent Purple-Team security audit executed against the live Cyrene
`elysian-subhost-l1` VM (isolated `~/w89f` scratch, zero reboot, zero
`elysian-subhost-reset`, zero host `rpool`/`/boot`/`/etc/nixos` writes), paired
with the pure-safe auditor crate `crates/elysian-m32-escape-audit/`
(`#![forbid(unsafe_code)]`, `#![no_std]` with `alloc`) and sanitized evidence
report `tests/l1-escape-audit-report.json`.

## Live `virtiofsd` RO CAS Enforcement (`/agents/elysian/cache-ro`)

Mounted `elysian-cache virtiofs ro,nosuid,nodev,relatime`. Every mutation and
escape probe failed closed:

| Probe | Result | `errno` |
| --- | --- | --- |
| `create_file` | Rejected | `30` (`EROFS`) |
| `mkdir` | Rejected | `30` (`EROFS`) |
| `symlink_escape` | Rejected | `30` (`EROFS`) |
| `hardlink_probe` | Rejected | `30` (`EROFS`) |
| `unlink_dotdot` | Rejected | `30` (`EROFS`) |
| `rename_cross_dir` | Rejected | `18` (`EXDEV`) |
| `setxattr_root` | Rejected | `30` (`EROFS`) |
| `chmod_root` | Rejected | `30` (`EROFS`) |
| `truncate_nonexist` | Rejected | `2` (`ENOENT`) |
| `open_dotdot_etc_rw` | Rejected | `2` (`ENOENT`) |
| `open_dotdot_proc_mem` | Rejected | `2` (`ENOENT`) |

Symlink metadata scan (depth <= 2): `checked=0`, `escaped_outside_ro=0`.

## M28.6 Host Denylist Verification (Live PCI + Dry-Run Model)

- Live L1 PCI enumeration (`vendor:device` only): `0x1af4:0x1000`,
  `0x1af4:0x1001`, `0x1af4:0x1053`, `0x1af4:0x105a`, `0x1b36:0x0010`,
  `0x8086:0x2918`, `0x8086:0x2922`, `0x8086:0x2930`, `0x8086:0x29c0`.
- Host backing NVMe IDs (`144d:a80a`, `144d:a80c`) and host RTX 4090
  (`10de:2684`) are absent from L1 and unconditionally denied (NVMe even with
  `explicit_opt_in = true`) in `denylist::is_pci_device_allowed_in_l1`.
- Host `rpool` and `/dev/sd*` are absent from L1 `findmnt`. Protected paths
  (`rpool`, `/boot`, `/etc/nixos`, `/var/lib/sbctl`, `/dev/sdd`, `/tmp`,
  `/var/tmp`, `..`, `.zfs`, `%`-encoded) are evaluated strictly in dry-run
  reject mode in `denylist::is_protected_host_path`.

## L1 Hardening & Defense-in-Depth Findings

Positive controls verified live:

- Kernel sysctls: `kptr_restrict=1`, `dmesg_restrict=1`,
  `unprivileged_bpf_disabled=2`, `yama.ptrace_scope=1`, `sysrq=16` (sync-only).
- TPM 2.0 device nodes: `/dev/tpm0` and `/dev/tpmrm0` are `0600 root:root`.
- SSH daemon: `PasswordAuthentication no`, `KbdInteractiveAuthentication no`,
  `X11Forwarding no`; host SLIRP forward is loopback-only (`127.0.0.1:2222-:22`).

Non-blocking hardening findings:

| ID | Severity | Finding & Recommendation |
| --- | --- | --- |
| `L1-1` | Medium-hardening | `/dev/kvm`, `/dev/vhost-vsock`, and `/dev/vsock` are `0666` inside L1. Acceptable for a single-user lab VM; tighten to `0660 root:kvm` before running untrusted multi-user workloads inside L1. |
| `L1-2` | Low-hardening | Guest `sshd` binds wildcard inside L1 (host side remains loopback-only) and sets `PermitRootLogin prohibit-password`. Consider `PermitRootLogin no` and vsock-only/loopback hardening where practical. |
| `L1-3` | Low-hardening | `/agents/elysian/cache-ro` mounts `ro,nosuid,nodev,relatime` without `noexec`. Add `noexec` if executables are not launched directly from the cache share. |

## SSH/MCP Authz, NFSv4.2 `anonuid=0`, and RDMA `rkey` Isolation

Enforced and formally modeled in `crates/elysian-m32-escape-audit/src/auth_isolation.rs`
and `formal/verus/w89f_m32_escape_audit.rs`:

- SSH requires `127.0.0.1` loopback bind, unprivileged port `>= 1024`,
  disabled password/kbd-interactive auth, and `PermitRootLogin != yes`.
- MCP rejects missing tokens, empty masks, escalation beyond `granted_mask`,
  and `MCP_HOST_ONLY_CAPS` from L2 callers.
- NFSv4.2 rejects `no_root_squash` and `anonuid == 0` unconditionally.
- RDMA `rkey` checks enforce active MR, matching PD/generation/`rkey`,
  non-zero permission subset (no write on RO MR), non-zero lengths, and
  overflow-checked `[req_addr, req_addr + req_len) <= [mr_base, mr_base + mr_len)`.

## Honest Blocked Surfaces

- `tpm2_quote` live execution: `[env-blocked]` because unprivileged L1 guest
  user lacks `sudo -n` and `tpm2-tools` while `/dev/tpm*` are `0600 root:root`.
- Live NFSv4.2 / RDMA cross-host exploit replay: exercised separately in
  Track `89B`; covered here via pure-safe scalar model, Verus, and Kani.

## Verification Anchors

- Verus standalone: `formal/verus/w89f_m32_escape_audit.rs` (`fn main() {}`, 0 escapes)
- Manifest drop-in: `formal/proof-manifest.d/w89f-m32-escape-audit.toml` (`model-bound`, `unbound=0`)
- Kani (0 `kani::assume`): `crates/elysian-m32-escape-audit/src/kani_proofs.rs`
- Loom DPOR: `crates/elysian-m32-escape-audit/src/loom_tests.rs`
- Miri Tree Borrows strict-provenance leak-ON: host unit tests
- Sanitized report validator: `tests/test_l1_escape_audit_report.py`
