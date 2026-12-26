# Milestone M30 Independent Purple-Team Security Audit (DAB-1491)

Threat model and formal verification baseline covering all five Milestone M30
storage and virtualization bridge surfaces under the faulty/malicious hardware
threat model (`DAB-1213`).

## Executive Scope

This audit is authored independently of Tracks `82A` through `82D` and paired
with the pure-safe (`#![forbid(unsafe_code)]`) auditor crate
`crates/elysian-storage-bridge-audit/` and the standalone Verus model
`formal/verus/m30_nfs_rdma_delegation_security.rs`.

## Attack Surface Matrix

| Surface | Owner Track | Threat Vectors Audited | Enforcing Guard |
| --- | --- | --- | --- |
| Flake consolidation | `82A` (`DAB-1487`) | Secret paths (`/var/lib/sbctl`, `/etc/nixos/`, `pat.token`), private key PEM headers, hardcoded drive serial / `by-id` leaks | `flake_leak::scan_nix_content` (redacted findings, never echoes secrets) |
| ZFS host-to-VM delegation | `82B` (`DAB-1488`) | `rpool`, `/boot`, `/etc/nixos`, `/var/lib/sbctl`, `/dev/sdd`, `.zfs/..`, `%2e%2e`/`%2f`/`%5c`/`%00`, symlink escapes, key files, RW on RO CAS or snapshots | `zfs_audit::validate_zfs_access` / `is_zfs_access_allowed` |
| L1 `0bda:9210` NVMe provisioning | `82C` (`DAB-1489`) | Wrong-device format targeting `144d:a80a`/`144d:a80c`, `rpool`/`/dev/sdd`/`/boot`, missing sentinel, virtual image escaping `/agents/elysian/vms/`, `ashift < 12` | `l1_provision_audit::validate_l1_provision_target` / `is_l1_format_permitted` |
| NFSv4.2 transport | `82D` (`DAB-1490`) | Export-root escape (including sibling-prefix `/ci2` and `..`/encoding tricks), `root_squash`/`all_squash` bypass, stale boot-epoch `stateid`, `seqid` replay/wrap, forged opaque token | `nfs_audit::validate_export_path`, `effective_uid`, `is_stateid_valid` |
| RDMA MR / `rkey` safety | `82D` (`DAB-1490`) | Inactive/deregistered MR (UAF), stale generation reuse, cross-PD access, mismatched `rkey`, RO-to-RW permission escalation, zero-len or wrapping `addr + len` OOB | `rdma_audit::validate_rdma_access` / `is_rdma_access_valid`, `AtomicAuditLedger` |

## Cross-Track PR Security Review Status

PRs for Tracks `82A` through `82D` were not yet submitted at the time this
audit baseline was opened. Each PR will receive an independent Purple-Team
review before merge when its author tags `@browser-qa`.

| Track | Ticket | Status |
| --- | --- | --- |
| `82A` | `DAB-1487` | Pending PR submission |
| `82B` | `DAB-1488` | Pending PR submission |
| `82C` | `DAB-1489` | Pending PR submission |
| `82D` | `DAB-1490` | Pending PR submission |

## Formal & Dynamic Proof Anchors

- **Verus** (`formal/verus/m30_nfs_rdma_delegation_security.rs`, standalone `fn main() {}`, 0 escapes): 24 `proof fn`s covering ZFS, L1, NFSv4.2, RDMA, and non-vacuity witnesses.
- **Kani** (`crates/elysian-storage-bridge-audit/src/kani_proofs.rs`, 0 `kani::assume`): 4 symbolic harnesses over all 4 pure scalar security kernels.
- **Loom DPOR** (`crates/elysian-storage-bridge-audit/src/loom_tests.rs`): concurrent `AtomicAuditLedger` causal visibility and zero lost updates.
- **Miri** (Tree Borrows, strict provenance, leak detection ON): host unit suite across all 5 audit modules.
- **Manifest:** `formal/proof-manifest.d/m30-5-storage-audit.toml` (`binding = "model-bound"`, `unbound = 0`).

## Hardware & License Boundaries

- Strictly clean-room `MIT OR Apache-2.0`; zero GPL/CDDL source code copied.
- Zero hardcoded drive serials or secret values anywhere in code, tests, or docs.
- Never modifies `/home/luluco/code/*`, `/etc/nixos`, `/boot`, `/var/lib/sbctl`, or `/dev/sdd`.
