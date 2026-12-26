# Milestone M34 Dual-Elysia Multi-Hop Security Audit (`DAB-1635`, `DAB-1213`)

Independent Purple-Team security audit of the merged Wave 93 Milestone M34
stack on `tyler274/elysian-realm` `main` (`07e56259`), paired with the
pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` auditor crate
`crates/elysian-m34-audit/` and standalone Verus proof
`formal/verus/m34_multihop_escape_audit.rs`.

## Audited Merged Tracks

| Track | Ticket | PR | Key Surface Audited |
| --- | --- | --- | --- |
| `93A` | `DAB-1631` | `#340` (`f6f9a291`) | `crates/elysian-l1-selfhost/` (`PhiLia093 -> Elysia` root, `elysia-zfs` `ashift=12`, `ro,nosuid,nodev,noexec`, loopback Ed25519 SSH, live smoke) |
| `93C` | `DAB-1633` | `#342` (`07e56259`) | `crates/elysian-multihop-vfio/` (2-hop M28.6 denylist, nested AMD-Vi vIOMMU revocation, `HostRestoreTrap`, `AtomicMultihopLatch`) |
| `93D` | `DAB-1634` | `#339` (`ff03c26f`) | `scripts/run-dual-elysia-chaos.py` (6 virtual degraded-hardware chaos scenarios, `validate_safe_path`) |

## Resolved Pre-Merge Security Blocker

- **`elysian-realm#339` (`93D`, fixed in `aea56999`)**: initial `validate_safe_path` checked `DENYLIST_PATH_PREFIXES` / `DENYLIST_SUBSTRINGS` only on the raw path string and leaf `is_symlink()`, leaving `//boot/x`, `/./dev/null`, and symlinked parent directories (`sym_to_boot/out.json`) unblocked. Resolved by checking `{lowered, norm, resolved}` and adding regression tests.

## Open Non-Blocking Defense-in-Depth Findings

| ID | Track / Crate | Finding & Recommended Follow-Up |
| --- | --- | --- |
| `M34-1` | `93C` `elysian-multihop-vfio` (`denylist.rs:132`) | `is_protected_boot_mount` normalizes ASCII case and trailing `/` only; callers must canonicalize `//boot`, `/./boot`, and `/../boot` before calling (or adopt `normalize_posix_path_bytes` from `elysian-m34-audit`). |
| `M34-2` | `93C` `elysian-multihop-vfio` (`viommu.rs:200`) | `NestedViommu::map_range` bounds `active_count() < 64` but retains reclaimed entries indefinitely in `self.mappings`; prune or reuse reclaimed slots for long-running loops. |
| `M34-3` | `93C` `elysian-multihop-vfio` (`latch.rs:23`) | `AtomicMultihopLatch::can_restore_word` enforces all 4 revocation bits and `!LATCH_FAULTED`, while FLR completion is gated separately in `HostRestoreTrap::can_restore_to_host`; consider adding an explicit `LATCH_FLR_DONE` bit. |
| `M34-4` | `93A` `elysian-l1-selfhost` (`config.rs`) | `validate_ed25519_key` accepts synthetic `>= 16`-byte blobs for unit tests; live integration must also validate via `elysian-sovereign-ssh::validate_ed25519_pubkey_blob`. |
| `M34-5` | `93A` `scripts/smoke-l1-elysia-root.py` | `status: "pass"` can additionally require `svm_seen and not timed_out and qemu_rc == 0` (all already true/zero in the committed report). |

## Unverified / Hardware-Blocked Scope

- Live physical 2-hop `L0 -> L1 Elysia -> L2 Elysia` passthrough of RTX 4090 (`10de:2684` / `10de:22ba`), AMD Raphael iGPU (`1002:13c0`), RTL9210 (`0bda:9210`), and USB controllers remains `[hardware-blocked]`.
- Live QMP dual-Elysia degraded-hardware fault injection inside booted L1 -> L2 Elysia remains `[env-blocked]` (virtual 6/6 suite verified offline).
