# Milestone M35 Independent Purple-Team Security Audit

`Refs DAB-1651`, `Refs DAB-1213`.

Strict separation-of-duties adversarial security audit across Wave 94 Phase 1
(`94A`-`94D`) on `tyler274/elysian-realm` `main` (`81a59768`), paired with the
pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` auditor crate
`crates/elysian-m35-audit/` and standalone Verus proof
`formal/verus/m35_audit_invariants.rs`.

## 1. Audited Deliverables & Clean-Room Scan

| Track | PR | Merge SHA | Scope | `unsafe` | `kani::assume(` | `shell=True` |
| --- | --- | --- | --- | ---: | ---: | ---: |
| `94A` | `#350` | `81a59768` | `elysian-l1-ci-runner`, `nix/modules/l1-selfhosted-ci.nix` | `0` | `0` | `0` |
| `94B` | `#348` | `4bcfb2e6` | `elysian-degraded-soak`, `scripts/run-degraded-soak.py` | `0` | `0` | `0` |
| `94C` | `#347` | `ab5cebc2` | `elysian-release-guard::crates_io_burst`, `scripts/crates_io_burst_publish.py` | `0` | `0` | `0` |
| `94D` | `#351` | `d3900fe1` | `elysian-cutover-preflight` | `0` | `0` | `0` |

Total scanned: **`13` source files**, **`0` `unsafe`**, **`0` `kani::assume(`**,
**`0` `shell=True`**, **`0` em dashes**. The two `unsafe` regex hits were
doc-comment prose (`"unsafe characters"`, `"configuration unsafe"`).

## 2. Resolved Blocking Issues During Phase 1 Review

- **`94A` (`#350`, resolved in `d6e319f8`)**: Initial `nix/modules/l1-selfhosted-ci.nix`
  assertions accepted `agents/elysian/ci-evil` (missing trailing `/` / equality
  guard) and traversal/double-slash entries in `roCachePaths`
  (`/agents/elysian/../../var/lib/sbctl`, `//boot`). Fixed to require exact
  prefix equality/`/`, reject `..` and `//`, require absolute non-root
  `roCachePaths`, block `/dev/nvme` and `/dev/sd`, and match `baseSnapshotTag`
  against `^[A-Za-z0-9_-]{1,64}$`.

## 3. Non-Blocking Hardening Findings (`M35-1`..`M35-5`)

Zero open blocking defects remain. Five concrete non-blocking items are tracked
for follow-up:

- **`M35-1` (`94A`)**: `elysian-l1-ci-runner::validate_job_id` allows a leading
  `-` (safe after `/` in `clone_ds` and `mount_dir`, recommend disallowing for
  defense-in-depth). `prepareScript` checks leaf `[ -L "$mount_dir" ]` but not
  parent `workRoot` symlink status.
- **`M35-2` (`94B`)**: `elysian-degraded-soak::run_fs4_crash_replay` reuses one
  synthetic disk path string across all 4 filesystems; live VM fault injection
  remains `vm_or_hardware_gated`.
- **`M35-3` (`94C`)**: `scripts/crates_io_burst_publish.py` should validate
  `name`/`version` in `is_already_published`/`publish_with_retry` against the
  same identifier allowlist as Rust (reject leading `-`, `/`, `..`), and narrow
  `"429" in low` to word-bounded HTTP/status context to avoid spurious retries
  on compiler diagnostics containing `429`.
- **`M35-4` (`94D`)**: `elysian-cutover-preflight::is_pool_allowed` is
  case-sensitive on `"rpool"` (allowing `"RPOOL"`), and `check_zfs_rollback`
  bounds `target_gen <= MAX_ZFS_GEN` without bounding `active_gen`. Both
  tightened variants are verified in `elysian-m35-audit`.
- **`M35-5` (Cross-track boundaries)**: Live L1 ZFS-delegated multi-runner soak,
  live VM/bare-metal fault injection, live crates.io OIDC/token publishing, and
  3-device physical firmware cutover all remain honestly marked
  `[hardware-blocked]` / `vm_or_hardware_gated`.
