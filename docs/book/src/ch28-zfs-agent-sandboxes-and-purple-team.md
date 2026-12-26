# Chapter 28. ZFS Agent Sandboxes, Purple-Team Assurance, and Hardware Threat Modeling

> **Status:** `[In Progress]` (agent sandbox, token broker, and PT-1..PT-4 hardening; local VM/ZFS clone budgets remain `[hardware-blocked: DAB-638]`).

This chapter records the Wave 67 agent-sandbox architecture (`M22`), the Wave
66 through Wave 67 `[M21]` purple-team security hardening sweep across all
stack repositories, the **Faulty and Malicious Hardware Threat Model**
(`DAB-1213`), and the standing **Quad-Pillar Wave Composition Rule**
(`DAB-1209`).

## 28.1. `agents/elysian/*` CoW Sandboxes and Legacy Prefix Migration

Wave 67 Track 67A (`nixos#165`, in flight, `DAB-1191`) renames the legacy
`agents/coda` ZFS hierarchy to `agents/elysian` with zero-lockout encryption
key fallback (`keyFile = "/etc/zfs/keys/agents-elysian.key"` with
`legacyKeyFile = "/etc/zfs/keys/agents-coda.key"` checked before
`zfs load-key`) and introduces a declarative
`modules/nixos/elysian-agent-sandbox.nix` module {{cite:bonwick2003zfs}}:

- Defaults `exposeHostNixDaemon = false` so unauthenticated access to
  `/nix/var/nix/daemon-socket/socket` stays blocked.
- Enforces `0700` host audit directory permissions, a sticky write-only
  `1733` drop-only spool (`audit/spool`), and read-only `0444`
  `/etc/elysian-sandbox/policy.json`.
- Dry-run-first cutover script `cutover-agents-elysian.sh` requires explicit
  `--apply` and root privilege and never destroys existing datasets, snapshots,
  or legacy keys.

Wave 67 Track 67B (`elysian-realm#210`, in flight, `DAB-1192`) adds the
pure-safe (`#![forbid(unsafe_code)]`) `crates/elysian-agent-sandbox` CLI and
coordinator:

- Shell-free direct-`argv` subcommands (`init`, `doctor`, `spawn`,
  `checkpoint`, `rollback`, `diff`, `pool`, `reap`).
- Strict allowlist validation rejecting shell metacharacters, NUL/control
  bytes, `..` traversal, prefix-sibling escapes outside `agents/elysian/`, and
  case-insensitive `.zfs` / `.zfs/snapshot` segments.
- Packed 64-bit `WorkerLease` (`phase: 3`, `tier: 2`, `checkpoint_gen: 24`,
  `slot_gen: 32`) with `Acquire`/`AcqRel` single-CAS transitions, monotonic
  no-downgrade `ContainmentTier` (`ns < microvm < vtl1`), generation-checked
  rollback, ABA `slot_gen` protection, and absorbing `Reaped` state
  (Loom DPOR `3/3`, Miri leak-ON `11/11`, Verus `23 verified (0 errors)`, Kani `5/5`).
- Locked-down OpenSSH client config (`StrictHostKeyChecking yes`,
  `ForwardAgent no`, `ClearAllForwardings yes`, `IdentitiesOnly yes`) for
  Zed Remote-SSH over `AF_VSOCK` (`MIN_AGENT_VSOCK_CID = 100`) and monotonic
  JSON-RPC 2.0 ACP lifecycle hooks.

## 28.2. `L0 -> L1 -> L2` Nested Virtualization Containment

Wave 67 Track 67D (`Elysia#124`, in flight, `DAB-1193`) hardens nested
virtualization agent containment across `oci-sandbox`, `nested-svm`, and
`vmm-nested-multi`:

- Enforces `MAX_NESTED_DEPTH = 2` (`L0 = 0`, `L1 = 1`, `L2 = 2`; `L3+` denied).
- Bounds `GuestQuota` against parent memory/vCPU limits with checked byte
  arithmetic.
- Uses overflow-safe 4 KiB-aligned half-open `NptFrameRange` intervals in
  `validate_l1_l2_npt_disjoint` to guarantee intra-level and strict L1/L2
  frame disjointness.
- Restricts `AF_VSOCK` routes through `VMADDR_CID_HOST = 2`, blocking
  guest-to-guest routing and reserved CID spoofing (`0`, `1`, `2`,
  `u32::MAX`).
- Guards `ActiveL1 <-> ActiveL2` teardown with a lock-free single-winner
  `NestedContainmentGuard` CAS latch.

## 28.3. `elysian-token-broker` and Signing Proxy Contract

Wave 67 Track 67C (`elysian-realm#211`, in flight, `DAB-1196`) adds the
pure-safe `#![no_std]` `#![forbid(unsafe_code)]` module
`crates/elysian-sandbox-policy/src/broker.rs` {{cite:watson2010capsicum}}:

- `verify_peer_identity` binds `SO_PEERCRED` (UID/GID/PID) with
  `SO_PASSPIDFD_THREAD` (non-zero inode and generation) to prevent PID-reuse
  TOCTOU races, and bounds guest `AF_VSOCK` CIDs to `3..u32::MAX`.
- `validate_api_route` enforces short-lived scoped tokens (`1..=900s`,
  overflow-checked expiry, rejects clock rollback) and blocks
  `SCOPE_ADMIN_UNGATE` and `ungate` / `/admin` / `/internal/admin` across the
  full route including query strings under case, double-slash, dot-segment,
  backslash, control-char, and percent-encoding evasion.
- `check_sign_request` blocks force-push, delete, tag operations, protected
  branches (`main`, `master`, `main3`, `trunk`, `release/*`, `refs/tags/*`,
  `HEAD*`), missing DCO 1.1 `Signed-off-by` trailers, and secret material
  (PEM/OpenSSH/PGP private key headers, API token prefixes, and quoted/unquoted
  access-code markers).
- Verified with Loom DPOR (`3/3`), Miri strict-provenance leak-ON (`10/10`),
  Kani zero-`kani::assume` (`8/8`), and direct Verus (`16 verified (0 errors)`).

## 28.4. Turnkey Profiles and Elysian Fields Dogfooding

Wave 67 Track 67E (`elysian-realm#212`, in flight, `DAB-1194`) adds 9
canonical profiles inside `crates/elysian-hw-profiles/src/sandbox_profiles.rs`
plus the stdlib-only CLI `scripts/sandbox-profiles/profiles.py`:

- **`elysian-fields`:** Dogfoods Bevy `0.20.1` + AccessKit,
  `hsr_by_brando` (`hsr-catalog-*`, `hsr-compiler`, `hsr-render`,
  `hsr-audio-mcp`), and `Voicebox` with deterministic headless Lavapipe by
  default and opt-in isolated render-node / Vulkan Venus acceleration.
- **8 core ElyOS repositories:** `elysia-kernel`, `philia093-uefi`,
  `elyld-elymalloc`, `elysian-realm`, `irontomb`, `calibre-voicebox`,
  `elysian-studio`, and `dabney-moe-website`.
- **Warm shared caches & DX budgets:** `agents/elysian/cache/{bevy,shaders,spirv,cargo,nix}`
  and `evaluate_dx_budget` (`spawn < 1000 ms`, `rollback < 200 ms`). Local
  `tempdir` simulation measured `spawn_median_ms = 0.827` and
  `rollback_median_ms = 1.21` (real VM/ZFS clone budgets remain
  `[hardware-blocked: DAB-638]`).

## 28.5. `[M21]` Purple-Team Audit Sweep (PT-1 through PT-4) and 8-Vector Audit

Wave 67 executed authorized, non-destructive local-sandbox purple-team audits
across every stack repository, pairing every defect fix with regression tests
and formal proofs:

| Track / PR | Status | Repository & Scope | Key CVE/CWE Classes Closed |
| --- | --- | --- | --- |
| **PT-1** (`Elysia#120`) | In flight | `procfs`, `process_vm`, `kmsg` | `CWE-200` unauthenticated `/proc/<pid>/{maps,exe,cwd,root}` leak; `CWE-190`/`CWE-226` `process_vm` `iovec` validation and bounce-buffer zeroization; `kmsg` kptr bypasses. |
| **PT-1 Follow-up** (`Elysia#123`) | In flight | `ptrace`, `/proc/kdebug` | `CWE-863` unconditional partition-first `ptrace` check; `/proc/kdebug` tightened `0o444 -> 0o400` and scoped per partition. |
| **PT-2** (`Elysia#121`) | In flight | `bpf`, `oci-sandbox` | 7 verifier, `callx`, and TOCTOU defects. |
| **PT-3** (`ElyLD#30`, `8b498f3d`) | **Merged** | `elyld-elf`, `elyld-scripts`, `elyld-pe`, `elyld-wasm` | `SHF_COMPRESSED` `ch_size` OOM/zip-bomb & `SHT_GNU_VERDEF` cap (`65_536`); `K`/`M` wraparound and RAII recursion caps (`128`/`64`/`64`); archive offset truncation; unchecked WASM slice indexing. |
| **PT-3** (`PhiLia093#46`, `8be81dea`) | **Merged** | `eficore/dtbo`, `bls/tuf_metadata`, x86 boot span | FDT `mem_rsvmap` partial-overlap & 16-byte terminator bounds (`is_region_triple_disjoint`); TUF digestless same-version equivocation (`FreezeOrEquivocation`) and unsafe target paths. |
| **PT-4** (`elysian-realm#207`) | In flight | `agent-guardrails`, `book-web-reader`, `elygit*` | `CWE-180` control-char/case `</UNTRUSTED_*>` bypass; `CWE-93` Proto v2 CR/LF/NUL injection; `CWE-88` SSH host/user injection; route smuggling; submodule/bundle injection; Git index OOM, symref depth cap (`16`), and symlink read guard. |
| **PT-4** (`irontomb#74`, `a5fe4fb5`) | **Merged** | `pr.rs`, `shadow.rs`, `auth/mod.rs`, `pr_store.rs` | `CWE-863` cross-PR merge-gate scoping; `CWE-345` rollback SHA-256 & `ParityAuditReport` consistency; `CWE-200` `authorize_admin` before invite/membership probes; cross-PR diff-hunk attachment check. |
| **M21.5** (`ElyMalloc#29`, `9b10c174`, `v3.8.2`) | **Merged** | `options.rs`, `heap.rs` | **EM-1** (`CWE-362`): 3-state `AtomicU8` `options::init()` closing concurrent zero-option reads; **EM-2**: `maybe_retire()` upgraded to `Ordering::Acquire` + Loom DPOR coverage. |
| **M22.5 Phase 1** (`elysian-realm#209`) | In flight | `elysian-oci-oracle`, `scripts/sandbox-escape-audit/` | Read-only 8-vector escape audit harness (`nix-daemon` socket, ZFS/`.zfs/snapshot`, confinement gates, SSRF, `pod.sock` auth, nested-virt depth, GPU/DRM isolation, resource quotas) with failure-dominating `AtomicAuditLatch`. |

Read-only inspection of the live `container@mole-agent` unit during `M22.5`
Phase 1 (`#209`) confirmed active `PRIVATE_NETWORK=1`, `PRIVATE_USERS=655360`,
`DevicePolicy=closed`, `CPUQuota=1600%`, `MemoryHigh=20G`, `MemoryMax=24G`,
while candidly recording gaps: world-rw host `/nix/var/nix/daemon-socket/socket`
(not currently bound), rw spool mount pending sticky `1733`, and missing
explicit seccomp/Landlock/`io_uring`/eBPF/vsock/`pod.sock` attestations.

## 28.6. Faulty and Malicious Hardware Threat Model (`DAB-1213`)

Every external or peripheral hardware device, DMA engine, PCIe/USB/Thunderbolt
endpoint, and firmware table is treated as **potentially faulty or actively
malicious** to DO-178C / ISO-26262-grade safety standards:

1. **MMIO polling and bus faults:** Strictly bounded polling loops only;
   reject `0xFFFF_FFFF` and `0xFFFF_FFFF_FFFF_FFFF` hot-unplug / bus-fault
   reads without spinning indefinitely.
2. **Copy-once DMA validation:** Bounce and validate DMA descriptors with
   copy-once reads to eliminate rogue-device double-fetch TOCTOU (`CWE-367`).
3. **IOMMU, BAR, ECAM, ACPI, and FDT boundaries:** Strict default-deny,
   overflow-free, half-open disjointness and alignment validation (as enforced
   in `PhiLia093#46` `is_region_triple_disjoint` and `Elysia#124`
   `validate_l1_l2_npt_disjoint`).
4. **Fault containment:** IRQ storm rate-limiting and MCE/ECC poison-page
   quarantine that fail closed and never return poisoned memory to allocators.
5. **Proof obligation:** Backed by Verus {{cite:lattuada2023verus}}, Loom
   DPOR, Kani (zero `kani::assume`) {{cite:kroening2014cbmc}}, and Miri Tree
   Borrows leak-ON {{cite:villani2025treeborrows}}.

## 28.7. Standing Quad-Pillar Wave Composition Rule (`DAB-1209`)

Codified in `tyler274/agent-skills#6` (`9020348a`, extended by `DAB-1209` /
`DAB-586`), every engineering wave must compose four concurrent pillars:

1. **Feature and Linear backlog tracks:** Planned roadmap milestones tied to
   explicit tickets.
2. **Dedicated purple-team audit track:** Authorized, non-destructive local
   sandbox testing covering core surfaces and newly introduced fast paths,
   with 4-tool non-regression proofs.
3. **Independent performance profiling and optimization track:** Measured
   before/after benchmarks on representative workloads, gated by the
   **Security-Invariant Preservation Audit** (guard equivalence, happens-before
   ordering with Loom DPOR, bounded caches/pools and ABA safety, full
   overwrite/zeroization on in-place reuse).
4. **Dedicated docs, benchmarks, READMEs, and book sync track:** Keeps
   `docs/book/`, appendices, `README.md`, `ROADMAP.md`, and published
   benchmark tables synchronized with verified measurements so documentation
   never drifts.
