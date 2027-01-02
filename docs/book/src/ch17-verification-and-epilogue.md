# Chapter 17. Formal Verification, Oracles & Metrics

> **Status:** `[Shipped]` (four-tool verification pipeline and monotonic ratchets).

Elysia treats verification as a continuously enforced engineering contract
rather than a one-time audit {{cite:hawblitzel2015ironfleet}}. Every pull
request must preserve (or strictly improve) both the safe-code share of the
kernel and the counts of machine-checked proofs, bounded model checks,
concurrency schedules, and undefined-behavior tests.

## 17.1. Proof-Carrying & Ratcheted Assurance

Drawing on proof-carrying code {{cite:necula1997pcc}}, finite-dimensional
complexity, geometry, and placement certificates are verified by small
`#![forbid(unsafe_code)]` checkers outside the kernel TCB. Any unverified
producer heuristic falls back conservatively to safe defaults and may never
weaken hard-RT or isolation guarantees.

Two version-controlled manifests enforce monotonic progression in CI:

- **`formal/tcb-ratchet.json`:** Enforces set monotonicity of `forbid_crates`
  plus non-decreasing crate and production-line safe-code shares.
- **`formal/proof-ratchet.json`:** Enforces non-decreasing counts across Verus,
  Kani, Loom, and Miri while requiring a written justification for every
  detected verifier escape (143 approved `kani::assume` entries totaling 156
  sites, and zero Verus escapes at the recorded baseline).

## 17.2. Recorded Assurance Snapshot

| Assurance Layer | Recorded Count | Notes |
| --- | --- | --- |
| Verus proof functions | <!-- METRIC:verus_proof_fns -->417<!-- /METRIC:verus_proof_fns --> | Linear ghost-type SMT proofs {{cite:lattuada2023verus}} |
| Kani bounded harnesses | <!-- METRIC:kani_harnesses -->726<!-- /METRIC:kani_harnesses --> | CBMC backend {{cite:kroening2014cbmc}} |
| Loom concurrency tests | <!-- METRIC:loom_tests -->57<!-- /METRIC:loom_tests --> | Exhaustive interleaving checks |
| Miri Tree Borrows tests | <!-- METRIC:miri_tests -->1513<!-- /METRIC:miri_tests --> | Plus <!-- METRIC:miri_doctests -->24<!-- /METRIC:miri_doctests --> doctests {{cite:villani2025treeborrows}} |
| Miri doctests | <!-- METRIC:miri_doctests -->24<!-- /METRIC:miri_doctests --> | Executable documentation checks |
| Pure-safe crate share | <!-- METRIC:forbid_crate_pct -->94.0%<!-- /METRIC:forbid_crate_pct --> | <!-- METRIC:forbid_crate_count -->110<!-- /METRIC:forbid_crate_count --> crates in `forbid_crates` |
| Pure-safe LOC share | <!-- METRIC:forbid_loc_pct -->72.1%<!-- /METRIC:forbid_loc_pct --> | Target: <!-- METRIC:tcb_target_pct -->88%<!-- /METRIC:tcb_target_pct --> |

Reproduce this snapshot offline with:

```sh
python3 -B scripts/sync-metrics.py --check
python3 -B scripts/sync-citations.py
python3 -B scripts/mdbook-cite.py --check
```

## 17.3. Differential Oracle Portfolio

Host-side proofs verify internal consistency; differential oracles check
external compatibility against unmodified reference implementations:

| Oracle | Reference Baseline | Primary Surfaces Checked |
| --- | --- | --- |
| OpenZFS parity (`zdb` / `zstream` / ZTS) | OpenZFS `2.4.5` | Pool labels, MOS/ZAP, ACLs, bookmarks, `DRR_*` streams |
| `elysian-net-oracle` | Linux Netlink + OpenSSH | `nftables` batches, `genetlink` WireGuard, RFC 4253 / ML-KEM-768 SSH |
| `elysian-stage1-preflight` & `elysian-stage1-oracle` | Host read-only + Stage 1 guest | KVM/SVM, IOMMU, NVMe, TPM2, Secure Boot, `zswap` |
| `elysian-stage2-oracle`, `elysian-oci-oracle`, `elysian-nested-virt-oracle`, `elysian-isolation-audit` | Headless QEMU/OVMF/`swtpm` + self-checks | Multi-dataset ZFS, rootless OCI, nested SVM/VMX, `am-i-isolated` / `cve-tarmageddon` |
| `elysian-hw-p16-gen2-oracle` & `elysian-hw-surface-arm64-oracle` | 3-device reference hardware matrix | ThinkPad P16 Gen 2 (`21FA002TUS`) & Surface Pro 11 (`X1E80100`, `denali-oled`) alongside **Cyrene** (Zen 5 + RTX 5090) |
| `elysian-cyrene-vm-e2e` (`#45`, `DAB-675`), `cyrene-vm-e2e-soak` (`#61`, `DAB-681`), `cyrene-bootnext-preflight` (`#62`, `DAB-638`), `elysian-cyrene-preflight` (`#46`) | Headless QEMU `q35` + enforcing OVMF/`swtpm` + read-only host probes | 6-stage dual-NVMe LiveUSB-to-ZFS-mirror Secure Boot reboot E2E, soak, Stage 4a `--bootnext`/rollback, non-destructive preflight |
| `elysian-cuda-p2p-oracle` (`#60`, `DAB-548`) & `elysian-stage4-bench` (`#63`, `DAB-666`) | Standalone P2P/audio & Tier 3 diff-benchmark harnesses | CUDA/`dma-buf` P2P conformance + Qwen3-TTS WAV oracle; Stage 4 PMU/histogram comparison schema |
| `elysian-zpool-compat` (`#52`, `DAB-682`), `zfs-torture` (`#51`, `DAB-678`), `scratch-hw-torture` (`#53`, `DAB-684`) | OpenZFS 2.3+ feature profiles (`agents` 18 / `rpool` 19) & ephemeral images | Read-only/RW mount policy, label anti-clobber, synthetic crash-replay/mirror-heal, multi-lock scratch NVMe/USB probe |
| `thinkpad-p16-oracle` (`#55`) & `rpool-dualboot-gate` (`#56`, `DAB-684`) | Read-only Stage 4B & dual-boot readiness gates | `21FA002TUS` hybrid Intel UHD + RTX 2000 Ada probe; `BootNext`-only `rpool` gate & Hyper-V/KVM/SVM parity |
| `installer-ux-vm` (`#58`, `DAB-683`) & `elysian-book-citations` (`#57`) | WCAG AAA UX rubric & ISO 26324 DOI / source-ref audit | 6-step `elysia-install-gui` SVG/PPM/TUI frames, **RED LOCKED** ZPool visibility, pinned book/paper citations |
| OVMF + `swtpm` boot smoke & `PhiLia093#5` (`DAB-668`) | UEFI / Secure Boot / SBAT / `aarch64` DTB | `PhiLia093` menu, high-contrast AAA, measured handoff, Surface Pro 11 `X1E80100` DTB validator/handoff pack |
| `tests/openssh_interop.rs` & `tests/zdb_elevation_e2e.rs` | OpenSSH & live `zdb` | PQ KEX, key-only auth, sandboxed SFTP, elevation guards |

Each oracle reports skipped hardware gates explicitly rather than masking
missing hardware behind synthetic green exit codes. Bare-metal benchmark and
throughput numbers across the three-device hardware matrix remain unmeasured
until physical runs complete.

### Wave 31–32 Reproducibility & Live Evidence Ledger

| Track / PR | Merge / State | Verified Live / CI Evidence |
| --- | --- | --- |
| `32A-vm-bringup` (`elysian-realm#68`, `DAB-457`/`DAB-632`) | Merged `f0b111ac` | `N=3` clean-slate KVM encrypted ZFS mirror soak: **3/3 PASS** (`70.3s`, `69.3s`, `66.8s`), `9/9` probes/cycle, `10` VT-d IOMMU groups, decoy `agents` anti-clobber SHA-256 `86143bb484476f1b483c1ccc2d9b455db9886254468b50b750ac92e06833d48a` identical pre/post (`anti_clobber_ok: true`), 6 non-blank `1280x800` QMP PNGs |
| `32D-philia-bootmenu` (`PhiLia093#8`, `DAB-647`) | Merged `8d84b9c4` | Live OVMF enforcing Secure Boot + `swtpm` (`4/4` Stage 0 checks), `PHILIA_TABLE_OK`, live TPM2 PCR `5`/`11`/`12` + `TCG2_EVENT` digests, `menu-core` Kani `5/5`, `pure-safe=24618 LOC (93.6%)`, live QMP `h` high-contrast toggle (`LIVE_H_TOGGLE_OK`) |
| `32B-ld` (`ElyLD#8`, `DAB-673`) | Merged `d2460faa` | E2E `N=3` reproducible linking: 3-crate `x86_64-unknown-linux-gnu` (`413.48ms` median, `3/3` `elyld` invocations) plus 2-crate `#![no_std]` UEFI PE32+ for `x86_64-unknown-uefi` (`176.4ms`, `8704` B) and `aarch64-unknown-uefi` (`186.92ms`, `9728` B); `tcb-unsafe-audit.sh` `38014/147046` pure-safe LOC |
| `32B-alloc` (`ElyMalloc#7`, `DAB-672`) | Merged `5c2f8df2` | Live `elymalloc-core` integration (`elymalloc-core-integration/v1`, `all_ok: true`, `realloc_ok: true`, `calloc_zero_ok: true`), baseline drift gate (`frag_bps: 1427/0/0`, `ccd_cut_rank: 2`), Kani `5/5` (`elymalloc-atg-bounds`), Miri `10/10` (`5/5` `elymalloc-atg-bounds` + `5/5` `elymalloc-bench`) |
| `32C-flake-wire` (`elysian-realm#67`, `DAB-655`–`658`/`548`) | Merged `84f6a033` | Flake migration to `PhiLia093`, 6 workspace crates + 9 Nix packages wired, Linux `v7.4` DMA-BUF UAPI alignment |
| `Elysia#30` (`DAB-600`) | Merged `5ae61474` | Pure-safe `#![forbid(unsafe_code)]` `crates/security/security-wire`, `PR_ELYSIA_*` `prctl(2)` dispatch, exit-time `reap_owner_leases`, Firecracker `1.18.0` boot smoke (`[ring3-smoke] ALL TESTS PASSED`) |
| `Elysia#32` (`DAB-546`/`DAB-548`) | Merged `c647b029` | Linux `v7.4` `io_uring` DMA-BUF UAPI parity (`IO_REGBUF_F_DMABUF = 1 << 1`, `IO_REGBUF_IMPORT_ALLOW_DMABUF = 1 << 1`), pure-safe `dmabuf-nvme::dispatch`, Kani `5/5`, Miri `9/9`, Loom `2/2` |

### Wave 33 Live Metrics & Release-Status Addendum

*(The generated `<!-- METRIC:... -->` table in Section 17.2 and
`metrics-snapshot.md` remain pinned to baseline `06461b07` in
`docs/references/metrics.json` until the next `scripts/sync-metrics.py
--kernel-root` regeneration.)*

- **Post-Wave-33 `Elysia` ratchet (`48391d0a` -> `d8d83c41`):** `111/118`
  (`94%`) pure-safe crates, `72.3%` pure-safe LOC share, `731` Kani harnesses
  (`734` pending open `Elysia#38`), `1,556` Miri Tree Borrows tests (`1,559`
  pending open `Elysia#38`), `417` Verus proof functions, `57` Loom concurrency
  tests, and `24` Miri doctests.
- **Lean `4.35.0` CI (`33A`, `Elysia#33`, `2d08e522`, merged):** `26/26`
  theorems verified live (`AtgCyreneCertificate` `16`, `AtgSchedulerCertificate`
  `10`) with zero Mathlib, zero `sorry`/`admit`, `#print axioms` restricted to
  core axioms (`propext`, `Classical.choice`, `Quot.sound`), and `12/12`
  refinement links checked.
- **Unified Assurance Gate (`33C`, `elysian-realm#70`, `29841d84`, merged):**
  Aggregates `48` subprocess oracles plus optional fail-closed
  `elysian-cyrene-live-bringup/v1` `summary.json` ingestion (`total=49`),
  emitting deterministic JSON and Markdown reports.
- **In-flight & queued follow-ups (not yet merged):** `Elysia#38` (`33I.1`,
  Atomic KMS `KmsTable`), `Elysia#37` (`33K`, link sync), `elysian-realm#78`
  (`33L`, `usePhiLia093`), `34D` (`DAB-713`, `philia`/`demiurge` alias facades),
  `33M` (`elysia-zfs` crate unification), and `34A` (virtual workspace).

### Wave 41-42 Four-Tool Formal, Proof Referee & Unified Lean `4.35.0` Addendum

| Track / PR | Merge / Scope | Recorded Assurance Summary |
| --- | --- | --- |
| `41G.1` (`elysian-realm#106`) | Merged `3b940ec` | Added `lean4` to default devShell and recorded 4-tier Rust-to-Lean ADR (`docs/adr/formal-rust-to-lean-hax-aeneas.md`) |
| `41H.1` (`elysian-realm#107`, `DAB-752`) | Merged `ef420bd` | Standalone `elysian-proof-referee` (`lean4export` NDJSON `3.1.0` Challenge-vs-Solution verifier, strict axiom allowlist, Proof Atlas; see [Ch. 23](ch23-proof-refereeing.md)) |
| `41Q.1` (`elysian-realm#110`, `DAB-758`) | Merged `735c557` | Unified `nix/formal-toolchain/` sub-flake pinning `Lean 4.35.0`, `z3`, and `cvc5` across all 5 repos (excludes `elan` shims for offline determinism) |
| `41R.1`/`41R.2` (`#111`, `#112`, `DAB-759`) | Merged `793c335`, `1236b10` | `elysia-formal-concurrency` skill plus Loom DPOR tests across `elynix-store`, `elynix-cargo-cas`, and `elysian-rt-exec` |
| `41R.5` (`elysian-realm#115`, `DAB-759`) | Merged `9dcb81b` | Replaced legacy swarm-driver skill with canonical `elysian-swarm-driver` |
| `41R.6` (`elysian-realm#116`, `DAB-759`) | Merged `51edb1f` | Added `scripts/run-verus.sh` and `crates/formal/elysian-milestone-audits/proofs/verus/elysian_realm_invariants.rs` (originally `formal/verus/elysian_realm_invariants.rs`, colocated in `#550`; **17 verified, 0 errors**, zero `assume`/`admit`/`external_body`/`unsafe`) across `elysian-media-drm`, `elysian-cuda-vk-core`/`vk-hw-accel`, `elynix`, `elysian-proof-referee`, and `elysian-ai-copilot` |

### Wave 48-52 Proof Co-location, Branding & Runtime Addendum

| Area / PRs | Merge / State | Recorded Assurance Summary |
| --- | --- | --- |
| Proof co-location (`DAB-769`..`DAB-773`): `Elysia#70`–`#74`, `PhiLia093#33`, `elysian-realm#154`–`#158` | Merged (`6e325f41`..`2302a4fd`) | Migrated all kernel proof crates and Verus specs into `Elysia` and pruned legacy copies from `elysian-realm`, locking `LEGACY_KERNEL_CRATES` at `0/0` (`check-repo-ownership.py`, later migrated to `xtask check-repo-ownership` in `#551`: `crates=26, legacy_remaining=0/0`; `check-proof-drift.py`: `proofs=18, entries=18, symbols=39, constants=18, unbound=0, orphans=31` on `elysian-realm` at `b32fcc72`) |
| `PhiLia093` branding & stale-brand guards (`DAB-774`..`DAB-777`): `Elysia#75`, `PhiLia093#34`, `elysian-realm#159`–`#160` | Merged (`0d2801a7`, `ad77c31a`, `a43d42ce`, `0e91c770`) | Standardized `ELYSIA_EXIT=` and `LoaderInfo = PhiLia093`, enabled cold `rpool` provisioning in `examples-full-stack-e2e`, and deployed shared shrink-only `scripts/check-no-stale-brand-refs.sh` (`0` unallowlisted hits) |
| `root=zfs:<dataset>` boot (`DAB-782`): `Elysia#76` | Merged `64138383` | Fail-closed dataset validation (`validate_root_dataset_name`), pure-safe `make_root_smoke_pool`, QEMU smoke PASS (KVM `0.71s`, TCG `1.79s`, OpenZFS 2.4 `rpool/elysia/root` NixOS smoke `67.3s`) |
| `cuda-vk` Wave 52A/52B (`DAB-786`, `DAB-785`): `elysian-realm#162`, `#164` | Merged `c913abdb`, `b32fcc72` | PTX-to-SPIR-V 1.5 FP16/BF16, GLSL math, shared atomics, shuffle, CFG merges, `mma` hook (`13` Verus, `4` new Kani); cross-platform RAII Vulkan loader + CUDA 12.x ABI (`155` exports, `20` Verus, `6` Kani, `27` Miri, `2` Loom) |
| `scx` hint & `BPF_TOKEN` gates (`DAB-535`, `DAB-467`): `Elysia#79` | Merged `ac241c78` | Lock-free `ScxFirmwareHintGate<N>` and `BpfAuthTokenGate<N>` with FIPS 204 ML-DSA envelope checks (`proofs=101, entries=101, unbound=0` in `Elysia`; `20` Verus, `4` Kani, `3` Loom, `3` Miri) |

## 17.4. Epilogue: As I've Written

This book opened with a reflection on *remembrance* inside iterative systems
([Foreword](foreword.md)): unchecked optimization loops forget hard-won
invariants unless those invariants are written down and enforced mechanically.
Across the core seventeen chapters, from the measured UEFI handoff of `PhiLia093` and the
3,961-line `elysia-ostd` TCB, through `ElyMalloc`, asymmetric scheduling,
hard-RT determinism locks, `Elysia-ZFS`, sovereign networking, dual-VTL
virtualization, and rootless containers, every guarantee in this book rests on
artifacts you can inspect, replay, and ratchet upward.

Continue into the reference sections below:

- [Appendix A - Crate & Paper Index](appendix-a-crates.md)
- [Glossary](glossary.md)
- [Citation Index](citation-index.md)
- [Verification Metrics Snapshot](metrics-snapshot.md)
- [Colophon](colophon.md)
