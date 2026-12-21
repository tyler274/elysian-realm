# Chapter 17. Formal Verification, Oracles & Metrics

Elysia treats verification as a continuously enforced engineering contract
rather than a one-time audit {{cite:hawblitzel2015ironfleet}}. Every pull
request must preserve—or strictly improve—both the safe-code share of the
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
| Verus proof functions | <!-- METRIC:verus_proof_fns -->382<!-- /METRIC:verus_proof_fns --> | Linear ghost-type SMT proofs {{cite:lattuada2023verus}} |
| Kani bounded harnesses | <!-- METRIC:kani_harnesses -->596<!-- /METRIC:kani_harnesses --> | CBMC backend {{cite:kroening2014cbmc}} |
| Loom concurrency tests | <!-- METRIC:loom_tests -->45<!-- /METRIC:loom_tests --> | Exhaustive interleaving checks |
| Miri Tree Borrows tests | <!-- METRIC:miri_tests -->1381<!-- /METRIC:miri_tests --> | Plus <!-- METRIC:miri_doctests -->24<!-- /METRIC:miri_doctests --> doctests {{cite:villani2025treeborrows}} |
| Miri doctests | <!-- METRIC:miri_doctests -->24<!-- /METRIC:miri_doctests --> | Executable documentation checks |
| Pure-safe crate share | <!-- METRIC:forbid_crate_pct -->92.7%<!-- /METRIC:forbid_crate_pct --> | <!-- METRIC:forbid_crate_count -->90<!-- /METRIC:forbid_crate_count --> crates in `forbid_crates` |
| Pure-safe LOC share | <!-- METRIC:forbid_loc_pct -->70.2%<!-- /METRIC:forbid_loc_pct --> | Target: <!-- METRIC:tcb_target_pct -->88%<!-- /METRIC:tcb_target_pct --> |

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
| `elysian-cyrene-vm-e2e` (`#45`, `DAB-675`) & `elysian-cyrene-preflight` (`#46`) | Headless QEMU `q35` + enforcing OVMF/`swtpm` + read-only host probe | 6-stage dual-NVMe LiveUSB-to-ZFS-mirror Secure Boot reboot E2E; non-destructive bare-metal preflight |
| `elysian-zpool-compat` (`#52`, `DAB-682`), `zfs-torture` (`#51`, `DAB-678`), `scratch-hw-torture` (`#53`, `DAB-684`) | OpenZFS 2.3+ feature profiles (`agents` 18 / `rpool` 19) & ephemeral images | Read-only/RW mount policy, label anti-clobber, synthetic crash-replay/mirror-heal, multi-lock scratch NVMe/USB probe |
| `thinkpad-p16-oracle` (`#55`) & `rpool-dualboot-gate` (`#56`, `DAB-684`) | Read-only Stage 4B & dual-boot readiness gates | `21FA002TUS` hybrid Intel UHD + RTX 2000 Ada probe; `BootNext`-only `rpool` gate & Hyper-V/KVM/SVM parity |
| `installer-ux-vm` (`#58`, `DAB-683`) & `elysian-book-citations` (`#57`) | WCAG AAA UX rubric & ISO 26324 DOI / source-ref audit | 6-step `elysia-install-gui` SVG/PPM/TUI frames, **RED LOCKED** ZPool visibility, pinned book/paper citations |
| OVMF + `swtpm` boot smoke & `PhiLia093#5` (`DAB-668`) | UEFI / Secure Boot / SBAT / `aarch64` DTB | `PhiLia093` menu, high-contrast AAA, measured handoff, Surface Pro 11 `X1E80100` DTB validator/handoff pack |
| `tests/openssh_interop.rs` & `tests/zdb_elevation_e2e.rs` | OpenSSH & live `zdb` | PQ KEX, key-only auth, sandboxed SFTP, elevation guards |

Each oracle reports skipped hardware gates explicitly rather than masking
missing hardware behind synthetic green exit codes. Two follow-up suites remain
in **open pull requests** and are not reported as merged or measured here: the
Stage 4 / Tier 3 differential benchmark suite (`tyler274/elysian-realm#63`,
`DAB-666`) and the standalone CUDA/`dma-buf` P2P diff-oracle & Qwen3-TTS WAV
harness (`tyler274/elysian-realm#60`, `DAB-548`).

## 17.4. Epilogue — As I've Written

This book opened with a reflection on *remembrance* inside iterative systems
([Foreword](foreword.md)): unchecked optimization loops forget hard-won
invariants unless those invariants are written down and enforced mechanically.
Across seventeen chapters—from the measured UEFI handoff of `PhiLia093` and the
3,961-line `elysia-ostd` TCB, through `ElyMalloc`, asymmetric scheduling,
hard-RT determinism locks, `Elysia-ZFS`, sovereign networking, dual-VTL
virtualization, and rootless containers—every guarantee in this book rests on
artifacts you can inspect, replay, and ratchet upward.

Continue into the reference sections below:

- [Appendix A — Crate & Paper Index](appendix-a-crates.md)
- [Glossary](glossary.md)
- [Citation Index](citation-index.md)
- [Verification Metrics Snapshot](metrics-snapshot.md)
- [Colophon](colophon.md)
