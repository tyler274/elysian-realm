# Chapter 31. Formal Telemetry, Hardening, and Proof-Citation Standards (Waves 68-73)

> **Status:** `[Shipped]` (Waves 68-73 hardening and telemetry snapshot); live bare-metal checks remain `[hardware-blocked: DAB-638]`.

This chapter records the cross-repository hardening milestones, exact
cumulative five-repository proof telemetry, and formal proof-citation tooltip
standards established across Waves 68 through 73 (`DAB-1300`, `DAB-586`,
`DAB-1252`).

## 31.1. Waves 68-73 Milestones

Across Waves 68-73, work spanned all five Elysian Realm OS Stack repositories
(`Elysia`, `elysian-realm`, `PhiLia093`, `ElyLD`, and `ElyMalloc`):

- **Toolchain and release hygiene:** `ElyLD v1.1.2` shipped via GitHub
  Release OIDC Trusted Publishing (`#33`), and cross-repo proof-ratchet tooling
  landed in `ElyLD#34` (merged at `5665d48e`), `PhiLia093#52`, `ElyMalloc#31`,
  and `elysian-realm#238` (`DAB-1276`).
- **Companion app and sandbox contracts:** `elysian-realm` added pure-safe
  `#![forbid(unsafe_code)]` crates covering agent sandboxing (`#210`),
  read-only sandbox dogfood checks (`#213`), libc oracle verification (`#229`),
  CRI runtime invariants (`#235`), and companion-app integration checks
  (`elysian-companion-oracle`, `#239`).
- **Hardware and kernel hardening (`DAB-1213`):** `Elysia` added fail-closed
  bounds, poison-value rejection, and overflow guards across multi-filesystem
  metadata (`fs-xfs`, `fs-exfat`, `fs-ntfs`, `fs-nfs`, `fs-ceph`, `#146`),
  Intel Xe and Adreno DRM safeguards (`#147`), CPUFreq and asymmetric scheduler
  validation (`#148`), core memory/clone/exit/wait/sync invariants (`#149`),
  `pvclock`/`linuxkpi`/`vmm` hardening (`#150`), and ZFS sibling crates
  (`elysia-zfs-ioctl`, `elysia-zfs-cli`, `elysia-zfs-simd`, `zcp`,
  `zfs-container-lease`, `#153`).
- **CI runner isolation:** `Elysia#132` isolated every `actions/cache@v5` and
  `Swatinem/rust-cache@v2` key by `${{ runner.name }}-v2` and set
  `cache: false` on all ten `setup-rust-toolchain@v1` steps after diagnosing
  cross-runner Miri cache poisoning between `ubuntu-latest` and the self-hosted
  `cyrene-elysia` runner.
- **Physical hardware disclosures:** Live bare-metal timing and device tests
  remain honestly tracked under `[hardware-blocked: DAB-638]`.

## 31.2. Exact Five-Repository Proof Telemetry (Live Ratchet Baseline)

All Verus results strictly use the `N verified (0 errors)` notation rather than
legacy slash-zero fractions. The table below reproduces the live
`main`/`master` baseline verified by `scripts/proof-ratchet.py --stack-summary`
(`DAB-1276`, audit `#4671`):

| Repository | Verus | Verus escapes | Kani harnesses | Kani assumes | Loom DPOR tests | `proof-manifest.d` entries |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `elysian-realm` | 301 verified (0 errors) | 0 | 395 | 0 | 76 | 32 |
| `Elysia` | 802 verified (0 errors) | 0 | 1006 | 156 | 151 | 30 |
| `PhiLia093` | 107 verified (0 errors) | 0 | 99 | 0 | 11 | 9 |
| `ElyLD` | 24 verified (0 errors) | 0 | 57 | 47 | 3 | 0 |
| `ElyMalloc` | 8 verified (0 errors) | 0 | 52 | 47 | 18 | 0 |
| **Total (live baseline)** | **1,242 verified (0 errors)** | **0** | **1,609** | **250** | **259** | **71** |

Every `proof-manifest.d/*.toml` entry in `elysian-realm` and `Elysia` is checked
for `unbound=0` drift. Kani `assume` ceilings in `Elysia`, `ElyLD`, and
`ElyMalloc` reflect pre-existing legacy harnesses under shrink-only ratchets;
all newly authored harnesses require zero `kani::assume` calls.

## 31.3. Open `VERIFIED PASS` Wave 73 Deltas (Pending Merge)

The following Wave 73 pull requests were audited on their respective heads and
are tracked separately from the merged baseline table above until squash-merged:

| Track | PR | Scope | Verus delta |
| --- | --- | --- | --- |
| `73B` | `Elysia#149` | `memory`, `clone`, `exit-state`, `wait`, `sync` | 13 verified (0 errors) |
| `73C` | `Elysia#147` | `drm-intel` Xe and `drm-msm` Adreno safeguards | 11 verified (0 errors) |
| `73D` | `Elysia#148` | `cpufreq-intel`, `cpufreq-rv`, `asym-sched`, `sched-policy`, `sched-state` | 17 verified (0 errors) |
| `73E` | `Elysia#153` | `elysia-zfs-ioctl`, `elysia-zfs-cli`, `elysia-zfs-simd`, `zcp`, `zfs-container-lease` | 19 verified (0 errors) |
| `73F` | `Elysia#150` | `pvclock`, `linuxkpi`, `vmm` | 10 verified (0 errors) |
| `73H` | `Elysia#151` | `iov`, `proc-fmt`, `copy-range`, `tt-sync` perf | 8 verified (0 errors) |
| `73I` | `elysian-realm#239` | `elysian-companion-oracle` and proof-totals guide | 9 verified (0 errors) |

*(Per-PR Verus counts reflect standalone verification runs on each PR file;
combined totals will be re-ratcheted on `main`/`master` after merge.)*

## 31.4. Proof-Citation Tooltip Anchors and Whispersync Timing

Both `crates/elysian-book-citations` and `crates/elysian-book-web-reader` now
enforce three book-wide invariants:

1. **Formal URI allowlist:** Proof-citation tooltip anchors accept only
   lowercase `verus://`, `kani://`, `loom://`, and `lean://` URIs pointing to
   traversal-safe relative POSIX paths with optional validated `#<symbol>` or
   `#L<line>` fragments. Query strings (`?`), `..`, backslashes, quotes, angle
   brackets, and control bytes fail closed.
2. **Legacy slash-zero rejection:** Automated validators reject prose, badge,
   and tooltip strings containing legacy digits-followed-by-slash-zero Verus
   notation, enforcing `N verified (0 errors)`.
3. **Whispersync monotonicity:** Narration-segment sequences must be non-empty,
   strictly positive in duration (`start_ms < end_ms`), and monotonically
   non-overlapping (`prev.end_ms <= cur.start_ms`).

## 31.5. Formal Verification Coverage for This Chapter's Code

- **Verus (`formal/verus/w74i_book_citations_whispersync_invariants.rs`):**
  Unbounded proofs covering URI scheme allowlisting, path-character safety,
  slash-zero rejection, strict positive segment duration, non-overlapping
  monotonicity, and overflow-free duration calculation. Registered in
  `formal/proof-manifest.d/w74i-book-citations-whispersync.toml`.
- **Kani (`crates/elysian-book-citations/src/kani_proofs.rs`,
  `crates/elysian-book-web-reader/src/kani_proofs.rs`):** Zero-`kani::assume`
  bounded harnesses on the executable validators.
- **Loom DPOR (`crates/elysian-book-web-reader/src/loom_tests.rs`):**
  Concurrent session ledger telemetry and reader-observer verification.
- **Miri (Tree Borrows, strict provenance, leak-ON):** Unit tests across both
  crates with zero leaks.
