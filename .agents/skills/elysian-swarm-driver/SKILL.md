---
name: elysian-swarm-driver
description: Multi-repo swarm orchestration playbook for the Elysian Realm OS stack (elysian-realm, Elysia, PhiLia093, ElyLD, ElyMalloc, and downstream nixos) — dynamically discovers live GitHub PRs, worktrees, and Linear milestones, enforces linear-pr-traceability and verifier/CI merge gates, and keeps parallel workers advancing the roadmap.
---

# Elysian Realm Multi-Repo Swarm Driver

Playbook for coordinating parallel engineering agents across the five standalone
**Elysian Realm** repositories plus downstream NixOS host configuration:

- `tyler274/elysian-realm` — OS stack CLI, LiveUSB/ZFS provisioning, rootless OCI, post-quantum SSH, NixOS modules, oracles, book, papers, and release tooling.
- `tyler274/Elysia` — Multi-architecture Linux-ABI-compatible Rust kernel (`x86_64`, `aarch64`, `riscv64`).
- `tyler274/PhiLia093` — `no_std` UEFI Secure Boot & Boot-on-ZFS bootloader.
- `tyler274/ElyLD` — Fast Rust ELF linker.
- `tyler274/ElyMalloc` — Hardened `no_std` Rust memory allocator.
- `tyler274/nixos` — Slim downstream host configuration consuming `inputs.elysian-realm`.

Tracked in Linear across project **`P-DAB-15`** (*Elysian Realm OS Stack — Elysia Kernel, PhiLia093 UEFI, ElyLD, ElyMalloc & Hardware Matrix*) and companion storage/RT projects. Always pair this skill with `linear-pr-traceability`, `elysia-formal-concurrency`, and `elysian-semver-release`.

## 1. Hard Guardrails

1. **Mandatory `linear-pr-traceability` & DCO 1.1**: Every PR maps to both a public GitHub issue (`Refs #NN` / `Closes #NN`, tracked on [Project V2 #1](https://github.com/users/tyler274/projects/1)) and a `DAB-NNN` ticket, uses the 6 canonical PR headings (`Summary`, `Traceability`, `Verification`, `Unverified`, `Impact`, `Safety`), and prefixes every `## Unverified` bullet with `[hardware-blocked]` (`DAB-638`) or `[followup-required: DAB-NNN]`. Every commit **must** carry a DCO 1.1 trailer via `git commit -s`.
2. **PR-only protected default branches**: All 5 standalone repositories enforce PR-only default-branch rulesets. Never push directly to `main` / `main3`.
3. **Zero AI attribution anywhere**: Never add `Co-Authored-By:` trailers, "Generated with..." lines, or agent attribution in commits, PRs, docs, or code. Use Conventional Commits.
4. **Strict verifier & CI merge gate**: Every PR requires independent **verifier PASS** **and** **all GitHub Actions CI checks green** before squash-merge. Report only commands actually run on the exact PR `HEAD`.
5. **Isolated worktrees only**: Never edit primary checkouts or unrelated user worktrees. Always fetch and push via explicit HTTPS (`https://github.com/tyler274/<repo>.git`).
6. **Zero secrets & zero live publish**: Never commit keys, certs, tokens, or dirty logs. Publish to `crates.io` strictly via tagged GitHub Releases (`release-publish.yml`), never manually from agent shells.
7. **Clean naming**: Use **Elysia**, **`PhiLia093`**, **`ElyLD`**, **`ElyMalloc`**, and **`elysian-*`** oracle names across all new code, docs, and workflows.

## 2. Turn-0 Discovery Checklist

1. Query open PRs across the active repositories with `gh pr list --repo tyler274/<repo>`.
2. Check active worktrees (`git worktree list`) and CI health (`gh pr checks`).
3. Map each assigned slice to a `DAB-NNN` ticket/subticket and a disjoint set of files.
4. Confirm reference hardware boundaries (**Cyrene** Zen 5 + RTX 5090, **ThinkPad P16 Gen 2 `21FA002TUS`**, **Surface Pro 11 `X1E80100`**).

## 3. Standard Track Lifecycle

1. Create a fresh worktree off `origin/main` fetched over HTTPS (`tp/<wave>-<slug>`).
2. Implement the minimal, strictly scoped change with clean `SAFETY:` invariants (prefer `#![forbid(unsafe_code)]`).
3. Run host tests, `fmt`, `clippy --all-targets -- -D warnings`, Miri (Tree Borrows + strict provenance, leak detection ON), Kani (zero `kani::assume` where feasible), `RUSTDOCFLAGS="-D warnings -D rustdoc::broken_intra_doc_links" cargo doc --no-deps --locked`, and apply the **`elysia-formal-concurrency`** 4-tool matrix (**Loom** for any `Atomic*`/lock-free/concurrent state, **Verus** for unbounded invariants, **Lean 4** for deep math/referee certificates). Missing Loom coverage on new/modified concurrent code is a **blocking** verifier finding unless explicitly waived with `[followup-required: DAB-NNN]`.
4. **Pre-Close Follow-Up Audit Gate** (see `linear-pr-traceability` Section 6): before transitioning any `DAB-NNN` to `Done`, confirm every `## Unverified` gap across its merged PRs is owned by an **OPEN** `DAB-MMM != DAB-NNN` ticket (no self-referential `[followup-required: DAB-NNN]` tags on closing PRs).
5. Commit with `git commit -s` (DCO 1.1 `Signed-off-by:`), Conventional Commits, `Refs #NN`, and `Refs DAB-NNN` (or `Closes` only when 100% of acceptance criteria are verified).
6. Push via HTTPS, open PR with all 6 canonical headings, and hand off to the assigned verifier.
7. After verifier PASS + CI green, squash-merge and remove the temporary worktree and branch.

## 4. Standing Per-Wave Book & Papers Sync Gate

Before marking any wave complete, run a documentation parity pass across the
companion book and papers:

1. Update affected chapters under `docs/book/src/`, `docs/book/src/metrics-snapshot.md`
   (together with `docs/references/metrics.json` and `scripts/sync-metrics.py`
   when ratcheting the recorded kernel baseline), `docs/book/src/appendix-a-crates.md`,
   and `docs/papers/p{1..8}-*/main.tex`.
2. Distinguish *merged* work (citing exact merge SHAs) from *open / in-review*
   or *queued* tracks, and separate pure-safe host tests, live VM/emulated
   results, and pending bare-metal silicon gaps honestly.
3. Enforce zero Unicode em dashes (`U+2014`) in `README.md` and `docs/book/README.md`
   and avoid introducing em dashes in newly added book/paper prose.
4. Confirm `python3 -B scripts/sync-metrics.py --check`,
   `python3 -B scripts/sync-citations.py`, `python3 -B scripts/mdbook-cite.py --check`,
   `mdbook build docs/book`, and `./scripts/check-no-curie-refs.sh --strict docs/`
   all exit `0`.
