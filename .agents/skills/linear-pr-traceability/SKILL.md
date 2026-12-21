---
name: linear-pr-traceability
description: Enforce end-to-end Linear ticket/subticket traceability and the unified 6-section PR format across swarm planning, git branches, commits, pull requests, verifier audits, and Linear status transitions for Elysian Realm OS Stack projects.
---

# Linear-to-PR Traceability & PR Format Contract

Keep system design, Linear tickets (`DAB-NNN`), git branches, pull requests, verifier checks, and Linear status transitions connected end-to-end across all Elysian Realm repositories (`elysian-realm`, `Elysia`, `PhiLia093`, `ElyLD`, `ElyMalloc`, and downstream `nixos`).

## 1. Core Rule — No Orphan PRs

1. Every implementation, bugfix, CI, docs, or tooling PR **must** reference a Linear issue or subticket (`DAB-NNN`).
2. Use `Refs DAB-NNN` for incremental slices and `Closes DAB-NNN` **only** when 100% of acceptance criteria are verified.
3. Never leave unfilled placeholders (`DAB-XXX`) in commits or PR descriptions.

## 2. Branch & Commit Naming

- Branch format: `tp/<wave>-<slug>` (or `tp/dab-<nnn>-<slug>`).
- Commit subjects: **Conventional Commits** (`feat(scope): ...`, `fix(scope): ...`, `docs(scope): ...`, `ci(scope): ...`).
- Zero AI attribution (`Co-Authored-By:`, "Generated with...") anywhere.

## 3. Canonical 6-Section PR Format

Every PR body must include these six headings:

1. `## Summary` — What changed and why, with file/scope overview.
2. `## Traceability` — Exact `Refs DAB-NNN` / `Closes DAB-NNN` links.
3. `## Verification` — Exact commands run on the PR `HEAD` and observed results.
4. `## Unverified` — Every bullet **must** start with `[hardware-blocked]` (referencing `DAB-638`) or `[followup-required: DAB-NNN]`.
5. `## Impact` — Affected crates/modules/workflows/docs and any breaking changes.
6. `## Safety` — `unsafe`/TCB impact, secrets hygiene, licensing/attribution, and rollback notes.

## 4. Verifier & Linear Transitions

- Claimed track → `In Progress`.
- PR opened with URL attached → `In Review`.
- Verifier PASS + CI green + squash-merge → evidence comment + `Done`.
