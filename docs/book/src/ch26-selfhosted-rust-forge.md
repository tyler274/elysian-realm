# Chapter 26. Self-Hosted Rust Forge Schema and Anti-Loop Mirroring

> **Status:** `[In Progress]` (`elysian-forge-*` and `elygit*` crates active with GitHub shadow parity).

This chapter documents the canonical data model, untrusted-input isolation
boundary, and idempotent multi-forge mirroring protocol implemented in
`crates/elysian-forge-schema` (`DAB-1013`, `DAB-1012`). The crate is pure safe
Rust (`#![forbid(unsafe_code)]`) with zero runtime dependencies and contains no
external AGPL or Go forge code.

## 26.1. Canonical Entity Model (`entities.rs`)

The forge database acts as the single source of truth for repositories,
reviews, work items, CI history, and releases, while external forges (GitHub,
GitLab, Codeberg, or local remotes) are linked strictly through explicit
`ExternalForgeRef` provenance records:

- **Source control:** `Repo`, `GitRef` (`Branch`, `Tag`, `PullRequest`),
  `PullRequest`, `PrState`, `Review`, and `ReviewVerdict`.
- **Work items (compatible with `irontomb-core`):** `WorkItem` (`Issue`,
  `Task`, `Bug`, `Epic`), `WorkItemStatus` (`Backlog`, `Todo`, `InProgress`,
  `InReview`, `Done`, `Cancelled`), `Priority`, `Milestone`, `Label`, and
  `Comment`.
- **CI and releases:** `CiRun`, `CheckRun`, `CiStatus`, and `Release`.
- **Provenance mapping:** `ExternalForgeRef` captures `ExternalForge`,
  `external_id`, `external_url`, monotonic `sync_epoch`, and
  `last_synced_hash` (`ContentHash`) so repeated mirror passes converge without
  duplicating remote objects.

## 26.2. Strict `UntrustedText` Isolation (`untrusted.rs`)

Every user-supplied, bot-emitted, or mirror-imported text field (titles,
bodies, comments, review notes, milestone/label/release descriptions, and CI
check summaries) is wrapped in the opaque `UntrustedText` type tagged with
`TextOrigin`:

- `CanonicalOwner` (`0`): authored directly on the canonical forge by a
  verified owner account.
- `ExternalImported` (`1`): imported from any external forge webhook, API
  poll, or contributor.
- `BotGenerated` (`2`): emitted by automated bots or mirror agents.

`UntrustedText` intentionally omits `Deref<Target = str>`, `AsRef<str>`, and
`From<UntrustedText> for String`. Consumers may read `display_only()` strictly
for rendering, while control-plane entry points (`RunCi`, `TriggerMerge`,
`PublishRelease`, `UpdatePolicy`) pass through `authorize_action()` /
`authorize_control_plane()`. Imported and bot-generated text fail closed even
when `actor_is_owner` is `true`, and canonical text still requires both a
verified owner actor and a non-empty payload.

## 26.3. Anti-Loop Multi-Forge Mirroring (`reconcile.rs`)

The reconciliation state machine enforces canonical-outward precedence and
safe-inbound ingestion without echo loops:

1. **Echo suppression:** Any event with `is_echo_marker == true` yields
   `SyncDirection::NoOp` and `ControlPlaneEffect::None`.
2. **Bot suppression:** Any event with `origin == MirrorOrigin::MirrorBot`
   yields `SyncDirection::NoOp` and `ControlPlaneEffect::None`.
3. **Hop limit:** Any event with `hop_count >= MAX_MIRROR_HOPS` (`2`) stops
   forwarding.
4. **Idempotence:** When `content_hash == last_synced_hash`, replaying the
   event produces `SyncDirection::NoOp`.
5. **Monotonic epochs:** Outward `Canonical` updates emit
   `CanonicalToExternal` only when `incoming_epoch > external_epoch` and
   `incoming_epoch >= canonical_epoch`. Inbound `ExternalUser` updates ingest
   as `ExternalToCanonical` only when `incoming_epoch > canonical_epoch` and
   always carry `ControlPlaneEffect::None`.
6. **Concurrent single-winner fence (`MirrorFence`):** Atomic `u64` epoch
   fencing uses `compare_exchange(..., AcqRel, Acquire)` in `try_claim_epoch`
   and `fetch_max(..., AcqRel)` in `advance_high_water`, with overflow-free
   `next_epoch(current) = current.checked_add(1)`.

## 26.4. Formal Verification Coverage

All four verification tools cover the schema isolation and anti-loop contracts:

- **Verus (`formal/verus/forge_schema_invariants.rs`):** Unbounded proofs for
  `UntrustedText` fail-closed authorization, echo/bot suppression, hash
  idempotence, hop-limit termination, stale-inbound rejection, zero
  control-plane effect for non-canonical events, and strict epoch monotonicity.
  Registered via `formal/proof-manifest.d/w57f-forge-schema.toml`.
- **Kani (`crates/elysian-forge-schema/src/kani_proofs.rs`):** Six
  zero-`kani::assume` harnesses covering the executable Rust functions
  `authorize_control_plane`, `decide_reconcile_raw`, and `next_epoch`.
- **Loom DPOR (`crates/elysian-forge-schema/src/loom_tests.rs`):** Exhaustive
  concurrency verification of `MirrorFence::try_claim_epoch` single-winner
  uniqueness and `MirrorFence::advance_high_water` monotonic visibility.
- **Miri (Tree Borrows, strict provenance, leak-ON):** Validates all unit tests
  in `entities`, `untrusted`, and `reconcile` with zero memory leaks.
