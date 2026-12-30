# `elysian-forge-mirror`

Clean-room, pure-safe (`#![forbid(unsafe_code)]`) multi-forge mirroring crate
built on top of `elysian-forge-schema` (`DAB-1017`, `DAB-1012`).

## Supported Providers

| Provider | Protocol | Endpoints |
| --- | --- | --- |
| GitHub | REST + GraphQL query helper | `/repos/{owner}/{repo}/...`, `/graphql` |
| GitLab | REST v4 | `/api/v4/projects/{owner}%2F{repo}/...` |
| Gitea / Codeberg | REST v1 | `/api/v1/repos/{owner}/{repo}/...` |
| AtomCode / GitCode | REST v5 | `/api/v5/repos/{owner}/{repo}/...` |

All adapters are written clean-room with zero Go or AGPL source code and zero
external runtime dependencies beyond `elysian-forge-schema`.

## Mirrored Entity Coverage

- Git refs (`refs/heads/*`, `refs/tags/*`)
- Work items / Issues
- Pull requests / Merge requests
- Comments
- Reviews / Approvals
- Milestones
- Labels
- CI check runs / Commit statuses
- Releases

## Security & Anti-Loop Guarantees

1. **Canonical-outward + safe-inbound**: driven by
   `elysian_forge_schema::reconcile::reconcile_event` and `MirrorFence`.
   Echo markers (`X-Elysian-Mirror-Origin` / `<!-- elysian-mirror-hop:N -->`),
   mirror-bot events, duplicate content hashes, stale epochs, and hop counts
   at `MAX_MIRROR_HOPS` are suppressed.
2. **Strict untrusted text isolation**: every inbound payload wraps display
   text in `UntrustedText::from_external` (or `from_bot`) and never emits
   control-plane effects.
3. **Fail-closed redaction gate**: outbound payloads are checked before any
   transport call; private snapshots, detected credentials/secrets, non-HTTPS
   URLs, empty URLs, and oversized payloads are rejected fail-closed.
4. **ETag / watermark & bounded backoff**: `WatermarkStore` handles
   `If-None-Match` and `304 Not Modified` responses; `BackoffPolicy` computes
   overflow-free bounded exponential backoff.

## Verification

```sh
cargo test -p elysian-forge-mirror
LOOM_MAX_PREEMPTIONS=2 RUSTFLAGS="--cfg loom" cargo test -p elysian-forge-mirror --lib --release
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-forge-mirror --lib
cargo kani -p elysian-forge-mirror --solver cadical
./scripts/run-verus.sh formal/verus/forge_mirror_invariants.rs
```
