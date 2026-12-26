# Milestone M29 IronTomb + `elygit` Shadow Dogfood Security Audit (`DAB-1485`, `DAB-1213`)

Independent Purple-Team security model and checklist for Milestone M29.
GitHub, Linear, and upstream C git remain 100% authoritative throughout shadow
dogfood. Implemented in pure-safe `crates/elysian-forge-audit`
(`#![forbid(unsafe_code)]`, `#![no_std]`, `MIT OR Apache-2.0`).

## Threat Model & Adversarial Controls

| Surface | Attack / Failure Mode | Fail-Closed Control |
| --- | --- | --- |
| `elygit` pack/delta | Object floods, deep delta chains, zlib zip-bombs | `check_pack_delta_bounds()` caps objects at `1_000_000`, delta depth at `50`, decompressed size at `256 MiB`, and expansion ratio at `100x`. |
| `elygit` tree/index paths | `..` traversal, absolute paths, `.git`/`.GIT`/`.git~1` injection, control bytes, backslashes | `validate_repo_rel_path()` enforces relative slash-separated segments rejecting dot, empty, control, backslash, and `.git` aliases. |
| Commit attestation | Unsigned commits, weak algorithms, missing DCO 1.1 `Signed-off-by:` | `check_commit_attestation()` requires verified ED25519 SSH signature and DCO 1.1 trailer. |
| `shadow_mode` outbound | Policy or transport bypass mutating authoritative GitHub/Linear/C-git refs | `check_outbound_write_allowed()` hard-blocks writes when `shadow_mode = true` at both `WriteLayer::Policy` and `WriteLayer::Transport`. |
| Mirror echo loops | Re-ingesting locally emitted events or stale sequence numbers | `check_sync_echo_loop()` rejects `EventOrigin::LocalShadowMirror` and non-monotonic `event_seq <= last_ingested_seq`. |
| `UntrustedText` / XSS | Oversized external payloads, NUL bytes, embedded `<script` tags | `validate_untrusted_text()` caps length at `65_536` bytes and rejects NUL and case-insensitive `<script`. |
| IronTomb SQLite/FTS5 | Unparameterized SQL, `;`/`--`/`/*` injection, boolean operator DoS | `validate_fts5_query()` requires parameterization, `<= 256` bytes, no control/comment tokens, and `<= 8` FTS5 operators. |
| IronTomb web CSRF | Cross-origin state mutation or missing CSRF token | `check_web_request_csrf()` requires same-origin match and valid token on every mutating request. |
| `elyos-forge.nix` storage | Writing forge state onto `rpool`/`/tmp` when `agents/elysian/forge` is unmounted | `check_forge_storage_mount()` requires successful `findmnt` guard and canonical `/agents/elysian/forge/` path with zero traversal. |
| Cutover gate race | Sealing cutover ready concurrently with an open P0/P1 finding | `AtomicForgeAuditGate` packs findings, `BLOCKED`, and `CUTOVER_READY` into one `u64` word verified with Loom DPOR. |

## Cross-PR Review Queue (`81A`-`81D`)

Independent security reviews for `81A` (`elygit` porcelain + `t/*.sh`), `81B`
(`irontomb` triage + `elyos-forge.nix` + flake packaging), `81C`
(`elysian-forge-mirror` shadow sync + drift reporter), and `81D`
(`elysian-dogfood-telemetry` secret stripping + dual MCP) are posted on the
swarm board prior to merge, alongside pending Wave 80 reviews (`80A`, `80D`).
