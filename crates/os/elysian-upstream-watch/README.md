# `elysian-upstream-watch`

Pure-safe (`#![forbid(unsafe_code)]`), zero-runtime-dependency clean-room multi-upstream advisory metadata watcher for the Elysian Realm OS Stack (`DAB-1402`).

## Design & License Boundaries

- Ingests **public advisory metadata only** across all 6 upstream families (`linux`, `bcachefs`, `openzfs`, `freebsd`, `openbsd`, `ecosystem`).
- Enforces `copied_source_lines == 0` in `validate_advisory_metadata`: zero GPL-2.0 or CDDL source code may be ingested into `MIT OR Apache-2.0` crates.
- Frames external advisory summaries as untrusted text (stripping control bytes and rejecting closing delimiter spoofs) before embedding in AI continuation prompts.

## Subcommands

- `elysian-upstream-watch self-test`: runs offline 6-family classification, skeleton generation, and ratchet verification.
- `elysian-upstream-watch classify --family <family> --id <id> --subsystem <subsys> --kind <kind> --summary <text>`: emits deterministic 4-way classification.
