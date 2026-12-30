# elysian-dogfood-telemetry

Pure-safe (`#![forbid(unsafe_code)]`, zero external runtime dependencies) telemetry
and redaction crate for Wave 81 Shadow Dogfood dual-protocol runs (`DAB-1484`).

## Purpose

Records structured operation latency, parity outcomes, and outbound-write block
counts across authoritative (`linear-mcp`, upstream C `git`) and shadow
(`irontomb-mcp`, `elygit-shadow`) backends while stripping secrets, bearer
tokens, API keys, passwords, cookies, access codes, and email addresses before
any note enters the bounded event buffer.

## Guarantees

- `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]`.
- Bounded input and note length (`MAX_TELEMETRY_TEXT_BYTES = 4096`).
- Bounded event retention (`MAX_TELEMETRY_EVENTS = 256`) with saturating drop
  accounting.
- Lock-free `AtomicDogfoodCounters` verified with Loom DPOR.
- Zero external runtime dependencies.
- All known secret prefixes, sensitive `key=value`/`key: value` pairs, long
  mixed-class tokens, email-shaped PII, NUL bytes, and control characters are
  redacted or stripped before storage.

## Safety Model

During Shadow Dogfood (`shadow_mode = true`), Linear, GitHub, and upstream C
`git` remain 100% authoritative. Telemetry records outbound blocks as monotonic
counters and never stores credentials or raw upstream payloads.
