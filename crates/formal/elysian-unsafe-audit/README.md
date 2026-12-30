# elysian-unsafe-audit

Pure-safe (`#![forbid(unsafe_code)]`), zero-dependency Rust CLI and library that inventories
production `unsafe` code across Rust workspaces, classifies each site, checks `// SAFETY:`
documentation coverage, verifies `#![forbid(unsafe_code)]` crate targets, and enforces a
monotonic JSON ratchet (`formal/unsafe-ratchet.json`) in CI.

## Commands

```text
elysian-unsafe-audit scan <repo-root> [--repo <name>] [--json]
elysian-unsafe-audit check --root <repo-root> --baseline <json> --repo <name>
elysian-unsafe-audit self-test
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
