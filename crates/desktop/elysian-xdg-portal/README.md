# elysian-xdg-portal

Clean-room pure-safe XDG Desktop Portal daemon (`DAB-3677`, Milestone M68.3) for
Elysian Realm. Zero external dependencies (`std` only), `#![forbid(unsafe_code)]`,
Rust 2024, MSRV 1.89.

## Backends

- `FileChooser`: strict allowed-root confinement rejecting traversal, symlinks,
  and symlink ancestors.
- `ScreenCast`: consent-gated PipeWire DMA-BUF stream token broker.
- `OpenURI`: allowlisted `https`/`http`/`mailto` validation (rejects
  `javascript:`, `data:`, `file:`, control chars, and oversized URIs).
- `Notification`: bounded notification store with control-byte sanitization.
- `Settings`: read-only allowlisted desktop appearance and accessibility keys.
- `Inhibit`: bounded inhibitor cookie tracker with optional hardened Unix socket
  forwarding to `elysian-logind`.
- `Secret`, `Account`, `GlobalShortcuts`: explicitly fail closed.

## CLI

```text
elysian-xdg-portal [--socket PATH] [--allowed-root DIR] [--logind-socket PATH] [--max-requests N] [--check-config]
```
