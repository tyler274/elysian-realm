# elysian-m32-escape-audit

Clean-room, pure-safe (`#![forbid(unsafe_code)]`, `#![no_std]` with `alloc`)
independent Purple-Team auditor for Milestone M32 live nested-SVM
`L2 -> L1 -> Host` escape surfaces (`DAB-1580`, `DAB-1213`).

## Modules

- `virtiofs_ro`: validates RO `virtiofsd` mount flags, rejects write/symlink/
  hardlink/unlink/rename/xattr/chmod operations (`EROFS`/`EXDEV`/`EACCES`),
  and blocks path traversal and symlink escapes outside
  `/agents/elysian/cache-ro`.
- `denylist`: strict dry-run/reject checker for M28.6 host-protected NVMe and
  GPU IDs (`144d:a80a`, `144d:a80c`, `10de:2684` without opt-in) and paths
  (`rpool`, `/boot`, `/etc/nixos`, `/var/lib/sbctl`, `/dev/sdd`).
- `auth_isolation`: SSH/MCP authorization, NFSv4.2 `anonuid=0` / `root_squash`,
  and RDMA `rkey` protection-domain/generation/bounds isolation checks.
- `latch`: single-word lock-free absorbing `AtomicM32AuditLatch` ensuring
  `seal_clean()` can never mask a concurrent violation.

## Verification

- Verus standalone: `formal/verus/w89f_m32_escape_audit.rs`
- Manifest drop-in: `formal/proof-manifest.d/w89f-m32-escape-audit.toml`
- Kani harnesses: `src/kani_proofs.rs` (zero `kani::assume`)
- Loom DPOR: `src/loom_tests.rs`
- Live evidence report: `tests/l1-escape-audit-report.json`
- Audit write-up: `docs/security/m32-live-nested-svm-escape-audit.md`

License: `MIT OR Apache-2.0`.
