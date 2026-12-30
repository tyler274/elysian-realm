# elysian-systemd-nss-pam

Clean-room (`MIT OR Apache-2.0`) `libnss_systemd.so.2` and `pam_systemd.so`
C-ABI facade crate for Elysia (`DAB-2005`, Milestone `M47.5`).

## Safety boundary

- `src/core.rs` enforces `#![forbid(unsafe_code)]`: glibc NSS and Linux-PAM
  status constants, bounded account tables, `elysian-logind` session lifecycle
  integration, `XDG_RUNTIME_DIR` / `XDG_SESSION_ID` formatting, and the
  lock-free `AtomicNssPamState` fault latch.
- `src/ffi.rs` isolates minimal audited `extern "C"` shims with
  `unsafe_op_in_unsafe_fn = "deny"`, `NULL`/length/UTF-8/`ERANGE` checks,
  `catch_unwind`, integer handle IDs (`ptr::without_provenance_mut`), caller-
  buffer-only string packing (no escaping heap pointers), and `// SAFETY:` on
  every unsafe block (`missing_safety = 0`).

## Scope note

This crate exports both `_nss_systemd_*` and `pam_sm_*` symbols in one
version-scripted `cdylib` (`nss_pam.map`). Live `libpam.so` callback linking
(`pam_get_user`/`pam_putenv`), separate SONAME packaging for
`libnss_systemd.so.2` vs `pam_systemd.so`, and L1 OpenSSH `UsePAM = true`
integration are wired in `M45.19` (`DAB-3380`) / `M47.6` (`DAB-2006`).
Zero LGPL-2.1 C `systemd` source code is used.
