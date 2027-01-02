# Milestone M55.3 Purple-Team Audit Addendum: Pure-Rust Systemd Stack

- **Ticket**: `DAB-3464` / `DAB-1213` (follow-up to `M47.7` `docs/security/m47-pure-rust-systemd-audit.md`)
- **Scope**: `crates/os/elysian-systemd-{audit,cli,client,core,nss-pam,oracle}` and `nix/modules/elysian-systemd.nix`
- **Status**: Zero Critical/High findings; three concrete defects fixed in `DAB-3464` (`M55-1`, `M55-2`, `M55-3`), `M55-4` closed in Wave 32M (`#503`, `aea4f6a8`), `M55-5` documented pass; live guest items honestly marked pending. (Related Wave 32/36 IPC wiring landed in `#495` `b1944ae4`, `#496` `0ed5ae56`, and `#533` `db32889f`.)

## Findings & Remediations

| ID | Severity | Location | Finding | Status |
| --- | --- | --- | --- | --- |
| `M55-1` | Medium | `crates/os/elysian-systemd-audit/src/audit.rs:482,500,511` | `audit_provenance_and_source_hygiene` still joined `crates/<crate_name>` instead of `crates/os/<crate_name>`, causing `full_m47_purple_team_audit_passes_with_zero_blockers` to panic when reading `Cargo.toml`/`lib.rs`/`ffi.rs` after the domain layout migration. | Fixed in `DAB-3464` |
| `M55-2` | Medium | `nix/modules/elysian-systemd.nix:56-88` | `isSafeAbsPath` denied `/boot`, `/dev`, `/etc`, `/proc`, `/sys`, `/rpool`, and `/var/lib/sbctl`, but allowed `/tmp`, `/var/tmp`, `/home`, and `/root`, even though `cfg.libDir` is exported as `LD_LIBRARY_PATH` and written into `/etc/pam.d/elysian-*`. | Fixed in `DAB-3464` (and enforced by `audit_provenance_and_source_hygiene`) |
| `M55-3` | Low | `crates/os/elysian-systemd-core/src/specifier.rs:53-56` | `expand_specifiers` rejected `\0` in `input` and C0/DEL control bytes in replacement values, but allowed non-NUL C0/DEL bytes (`0x01..=0x1f`, `0x7f`) inside the format string itself. | Fixed in `DAB-3464` (+ unit tests) |
| `M55-4` | Low | `crates/os/elysian-systemd-nss-pam/src/ffi.rs:318-322,373-377,430-434` | On malformed/unterminated/non-UTF-8 `name`, `_nss_systemd_getpwnam_r` / `_nss_systemd_getgrnam_r` / `_nss_systemd_initgroups_dyn` set `*errnop = EINVAL` and return `NSS_STATUS_NOTFOUND`. Fail-closed, but `NSS_STATUS_UNAVAIL` is closer to glibc convention for invalid caller input. | Closed (`aea4f6a8`, `#503`) |
| `M55-5` | Info | `crates/os/elysian-systemd-nss-pam/src/core.rs:395-401,444-451` | `destroy_pam_handle` and `close_pam_session` decrement `latch.close_one()` before calling `logind.terminate_session(...)`. Safe because any termination failure trips the absorbing fault latch, preventing subsequent opens. | Pass (documented) |

## Unverified Live OS Items

- Live Stage-2 PID-1 boot under `elysian-init` vs stock `systemd 262.2` in `128 / 256 / 512 MiB` VMs (RSS, OOM margin, boot latency, IPC throughput).
- Live `SCM_RIGHTS` / `SCM_CREDENTIALS` enforcement on `NOTIFY_SOCKET` and `journald`.
- Live `openat2` / `O_NOFOLLOW` `tmpfiles.d` execution and OpenSSH `UsePAM = true` with `pam_systemd.so` / `libnss_systemd.so.2`.
- Global `LD_LIBRARY_PATH` scoping when `overlayMode == "ld-library-path"` on multi-user NixOS systems (prefer `etc-ld-nix-so` or `package-override` once validated live).
