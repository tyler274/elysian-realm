# Milestone M47 Purple-Team Security Audit: Pure-Rust Systemd Stack

- **Ticket**: `DAB-2007` / `DAB-1213` (Milestone `M47.7`, independent separation-of-duties review of `M47.1`-`M47.6`)
- **Audited Commits** (`tyler274/elysian-realm` `main`, base `1b8f798c810785452b298c0105d8cb396fc0e14b`):
  - `M47.1`: `#411` (`954a968`, `elysian-systemd-core`, `elysian-init`)
  - `M47.2`: `#414` (`b1d8336`, `elysian-journald`, `elysian-logind`, `elysian-sysdaemons`)
  - `M47.3`: `#416` (`1d95fa3`, `elysian-udevd`, `elysian-libudev-abi`)
  - `M47.4`: `#415` (`bd2b66d`, `elysian-systemd-client`, `elysian-libsystemd-abi`)
  - `M47.5`: `#418` (`58641f6`, `elysian-systemd-cli`, `elysian-systemd-nss-pam`)
  - `M47.6`: `#419` (`1b8f798`, `elysian-systemd-oracle`, `nix/modules/elysian-systemd.nix`, `tests/systemd-abi-baseline.json`)
- **Companion crate**: `crates/elysian-systemd-audit/` (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`)
- **Formal artifacts**: `formal/verus/m47_7_systemd_audit.rs`, `formal/lean/M47_7SystemdAudit.lean`, `formal/proof-manifest.d/m47-7-systemd-audit.toml`

## Executive Summary

All 12 Milestone M47 crates are clean-room `MIT OR Apache-2.0` Rust crates with
zero external runtime or C dependencies (`libc`, `cc`, `bindgen`, `pkg-config`
absent from all 12 manifests) and zero copied LGPL-2.1 C `systemd` source code.
Nine of the 12 crates enforce `#![forbid(unsafe_code)]`. The three C-ABI facade
crates (`elysian-libudev-abi`, `elysian-libsystemd-abi`, and
`elysian-systemd-nss-pam`) isolate pure logic in safe `core.rs` modules and
confine `extern "C"` shims to `ffi.rs` with `catch_unwind`, opaque integer
handle IDs, NULL/bounds/UTF-8 checks, and `// SAFETY:` documentation on every
`unsafe` block.

No Critical or High-severity vulnerabilities and no LGPL-2.1 provenance
violations were found. Eight Low-severity hardening or parity items (`M47-1`
through `M47-8`) are documented below for follow-on remediation.

## Findings Matrix

| ID | Severity | Location | Finding | Status |
| --- | --- | --- | --- | --- |
| `M47-1` | Low | `crates/elysian-systemd-cli/src/cli.rs:598-604` | `dispatch_udevadm` `"control"` branch omits `require_privileged(state)`, unlike `"trigger"` at line 575 (`#6380`). | Closed in `DAB-3408` (`M49.1`) |
| `M47-2` | Low | `crates/elysian-systemd-cli/src/dbus.rs:84-95` | `DbusDispatcher::call` validates `req.destination` syntax but does not verify that `destination` matches the target object path owner. | Closed in `DAB-3408` (`M49.1`) |
| `M47-3` | Info | `crates/elysian-systemd-cli/src/varlink.rs:70-144` | `VarlinkDispatcher::call` is read-only and bounds frames to `MAX_VARLINK_MSG_BYTES = 16_384`, rejects control bytes, validates hostnames/accounts, and escapes JSON output via `json_escape`. | Pass |
| `M47-4` | Low | `crates/elysian-sysdaemons/src/lib.rs:70-78` | `is_safe_abs_path` blocks `..`, `\`, and control bytes, but does not deny protected mounts (`/boot`, `/dev`, `/etc`, `/proc`, `/sys`, `/rpool`, `/var/lib/sbctl`) or trailing `/.`; octal mode bits are not masked in `parse_tmpfiles`. | Closed in `DAB-3408` (`M49.1`); live `O_NOFOLLOW`/`openat2` pending `DAB-3380` |
| `M47-5` | Low | `crates/elysian-libudev-abi` / `elysian-udevd` (`#6353`) | Carry-forward non-blocking items: derive pointer after `strings.insert` (`core.rs:168-169`), roll back `build_list_chain` on partial error (`core.rs:322-347`), return `Err(SymlinkCycle)` on depth exhaustion (`devnode.rs:172-181`), slice content on UTF-8 char boundary (`sysfs.rs:272`). | Closed in `DAB-3408` (`M49.1`) |
| `M47-6` | Low | `nix/modules/elysian-systemd.nix` | `isSafeAbsPath` blocks `/`, `..`, `//`, `/./`, `/.`, `/dev`, `/etc`, `/boot`, `/proc`, `/sys`, and `/var/lib/sbctl`; can also deny `/rpool` for parity with sibling NixOS modules (`#6380`). | Closed in `DAB-3408` (`M49.1`) |
| `M47-7` | Low | `crates/elysian-systemd-oracle/src/elf_oracle.rs:79` | `strip_version_script_comments` pushes `bytes[i] as char`; safe for ASCII version scripts, should switch to char iteration if non-ASCII comments appear (`#6380`). | Closed in `DAB-3408` (`M49.1`) |
| `M47-8` | Low | `elysian-libudev-abi`, `elysian-libsystemd-abi`, `elysian-systemd-nss-pam`, `elysian-libnss-systemd-abi`, `elysian-pam-systemd-abi` linker scripts | All 5 `.map`/`.ver` scripts verified 0 duplicate symbols (`dups=0`); `rust-lld` emits `attempt to reassign symbol ... of VER_NDX_GLOBAL to version ...` because stable `rustc` emits an implicit anonymous `--version-script` ahead of `cargo:rustc-cdylib-link-arg` (`#6372`). Exact `@@VERSION` output remains verified in `tests/systemd-abi-baseline.json` (`108/108` `libsystemd`, `92/92` `libudev`). | Upstream `rustc` limitation (documented in `DAB-3500`; `dups=0` enforced) |

## Adversarial Coverage (`elysian-systemd-audit`)

- **Unit parsing, drop-ins, `%` specifiers, DAG (`M47.1`)**: rejects `../evil.conf` drop-in traversal, NUL bytes, unknown `%Z` specifiers, `..` specifier values, output over `MAX_SPECIFIER_OUTPUT_BYTES = 4_096`, and cyclic `Requires`/`After` graphs.
- **PID 1 supervision (`M47.1`)**: rejects cgroup v2 traversal (`../escape.slice`, `../evil.service`), non-`.slice` parents, invalid `FDNAME=` (`""`, `bad/name`, `bad:name`), `MAINPID=0`, oversized `NOTIFY_SOCKET` payloads, NUL bytes, `FDSTORE` overflow beyond `MAX_FDSTORE = 64`, and verifies backoff saturates at `MAX_BACKOFF_MS` and sliding-window burst limits trip cleanly.
- **Journald & logind (`M47.2`)**: verifies `JournalRing` holds `active_len <= 16`, `rotated_segments <= 2`, and `total_bytes <= 4_096` under 200-entry flood, strips C0/DEL control bytes, rejects invalid field keys, and verifies `LogindManager` rejects non-owner lock/terminate/inhibitor release (`PermissionDenied`), invalid seat IDs, and unknown inhibitor bits.
- **Sysdaemons & tmpfiles (`M47.2`)**: verifies `is_safe_abs_path` rejects `..`, `\`, and NUL, rejects unsafe symlink targets, rejects invalid account names/hostnames/timezones, and documents `M47-4`.
- **Udevd (`M47.3`)**: verifies `RUN`, `PROGRAM`, and `IMPORT` directives fail closed (`DisallowedDirective`), `MODE="04755"` fails closed, `DEVNODE_MODE_MASK == 0o0777`, `/dev` and `/sys` traversals are rejected, and `glob_match_bounded` resists backtracking within `MAX_GLOB_STEPS`.
- **D-Bus & Varlink (`M47.5`)**: verifies `org.freedesktop.systemd1` denies unprivileged `StartUnit` (`DBUS_ERR_ACCESS_DENIED`), malformed D-Bus IDs fail (`DBUS_ERR_INVALID_ARGS`), oversized Varlink frames fail (`VARLINK_ERR_INVALID_PARAMETER`), and reproduces `M47-1` and `M47-2`.
- **FFI facade boundaries (`M47.3`, `M47.4`, `M47.5`)**: exercises `UdevAbiRuntime::ctx_ref`, `AbiRuntime::get_journal_data` (per-journal cache fix from `#6353`), `parse_listen_env` overflow, `is_valid_journal_key`, `is_safe_nss_field`, `NssPamRuntime::close_pam_session`, and `elysian-systemd-oracle` version-script diffing.
- **Clean-room provenance**: confirms `MIT OR Apache-2.0`, zero `libc`/`cc`/`bindgen`/`pkg-config` deps, `#![forbid(unsafe_code)]` on 9/12 crates, and `catch_unwind` + `// SAFETY:` on all 3 FFI facades.

## Unverified Live OS Items (Pending `DAB-3380` / `M45.19`)

- Live PID 1 Stage-2 boot on Elysia using `elysian-init` (including real `SCM_RIGHTS` descriptor lifecycle and `SCM_CREDENTIALS` peer-UID verification on `NOTIFY_SOCKET` and `journald`).
- Live privileged `tmpfiles.d` executor using `openat2` / `O_NOFOLLOW` against symlink/TOCTOU races.
- Live Wayland/SDDM consumer integration against `libudev.so.1` and `libsystemd.so.0`.
- Live OpenSSH `UsePAM = true` session enrollment against `pam_systemd.so` and `libnss_systemd.so.2`.
- Symbol-coverage gaps documented honestly in `tests/systemd-abi-baseline.json` (`libsystemd.so.0`: `24/886` matched, `2` version mismatches; `libudev.so.1`: `81/92` matched, `2` version mismatches).
