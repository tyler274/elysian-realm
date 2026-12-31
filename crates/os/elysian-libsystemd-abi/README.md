# elysian-libsystemd-abi

Clean-room `libsystemd.so.0` C-ABI facade (`DAB-2004` / `DAB-3409`, Milestones `M47.4` / `M49.2`).

## Role

- Wraps `elysian-systemd-client` in a `cdylib` + `rlib` exporting 110 version-scripted symbols (`108` stock `libsystemd.so.0` exports with exact `LIBSYSTEMD_209`..`LIBSYSTEMD_254` tags + `2` safe companion wrappers).
- Fixes `sd_pid_notify@LIBSYSTEMD_214` and `sd_notify_barrier@LIBSYSTEMD_246`.
- Covers `sd_notify*`, `sd_listen_fds*`, `sd_id128_*` (with clean-room RFC 2104 HMAC-SHA256 app-specific derivation), `sd_journal_*` (cursor navigation, match expressions, enumeration, threshold), `sd_bus_*` (`default*`, unique/well-known names, `SdBusError` with `_need_free = 0`), `sd_event_*` / `sd_event_source_*`, and `sd_login_*` queries.
- Pure-safe handle table, `sd_id128`, and runtime state live in `src/core.rs` and `src/id128.rs` (`#![forbid(unsafe_code)]`).
- Isolated `src/ffi.rs` uses integer slot IDs via `ptr::without_provenance_mut`, strict `NULL`/bounds/UTF-8 checks, `catch_unwind` isolation, zero foreign `malloc`/`free` mixing, and `missing_safety = 0`.
- License: `MIT OR Apache-2.0`, zero LGPL-2.1 C `systemd` source code.

## Limitations

- String-returning `sd_pid_get_*`, `sd_session_get_*`, and `sd_uid_get_*` use caller-supplied `(ret_buf, buf_len)` buffers to avoid mixing Rust and libc allocators.
- `sd_{bus,journal,event}_get_fd` allocate a pure-safe RAII `std::io::pipe` wake fd lazily on Unix (returning `-EBADF` for closed handles and `-EOPNOTSUPP` on non-Unix).
- Full live OpenSSH 10.6 / `dbus-broker` / `PipeWire` / `Wayland` Stage-2 integration is gated on `DAB-3380` (`M45.19`).
- When linking the `cdylib` with `rust-lld`, `VER_NDX_GLOBAL` reassignment warnings (`M47-8`) originate from stable `rustc` emitting an implicit anonymous `--version-script` ahead of `cargo:rustc-cdylib-link-arg`; `libsystemd.map` itself has zero duplicate symbols (`dups=0`, checked by `libsystemd_abi_tests.rs`).
