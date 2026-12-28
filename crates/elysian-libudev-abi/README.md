# elysian-libudev-abi

Clean-room `libudev.so.1` (`LIBUDEV_183+`) C-ABI facade (`cdylib` + `rlib`)
wrapping `elysian-udevd`.

## License

Dual-licensed under `MIT OR Apache-2.0`. Zero LGPL-2.1 code and zero external
or C runtime dependencies.

## Safety Boundary

- `src/core.rs` is marked `#[forbid(unsafe_code)]` and manages opaque
  strict-provenance handle IDs, checked refcounts, bounded `CString` arenas,
  device enumeration, monitor subscriptions, HWDB queries, queue state, and a
  lock-free `AtomicAbiLatch`.
- `src/ffi.rs` isolates the `extern "C"` boundary with null checks and
  `catch_unwind` on every exported symbol. It contains exactly one audited
  `unsafe` block (one line) in `read_cstr_checked` for `CStr::from_ptr`, with
  bounded length (`MAX_CSTR_BYTES`) and UTF-8 validation.
- `abi/libudev.ver` exports versioned `LIBUDEV_183`, `LIBUDEV_196`,
  `LIBUDEV_215`, and `LIBUDEV_247` symbols for Linux `cdylib` builds and hides
  all other symbols (`local: *;`).

## Known Limitations

- `udev_monitor_get_fd` and `udev_queue_get_fd` return `-1` when no OS netlink
  or queue file descriptor is attached.
- `udev_set_userdata` / `udev_get_userdata` stores pointer values in
  thread-local storage so full provenance is preserved without `unsafe impl Send`.

## Verification

- Unit and integration tests: `cargo test -p elysian-libudev-abi`
- Kani bounded model checking: `cargo kani -p elysian-libudev-abi`
- Loom DPOR concurrency check: `RUSTFLAGS="--cfg loom" cargo test -p elysian-libudev-abi --release`
- Miri Tree Borrows check: `cargo +nightly miri test -p elysian-libudev-abi`
- Verus and Lean 4 models: `formal/verus/m47_3_udevd_libudev_abi.rs` and
  `formal/lean/M47_3UdevdLibudevAbi.lean`
