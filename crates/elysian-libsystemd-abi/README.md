# elysian-libsystemd-abi

Clean-room, version-scripted `libsystemd.so.0` C-ABI facade (`cdylib` + `rlib`)
wrapping `elysian-systemd-client` (`DAB-2004`, Milestone M47.4), with zero
LGPL-2.1 C systemd code and zero external runtime dependencies.

## Safety Model

- Crate root enforces `#![deny(unsafe_code)]`; all `extern "C"` exports live in
  the isolated `ffi` module behind `#[allow(unsafe_code)]` and `catch_unwind`.
- Opaque C handles (`SdJournalHandle`, `SdBusHandle`, `SdEventHandle`) encode
  bounded integer slot IDs via `ptr::without_provenance_mut(id)` rather than
  raw heap pointers, preventing use-after-free and double-unref UB.
- Every C string and output buffer parameter checks for `NULL`, length bounds,
  and valid UTF-8 before crossing into `elysian-systemd-client`.
- `libsystemd.map` versions exported symbols under `LIBSYSTEMD_209`,
  `LIBSYSTEMD_221`, `LIBSYSTEMD_227`, and `LIBSYSTEMD_236` on ELF targets.

## License

Dual-licensed under `MIT OR Apache-2.0`.
