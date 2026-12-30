# elysian-libpipewire-abi

Clean-room pure-Rust `libpipewire-0.3.so.0` C-ABI facade (`cdylib` + `rlib`) and `libspa-0.2` layout contracts (`DAB-1694`, Milestone M38.1).

## Contents

- Pure-safe core (`src/core.rs`, `#![forbid(unsafe_code)]`) wrapping `elysian-rt-audio`, `elysian-pipewire-proto`, and `elysian-pipewire-graph`.
- `#[repr(C)]` `SpaInterface`, `SpaPodHeader`, and `SpaHook` layout definitions with `sizeof`/`alignof`/`offsetof` assertions matching `libspa-0.2`.
- Opaque-handle lifecycle runtime (`PwAbiRuntime`) eliminating dangling pointer dereferences, use-after-free, and double-free across C callers.
- Single-word lock-free absorbing `AtomicAbiLatch` (`#[cfg(all(test, loom))]` DPOR tested).
- Narrow isolated `extern "C"` FFI boundary (`src/ffi.rs`) exporting `pw_init`, `pw_deinit`, `pw_main_loop_{new,run,quit,destroy}`, `pw_thread_loop_{new,start,stop,destroy}`, `pw_context_{new,connect,destroy}`, `pw_core_disconnect`, `pw_stream_{new,connect,disconnect,destroy}`, `pw_filter_{new,connect,disconnect,destroy}`, `pw_properties_{new,set,get,free}`, and `pw_registry_{bind,destroy}` with null checks and `catch_unwind` on every entry point.

## Safety

- `src/core.rs` enforces `#![forbid(unsafe_code)]`.
- `src/ffi.rs` isolates exactly one `unsafe` block (`read_cstr_checked` bounded to `4096` bytes via `CStr::from_ptr`, documented with a `SAFETY:` comment) and zero `unsafe fn` definitions.
- Zero C/C++ or GPL/LGPL sources copied; clean-room `MIT OR Apache-2.0`.

## Status

- `[hardware-blocked]` End-to-end dynamic linking of unmodified desktop PipeWire clients against `libpipewire-0.3.so.0` awaits live M38 audio daemon integration (`97B`-`97D`).
- Formal verification: standalone Verus model `formal/verus/w97a_libpipewire_abi.rs`, Kani harnesses (zero `kani::assume`), Loom DPOR, and Miri Tree Borrows on `core`.
