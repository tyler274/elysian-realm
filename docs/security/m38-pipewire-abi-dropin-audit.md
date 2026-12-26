# Milestone M38 Purple-Team Security Audit: PipeWire/JACK C-ABI Drop-Ins

- **Ticket**: `DAB-1698` / `DAB-1213` (Wave 97 Track `97E`, `M38.5`)
- **Scope**: Merged `97A` (`er#364`, `b5d186b3`), `97B` (`er#366`, `519016b1`), `97C` (`er#365`, `9d073de0`)
- **Companion crate**: `crates/elysian-m38-audit` (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`)
- **Verus spec**: `formal/verus/w97e_m38_audit.rs` (standalone `fn main() {}`, `0` escapes)

## Executive Summary

All five M38 crates are clean-room `MIT OR Apache-2.0` implementations with zero
GPL/LGPL source copied. The entire M38 surface introduces exactly **`1` `unsafe`
block (`1` line)** across `elysian-libpipewire-abi/src/ffi.rs:66`; the other
four crates (`elysian-pw-pulse`, `elysian-pw-alsa`, `elysian-libjack-abi`,
`elysian-pw-cli`) contain zero `unsafe` blocks. Repository-wide
`formal/unsafe-ratchet.json` remains strictly bounded at
`blk=497, fn=155, impl=4, ln=4176, nosaf=209` (`crates=147, forbid=142`).

No critical or high-severity memory-corruption exploits were found in the
current pure-safe core implementations. Three medium-severity boundary hardening
gaps (`M38-1`, `M38-2`, `M38-3`) and four low-severity items (`M38-4` to
`M38-7`) are recorded below for the follow-on live socket and `cdylib` wiring.

## Findings Matrix

| ID | Severity | Track / Location | Finding | Mitigation / Audit Predicate |
| --- | --- | --- | --- | --- |
| `M38-1` | Medium | `97A` `crates/elysian-libpipewire-abi/src/core.rs:278-283`, `src/ffi.rs:334-352` | `pw_properties_get` releases `GLOBAL_RUNTIME` mutex and returns a raw `*const c_char` into `CString`. Any later `pw_properties_set` on the same key or `pw_properties_free` drops the `CString` (UAF). | Documented caller contract only today. Before live C callers run concurrently, pin/arena-allocate property strings or bind lifetimes to `PwProperties` with generation guards (`check_pw_prop_ptr_generation`). |
| `M38-2` | Medium | `97A` `crates/elysian-libpipewire-abi/src/ffi.rs:59-71` | Only `unsafe` block in M38 calls `CStr::from_ptr(ptr).to_bytes()` before checking `bytes.len() > ABI_PROP_MAX_BYTES (4096)`. A non-NUL-terminated pointer causes an unbounded scan / fault. | Replace with a bounded `strnlen`-style scan stopping at `ABI_PROP_MAX_BYTES + 1` (`check_cstr_bounded_scan`). |
| `M38-3` | Medium | `97A` `crates/elysian-libpipewire-abi/src/ffi.rs:73-109, 362-373` | `pw_registry_bind` checks only `reg.is_null()` without verifying `HandleKind::Registry` liveness, and allocates `HandleKind::Stream`. Also `alloc_handle`/`destroy_handle`/`set_handle_active`/`pw_properties_{set,get}` do not gate on `GLOBAL_LATCH.is_faulted()`. | Validate `HandleKind::Registry` and gate all `extern "C"` mutations on `GLOBAL_LATCH` (`check_pw_registry_bind_kind`, `check_abi_fault_gate`). |
| `M38-4` | Low | `97A` `crates/elysian-libpipewire-abi/src/ffi.rs:192-269` | `pw_core_disconnect` returns `0` even when `destroy_handle` fails (`InvalidHandle` / wrong kind). `pw_context_connect`, `pw_stream_new`, and `pw_filter_new` check non-null only without verifying parent handle liveness/kind. | Propagate `-EINVAL` on failed `destroy` and verify parent handle kind. |
| `M38-5` | Low | `97C` `crates/elysian-libjack-abi/src/ffi.rs:30-36, 63-67, 92-98, 185-191`, `src/core.rs:160-175` | `jack_client_open`, `jack_port_register`, `jack_port_flags`, and `jack_midi_get_event_count` cast `u32` through `c_int`, masking bit-31 values to `0`. `client_close` removes the handle from `active_clients` without removing it from `JackGraph`. `seq_name` uses `wrapping_add(1)`. | Return `u32` directly from `with_rt` via an out-param or widen sentinel to `i64`; prune closed clients from `JackGraph`; reject IDs >= `i32::MAX` (`check_jack_handle_encoding`). |
| `M38-6` | Low | `97C` `crates/elysian-libjack-abi/src/core.rs:223-236, 312`, `97A` `src/core.rs:359` | Neither `libpipewire-abi` nor `libjack-abi` calls `fault()`/`latch_fault()` when `catch_unwind` catches a panic in FFI. `jack_set_process_callback` records raw callback address as `usize` (safe while never invoked). | Latch permanent fault inside panic recovery paths; enforce callback unregistration fence before live audio-thread invocation. |
| `M38-7` | Low | `97B` `crates/elysian-pw-pulse/src/protocol.rs:252-256`, `crates/elysian-pw-alsa/src/{pcm,ctl}.rs` | `alloc_id` / `ctl.rs::register` use `saturating_add(1)` (theoretical collision at `u32::MAX`); `SetClientName`/device names lack a core length cap; `advance_{appl,hw}_ptr` uses `wrapping_add(frames) % ring_frames`; `kani_alsa_queued_frames_bounded` verifies the formula inline instead of calling `queued_frames()`. | Bound names `<= 4096` bytes at socket boundary (`check_pulse_frame_and_name`), reject `u32::MAX` IDs (`check_id_alloc_no_collision`), widen pointer math to `u64` (`check_alsa_ptr_advance_widened`). |
| `M38-8` | Info (Pass) | `97C` `crates/elysian-pw-cli/src/lib.rs`, `formal/unsafe-ratchet.json` | `pw-cli` enforces `MAX_CLI_ARG_LEN=128`, `MAX_CLI_ARGS=16`, `MAX_SNAPSHOT_NODES=64`, blocks `..`, control bytes, and shell metacharacters, and escapes JSON. No new `SCM_RIGHTS` FD-passing code exists in `97A`-`97C` (zero new FD-leak surface); ratchet strictly contained (`blk=497, ln=4176, nosaf=209`). | Future `pipewire-pulse` Unix socket server must enforce `M38_SCM_RIGHTS_MAX_FDS=16` and close-on-error FD accounting (`check_scm_rights_fd_balance`). |

## Residual Scope

- Live Unix socket `pipewire-pulse` daemon wiring, `cdylib` packaging of
  `libpipewire-0.3.so.0` / `libjack.so.0` / `libasound_module_{pcm,ctl}_pipewire.so`,
  and interactive DAW/desktop client fuzzing are outside `97A`-`97C` and remain
  tracked under Milestone `M38` follow-on integration.
- `97D` (`scripts/pipewire_abi_oracle.py`) and `97F` (`ch52` + Zen 5 report) are
  disjoint in-flight tracks and were not audited in this crate.
