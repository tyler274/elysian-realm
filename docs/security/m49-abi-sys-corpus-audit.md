# Milestone M49 Independent Purple-Team Security Audit

- **Ticket**: `DAB-3412` (`M49.5`)
- **Separation of duties (`DAB-1213`)**: audited independently of the authors of `M49.1` (`DAB-3408`), `M49.2` (`DAB-3409`), `M49.3` (`DAB-3410`), and `M49.4` (`DAB-3411`).
- **Base commit**: `2d145cb1aee55b3844273c6cadf678666e6258d8`
- **Harness**: `crates/elysian-m49-audit/` (`#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`)
- **Result**: **PASS** (0 `CRITICAL` / `HIGH` findings, 0 GPL/LGPL/vendor-blob contamination, 3 non-blocking `LOW` hardening notes, 1 `INFO` note).

## Audited Scope

All seven M49 crates declare `license = "MIT OR Apache-2.0"` with zero external C
dependencies and zero committed GPL/LGPL binaries or vendor blobs:

- `elysian-sys` (`M49.3`)
- `elysian-libudev-abi` (`M49.1`)
- `elysian-libsystemd-abi` (`M49.2`)
- `elysian-libnss-systemd-abi` (`M49.2`)
- `elysian-pam-systemd-abi` (`M49.2`)
- `elysian-app-corpus-oracle` (`M49.4`)
- `elysian-systemd-oracle` (`M47.6`/`M49.1`-`M49.2`)

## Findings Register

| ID | Severity | Location | Finding & Evidence |
| --- | --- | --- | --- |
| `M49-01` | `LOW` | `crates/elysian-sys/src/error.rs:45-50` | `ElysiaError::from_raw_result(raw)` treats all negative `isize` values as `Err(...)` instead of restricting to Linux's canonical `-4095..=-1` error range (`#6400`). Safe for current scalar/fd wrappers, but future pointer-returning wrappers such as `mmap` should check `-4095..=-1` explicitly. |
| `M49-02` | `LOW` | `crates/elysian-libsystemd-abi/src/ffi.rs:211` | `sd_listen_fds` casts `entries.len() as c_int` (`#6413`). Safe today because `MAX_LISTEN_FDS = 64`; prefer `c_int::try_from` for defense in depth. |
| `M49-03` | `LOW` | `crates/elysian-app-corpus-oracle/src/parsers.rs:229-232` | `parse_macho_or_fat` validates `off.checked_add(sz)`, `sz != 0`, `off >= table_end`, and `end <= bytes.len()`, but does not yet reject overlapping Fat32 slice ranges (`#6427`). |
| `M49-04` | `INFO` | `crates/elysian-pam-systemd-abi/src/lib.rs:1-91` | Split `pam_systemd.so` facade contains zero `unsafe` blocks and zero `unsafe` functions (`#[allow(unsafe_code)]` solely on the four `#[unsafe(no_mangle)]` exports), uses opaque integer handle IDs (`pamh.addr()`), and isolates panics with `catch_unwind`. |

## Inline Assembly & Syscall Trampoline Review (`elysian-sys`)

- **`x86_64` (`crates/elysian-sys/src/arch/x86_64.rs:19-31`)**: `syscall` uses
  `inlateout("rax") nr as isize => ret`, `rdi`/`rsi`/`rdx`/`r10`/`r8`/`r9`,
  clobbers `rcx` and `r11`, and sets `options(nostack, preserves_flags)`.
  Because `nomem` is omitted, Rust treats the inline assembly as an implicit
  memory barrier.
- **`aarch64` (`crates/elysian-sys/src/arch/aarch64.rs:19-30`)**: `svc #0` uses
  `x8 = nr`, `inlateout("x0") args[0] => ret`, `x1..x5`, and
  `options(nostack, preserves_flags)` with implicit memory ordering.
- Both trampolines are guarded behind `#[cfg(all(..., not(miri), not(kani)))]`
  so Miri and Kani remain sound.

## ABI FFI & Corpus Sandbox Review

- `elysian-libnss-systemd-abi` packs all `passwd`/`group` strings solely into
  caller-supplied buffers (`push_c_str`), validates UTF-8 and NUL termination
  within `MAX_NSS_FIELD_BYTES`, uses `checked_add`, and wraps every entry point
  in `catch_unwind`.
- `elysian-app-corpus-oracle` defaults Mode 2 execution to `opt_in = false`,
  rejects `..`, `//`, `\`, control/DEL bytes, and case-insensitive protected
  roots (`/boot`, `/dev`, `/etc`, `/proc`, `/sys`, `/rpool`, `/var/lib/sbctl`),
  and enforces W^X across ELF64, PE64, and Mach-O 64 headers.

## Unverified

- Live L1/L2 execution of user-supplied external Linux/Windows/macOS release
  binaries, AAGL prefixes, and `larp-more-better` black-box hooks depends on
  `DAB-3380` (`M45.19`) and user-supplied external inputs.
- Dedicated physical GPU silicon paths remain `[hardware-blocked: DAB-638]`.
- `aarch64` hardware execution of `svc #0` was audited statically only.
