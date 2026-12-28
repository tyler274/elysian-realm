# AnTT Zero-C Swap Blueprint (`mimalloc -> ElyMalloc`, `libc -> elysian-sys`)

- **Ticket**: `DAB-3414` (Milestone `M50.1`)
- **Upstream target**: `tyler274/rattle/antt`
- **Bridge crate**: `crates/elysian-antt-bridge/` (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`)
- **NixOS module**: `nix/modules/elysian-antt.nix` (zero-IFD, `enable = false` by default)

## Goal

Eliminate foreign C runtime dependencies from `antt-core` and `antt-lsp` when
running on Elysia and L0/L1 Linux hosts by replacing `mimalloc` with `ElyMalloc`
and `libc` with `elysian-sys`.

## Component Mapping

| Subsystem | Legacy Dependency | Replacement Crate | Safety Invariant | Status |
| --- | --- | --- | --- | --- |
| Allocator | `mimalloc` | `elymalloc` | Zero foreign C malloc/free; guard pages and quarantine enabled | ReadyToWire |
| SyscallRuntime | `libc` | `elysian-sys` | Direct `x86_64` / `aarch64` syscall trampoline with zero `libc` dep | ReadyToWire |
| Sandbox | Ambient process environment | `elysian-antt-bridge` | `offline_only = true`, bounded `max_jobs` (`1..=64`) and `max_cache_bytes` | Complete |
| CacheStorage | Shared `/tmp` cache | `elysian-antt-bridge` | Dedicated `ANTT_CACHE_DIR` outside `/tmp`, `/var/tmp`, `/home`, and protected roots | Complete |

## Clean-Cache `antt-core --show` Gate

1. Validate `CacheConfig` (`validate_cache_config`) and `AnttProject`
   (`validate_project`, including Kahn topological cycle rejection).
2. Run `antt-core` with `ANTT_CACHE_DIR` set to the validated isolated directory
   and `offline_only = true`.
3. Parse `antt-core --show` output with `parse_show_output` (rejecting NUL bytes,
   malformed lines, duplicate `module:` headers, and excessive bytes/lines).
4. Enforce `verify_show_policy` against `AxiomPolicy::core_only()` (or an
   explicitly approved project allowlist). Escape tokens (`sorry`, `admit`,
   `trust_me`, `unsafe_axiom`) are unconditionally rejected.
5. Frame `antt-lsp` traffic strictly through `encode_lsp_frame` /
   `decode_lsp_frame` with hard header count, header line, and body byte limits.

## Rollout Steps in `tyler274/rattle/antt`

1. Replace the `mimalloc` global allocator dependency with `elymalloc` under
   a Cargo feature gate (keeping host default testing green while Elysia builds
   enable `elymalloc`).
2. Replace `libc` syscall calls with `elysian-sys` (`host_getpid`,
   `host_clock_gettime`, `host_openat2`, `host_pipe2`, `host_read`,
   `host_write`, `host_close`) and run `scripts/check-zero-c-deps.py`.
3. Wire `elysian-antt-bridge` into CI clean-cache proof checks and record
   measured `antt-core --show` results.
