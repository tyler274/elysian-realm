# Milestone M59.4 Purple-Team Audit: `elysian-vmm`, PipeWire, and NixOS Cutover

- **Ticket**: `DAB-3478` / `DAB-1213` (follow-up to `M46`, `M37`, `M38`, and `M59.1`)
- **Scope**:
  - `crates/virt/elysian-vmm/src/{backend,devices,machine,main,rpc}.rs`
  - `crates/audio/elysian-pipewire-daemon/src/{main,session,transport,video_dmabuf}.rs`
  - `crates/audio/elysian-pipewire-proto/src/header.rs`
  - `crates/audio/elysian-libpipewire-abi/src/ffi.rs`
  - `nix/modules/{elysian-pipewire-live,elysian-subhost-vm,world-rebuild}.nix`
- **Status**: Synced against Waves 32 and 34 (`#494` `89c0b04b`, `#498` `101f7742`, `#507` `5e98503d`, `#518` `bfd4a8ca`). Zero Critical findings; **3/3 High**, **4/5 Medium** (`M59-VMM-1` partially closed), and **1/3 Low** remediated. Remaining open items: `M59-VMM-1` (subhost Nix device-flag parity), `M59-VMM-4`, and `M59-NIX-1`. Live L1/L2 cutover items remain explicitly marked `PendingLive`.

## 1. Severity Matrix

| Severity | Count | Open | Closed / Documented |
| --- | ---: | ---: | ---: |
| Critical | 0 | 0 | 0 |
| High | 3 | 0 | 3 |
| Medium | 5 | 1 (partial) | 4 |
| Low | 3 | 2 | 1 |
| Info / Pass | 2 | 0 | 2 |

## 2. Detailed Findings & Remediation Table

| ID | Severity | Location | Finding | Remediation Target | Status |
| --- | --- | --- | --- | --- | --- |
| `M59-PW-1` | High | `crates/audio/elysian-pipewire-daemon/src/main.rs:213-266,300-306` | `handle_client_stream` sets no `read_timeout`/`write_timeout` on the accepted `UnixStream`, and `run_daemon` accepts connections in a single-threaded blocking loop. Any client in group `audio` that stalls mid-header or mid-payload hangs the daemon indefinitely (DoS). It also allocates twice per frame (`Vec::with_capacity(16 + size)` plus `vec![0u8; size]`, up to `MAX_MSG_BYTES = 1_048_576` in `elysian-pipewire-proto/src/header.rs:8`). | Set bounded read/write timeouts on accepted streams, reuse a single bounded frame buffer, reject stalled clients without dropping the listener, and consider per-client worker/poll dispatch. | Closed (`5e98503d`, `#507`) |
| `M59-PW-2` | High | `crates/audio/elysian-pipewire-daemon/src/main.rs:178-211,248-255` | `ensure_runtime_dir` uses `path.exists()` (follows symlinks) and does not check mode/ownership of a pre-existing runtime directory. `bind_unix_socket` unlinks any non-directory file (including symlinks or regular files) instead of requiring `meta.file_type().is_socket()`, and performs `chmod 0660` after `UnixListener::bind` without verifying parent directory bits first. `handle_client_stream` also ignores `hdr.n_fds` instead of rejecting non-zero values while `SCM_RIGHTS` FD passing is unimplemented. | Match `elysian-vmm`'s `RpcServer::bind` pattern (`symlink_metadata` on parent and target, reject symlinks/non-sockets, verify no world access bits on parent) and return an error when `hdr.n_fds != 0`. | Closed (`5e98503d`, `#507`) |
| `M59-PW-3` | High | `nix/modules/elysian-pipewire-live.nix:190-220` | `systemd.tmpfiles.rules` creates `${cfg.runtimeDir}` as `0750 root audio`, yet `systemd.services.elysian-pipewire` sets `Group = "audio"` without `User = ...` (running the network/socket-parsing daemon as `root`). | Allocate a dedicated unprivileged `elysian-pipewire` system user (with `SupplementaryGroups = [ "audio" ]`) and adjust tmpfiles ownership and `RuntimeDirectory` accordingly. | Closed (`89c0b04b`, `#494`) |
| `M59-PW-4` | Medium | `crates/audio/elysian-pipewire-daemon/src/transport.rs:66`; `nix/modules/elysian-pipewire-live.nix:25-36` | Both `validate_socket_path` and `elysian-pipewire-live.nix`'s `isSafeAbsPath` block `/dev`, `/etc`, `/boot`, `/proc`, `/sys`, and `/var/lib/sbctl`, but allow `/tmp`, `/var/tmp`, `/home`, `/root`, and `/nix/store` (unlike `elysian-vmm` `backend.rs:20-28` and `elysian-systemd.nix` `M55-2`). | Add `/tmp`, `/var/tmp`, `/home`, `/root`, and `/nix/store` (case-insensitive prefix boundary check) to both denylists. | Closed (`89c0b04b`, `5e98503d`; `#494`, `#507`) |
| `M59-PW-5` | Medium | `crates/audio/elysian-pipewire-daemon/src/video_dmabuf.rs:63` | `validate_dmabuf_video` checks `desc.stride_bytes < desc.width`, assuming 1 byte/pixel even for `Bgra8888`, `Rgba8888`, `Xrgb8888` (4 B/px) and `P010` (2 B/px), permitting undersized stride descriptors for multi-byte formats. | Multiply `desc.width` by the format's minimum bytes per pixel with `checked_mul` before comparing to `desc.stride_bytes`. | Closed (`5e98503d`, `#507`) |
| `M59-PW-6` | Medium | `crates/audio/elysian-libpipewire-abi/src/ffi.rs:69-80` | `read_cstr_checked` calls `CStr::from_ptr(ptr).to_bytes()` before checking `ABI_PROP_MAX_BYTES`, so an unterminated caller string scans unbounded memory across the C ABI boundary (documented in its `SAFETY:` comment). | Replace with a bounded byte scan (`strnlen`-equivalent up to `ABI_PROP_MAX_BYTES + 1`) or document caller preconditions prominently in ABI contract tests. | Closed (`101f7742`, `#498`) |
| `M59-VMM-1` | Medium | `crates/virt/elysian-vmm/src/main.rs:244-275`; `nix/modules/elysian-subhost-vm.nix:1703-1725,1961-1968,2656-2675` | Cutover parity gaps remain before flipping `services.elysianSubhostVm.backend` off `"qemu"`: `elysianVmmArgs` does not yet forward `--disk-image`, `--pflash-code`, `--pflash-vars`, `--serial-log`, `--swtpm-socket`, or `--vhost-vsock`; `main.rs` hardcodes `fault_seed = 0x45_4C_59_53_49_41_00_01` and `fault_budget = 16`; and `ExecStartPre` socket-wait is skipped when `useElysianVmm == true` even though `requires` still pulls `elysian-subhost-swtpm.service`. | Wire the remaining device flags and socket-wait precondition when enabling live `elysian-vmm` cutover, and make fault-injection budgets explicit opt-in flags (default `0` for non-fault runs). | Partial (`bfd4a8ca`, `#518` made `--fault-budget` opt-in default `0`; `elysian-subhost-vm.nix` device flags remain Open / `PendingLive`) |
| `M59-VMM-2` | Medium | `crates/virt/elysian-vmm/src/devices.rs:456-466` | `SwtpmChannel::connect` checks `fs::symlink_metadata` for symlink/socket type before calling `UnixStream::connect`, leaving a standard path-based TOCTOU window if the socket parent directory were ever writable by an untrusted user. | Verify parent directory ownership/mode (`mode & 0o007 == 0`, matching `RpcServer::bind`) or document strict trusted-runtime-dir precondition in deployment assertions. | Closed (`bfd4a8ca`, `#518`) |
| `M59-VMM-3` | Low | `crates/virt/elysian-vmm/src/devices.rs:252-265` | `FileBlockDisk::discard` allocates a 64 KiB `[0u8; 65536]` buffer on the stack per call. Safe on host `std` threads, but heavy for small-stack worker threads or constrained environments. | Reduce stack chunk size (e.g. 8 KiB) or allocate a reusable zero buffer on the heap if invoked from bounded-stack executors. | Closed (`bfd4a8ca`, `#518`) |
| `M59-VMM-4` | Low | `crates/virt/elysian-vmm/src/rpc.rs:391-395,404-415` | `RpcServer::bind` calls `UnixListener::bind` before `chmod 0600` (mitigated by parent `mode & 0o007 == 0` check at line 381), and `serve_one` is single-threaded blocking (bounded to 5 s read/write timeout per connection and 16 requests/conn). | Set restrictive `umask` or document the parent-dir invariant as mandatory; consider non-blocking polling if concurrent RPC monitoring is needed during long fault-lab operations. | Open |
| `M59-NIX-1` | Low | `nix/modules/world-rebuild.nix:235-243` | `nix.settings.substituters = lib.mkForce [...]` overrides host-configured local/private binary caches whenever `elysian.worldRebuild.enable = true`, and `enableCudaSubstituter = true` automatically adds `cache.nixos-cuda.org` whenever `cachedPackages` is non-empty without pinning a matching `trusted-public-keys` entry inside the module. | Document or assert the expected public key / opt-in cache policy and confirm whether `lib.mkForce` on `substituters` is intentional for reproducible world rebuilds. | Open |

## 3. Verified Positive Controls

| ID | Control | Location | Result |
| --- | --- | --- | --- |
| `M59-OK-1` | Pure-safe crates enforce `#![forbid(unsafe_code)]` (`elysian-vmm`, `elysian-pipewire-daemon`, `elysian-pipewire-proto`, `elysian-pipewire-graph`, `elysian-audio-session`, `elysian-jack-shim`), and `elysian-libpipewire-abi` isolates `extern "C"` entry points with null checks and `catch_unwind`. | `crates/virt/elysian-vmm/src/main.rs:3`; `crates/audio/elysian-pipewire-daemon/src/main.rs:7`; `crates/audio/elysian-libpipewire-abi/src/ffi.rs:1-6` | Pass |
| `M59-OK-2` | `services.elysianSubhostVm.backend` remains safely defaulted to `"qemu"`, enforces `elysianVmmPackage != null` and `rpcAuthTokenFile != null` (outside denied prefixes and `/nix/store`) when opting into `"elysian-vmm"`. | `nix/modules/elysian-subhost-vm.nix:1961-1985,2239-2264` | Pass |

## 4. Unverified Live Items (`PendingLive`)

- Live `elysian-vmm` cutover boot replacing QEMU on L1 (`backend = "elysian-vmm"`), including `swtpm`, `pflash`, `file_disk`, `usernet`, `vhost-vsock`, and `isa-debug-exit` end-to-end parity under KVM.
- Live `elysian-pipewire-daemon` audio graph routing, `SCM_RIGHTS` FD passing, DMA-BUF negotiation, and XDG Desktop Portal ScreenCast consent enforcement under Wayland.
- Live `world-rebuild.nix` full `znver5` + `ElyLD` from-source rebuild with `cachedPackages = []` and post-cutover reboot verification.
- Physical hardware verification on Focusrite Scarlett 4i4 Gen 4, ALC408x, and ThinkPad/Surface targets remains `[hardware-blocked: DAB-638]`.
