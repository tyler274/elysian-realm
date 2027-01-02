# Milestones M65 & M66 Purple-Team Audit: Desktop Greeter (`elysian-dm`, `elysian-greeter`) and Vulkan Wayland Compositor (`elysian-kwin` Stack)

- **Tickets**: `DAB-3665`, `DAB-3669`, `DAB-1213`
- **Snapshot**: `tyler274/elysian-realm` `main@4ab777a0bf644cb145640dcad2042d9863e85dcb` (Wave 33 10/10 merged: `#508` through `#517`)
- **Scope**:
  - `crates/desktop/elysian-dm/` (`DAB-3663`, `#515`)
  - `crates/desktop/elysian-greeter/` (`DAB-3664`, `#513`)
  - `crates/desktop/elysian-wayland-core/` (`DAB-3666`, `#514`)
  - `crates/desktop/elysian-drm-kms/` (`DAB-3667`, `#517`)
  - `crates/desktop/elysian-vk-compositor/` (`DAB-3668`, `#512`)
  - `crates/desktop/elysian-kwin/` (`DAB-3669`, `#516`)
  - `nix/modules/elysian-greeter.nix` (`DAB-3665`, `#508`)
  - `nix/modules/elysian-kwin.nix` (`DAB-3669`, `#509`)
- **Status**: Synced against Wave 36 remediations (`#532` `249e4ba9`, `#534` `5660a645`, `#535` `266e4905`, `#536` `2eb5170b`). All **2 High**, **5 Medium**, and **4 Low** static findings are closed with exact merge SHAs below; live L1/hardware checks remain explicitly marked `PendingLive`.

## 1. Crate & Verification Inventory

| Crate | `src` files | `src` LOC | `tests` LOC | `#![forbid(unsafe_code)]` | `unsafe` | Kani (`assume`) | Lean 4 (`sorry`) | `Atomic*` | Prod `unwrap`/`expect`/`panic!` | `TODO`/`FIXME` |
| --- | ---: | ---: | ---: | --- | ---: | --- | --- | ---: | ---: | ---: |
| `elysian-dm` | 8 | 2,824 | 241 | Yes | 0 | 5 (0) | 1 (0) | 5 | 0 | 0 |
| `elysian-greeter` | 8 | 2,166 | 246 | Yes | 0 | 5 (0) | 1 (0) | 0 | 0 | 0 |
| `elysian-wayland-core` | 8 | 2,288 | 323 | Yes | 0 | 6 (0) | 1 (0) | 7 | 0 (1 in `kani_proofs.rs:29`) | 0 |
| `elysian-drm-kms` | 8 | 1,813 | 543 | Yes | 0 | 5 (0) | 1 (0) | 5 | 0 | 0 |
| `elysian-vk-compositor` | 7 | 1,217 | 225 | Yes | 0 | 5 (0) | 1 (0) | 0 | 0 | 0 |
| `elysian-kwin` | 10 | 3,064 | 376 | Yes | 0 | 5 (0) | 1 (0) | 0 | 0 | 0 |
| **Total** | **49** | **13,372** | **1,954** | **6/6** | **0** | **31 (0)** | **6 (0)** | **17** | **0** | **0** |

Note: the sole non-test `.expect(` occurrence is inside `#[kani::proof] fn kani_header_roundtrip_exact` (`crates/desktop/elysian-wayland-core/src/kani_proofs.rs:29`), not reachable in production builds.

## 2. Severity Matrix

| Severity | Count | Open | Closed / Documented |
| --- | ---: | ---: | ---: |
| Critical | 0 | 0 | 0 |
| High | 2 | 0 | 2 |
| Medium | 5 | 0 | 5 |
| Low | 4 | 0 | 4 |
| Info / Pass | 4 | 0 | 4 |

## 3. Detailed Findings & Remediation Table

| ID | Severity | Location | Finding | Remediation Target | Status |
| --- | --- | --- | --- | --- | --- |
| `M65-1` | High | `crates/desktop/elysian-dm/src/auth.rs:56-60,152-179,258-295` | `AuthRateLimiter::record_failure` stores both known and unknown usernames in a single `MAX_TRACKED_USERS = 64` vector and evicts the entry with the lowest `locked_until_tick` when full (`auth.rs:160-170`). Because `backoff_ticks` returns `0` while `failures < MAX_AUTH_ATTEMPTS` (`auth.rs:56-60`), a client cycling 65 synthetic usernames can evict an active lockout entry (or pre-lockout failure counter) for a real user, bypassing brute-force rate limiting. | Partition rate-limit tracking (do not allow unknown usernames to evict locked known accounts), apply a separate global unknown-user bucket, or cap evictions to already-expired entries first. | Closed (`2eb5170b`, `#536`) |
| `M65-2` | High | `crates/desktop/elysian-dm/src/ipc.rs:585-593,632-668` | The `power-action` command (`poweroff`, `reboot`, `suspend`, `hibernate`) accepts requests from any client connected to the Unix socket without verifying peer credentials (`SO_PEERCRED`) or requiring an authenticated session/launch grant. `handle_client_stream` likewise performs no caller UID check; access control currently relies solely on socket mode `0660` and parent `mode & 0o007 == 0`. | Enforce `SO_PEERCRED` caller-UID checks (or session/grant/polkit-equivalent authorization) on `power-action`, `authenticate`, and `launch-session` before enabling live DM cutover. | Closed (`2eb5170b`, `#536`) |
| `M65-3` | Medium | `crates/desktop/elysian-dm/src/ipc.rs:254-265`; `crates/desktop/elysian-kwin/src/ipc.rs:383-385` | Both `bind_unix_socket` (`0o660`) and `bind_hardened_unix_socket` (`0o600`) invoke `UnixListener::bind` before `fs::set_permissions`. The prior parent-directory `mode & 0o007 == 0` check blocks world access, but processes sharing the parent group see a brief race window under a permissive process `umask`. | Set a restrictive `umask` (or bind inside a private `0700` staging directory) before creating the socket, and document the mandatory parent-directory invariant. | Closed (`2eb5170b`, `266e4905`; `#536`, `#535`) |
| `M65-4` | Medium | `crates/desktop/elysian-dm/src/auth.rs:189-208,242-254` | `AuthProtocolState::credentials` stores raw `Vec<u8>` tokens in heap memory without zeroize-on-drop (unlike `elysian-greeter/src/secret.rs:133`) and compares plaintext tokens via `constant_time_eq` instead of salted password hashes. Appropriate for the pure-std prototype, not for production login credentials. | Zeroize `RegisteredCredential::token` on clear/drop and delegate real credential verification to a salted-hash/PAM auth helper subprocess before live deployment. | Closed (`2eb5170b`, `#536`) |
| `M65-5` | Medium | `nix/modules/elysian-greeter.nix:320-325` | `systemd.services.elysian-dm` enables `NoNewPrivileges = true` and `ProtectHome = "read-only"` on the parent DM unit. That hardens CI/testing and the unprivileged `elysian-greeter` worker, but conflicts with launching full interactive PAM user sessions directly from `elysian-dm` (changing UID/groups, writing home dirs, or invoking setuid helpers). | Keep `NoNewPrivileges = true` strictly on the dropped-privilege `elysian-greeter` worker (or move interactive session launch into a dedicated privileged helper unit). | Closed (`249e4ba9`, `#532`) |
| `M65-6` | Low | `crates/desktop/elysian-dm/src/ipc.rs:602-629` | `read_bounded_line` reads 1 byte per `stream.read(&mut byte)` syscall up to `MAX_IPC_LINE_BYTES`. Memory and timeouts are properly bounded, but each request incurs up to one syscall per byte. | Replace with a buffered reader using bounded `.take(limit)` (matching `crates/desktop/elysian-kwin/src/ipc.rs:393-405`). | Closed (`2eb5170b`, `#536`) |
| `M65-7` | Low | `crates/desktop/elysian-dm/src/auth.rs:19-30,271-276` | `constant_time_eq` XORs `a.len() ^ b.len()` and loops to `max(a.len(), b.len())`. For unknown users compared against a 32-byte dummy slice, runtime still depends on `max(expected.len(), token.len())` (and leaks whether a real credential length exceeds 32 bytes if a caller probes lengths). | Hash or HMAC-normalize both inputs to a fixed 32-byte digest before constant-time comparison when wiring real credentials. | Closed (`2eb5170b`, `#536`) |
| `M66-1` | Medium | `crates/desktop/elysian-kwin/src/ipc.rs:217-231`; `crates/desktop/elysian-kwin/src/rules.rs:405-417` | `ControlCommand::ReloadRules(Some(path))` allows any client able to reach the `0600` control socket to pass an arbitrary filesystem path override to `load_rules_file(path)`. Although `load_rules_file` rejects symlinks, non-regular files, and files over `MAX_RULE_FILE_BYTES`, it does not confine overrides to a configured rules directory (relevant when `elysian-kwin` runs under `security.wrappers` with `cap_sys_nice+ep` per `nix/modules/elysian-kwin.nix:320-325`). | Reject path overrides outside the configured rules directory (or drop `path_override` when running with elevated file capabilities) and verify file ownership/ancestor symlinks. | Closed (`266e4905`, `#535`) |
| `M66-2` | Medium | `nix/modules/elysian-kwin.nix:179-182,301-318`; `crates/desktop/elysian-kwin/src/rules.rs:405-417` | Cross-track wiring mismatch between the Nix module and `elysian-kwin` binary: `elysian-kwin.nix` serializes `windowRules` as JSON (`elysian-kwin-window-rules/v1`) to `/etc/elysian-kwin/window-rules.json` and exports `ELYSIAN_KWIN_WINDOW_RULES`, whereas `elysian-kwin/src/rules.rs` parses key-value/INI text via `RuleSet::parse_text` and `main.rs` takes `--rules`. Additionally, `elysian-kwin.nix:302` creates `runtimeDir` as `0750 root video` while desktop sessions run as an unprivileged user (requiring writable group/user permissions or `XDG_RUNTIME_DIR`). | Align the serialized window-rules format and flag wiring (`--rules` / INI or JSON parser in `rules.rs`) and align `runtimeDir` ownership/group writability with session execution before live cutover. | Closed (`266e4905`, `249e4ba9`; `#535`, `#532`) |
| `M66-3` | Low | `crates/desktop/elysian-vk-compositor/src/scene.rs:191-195,258-261,274-289` | `cull_front_to_back` and `plan_frame_graph` cull/skip a `SceneNode` when `node.bounds` misses `output` or `frame_damage` before computing the offset `shadow_rect`. A node outside `frame_damage` (or just off-output) with a large offset drop shadow can clip its visible shadow during partial-damage repaints. | Expand the culling and damage-intersection bounds by the node's shadow extent (blur radius plus offset) before skipping shadow draw passes. | Closed (`5660a645`, `#534`) |
| `M66-4` | Low | `crates/desktop/elysian-wayland-core/src/kani_proofs.rs:29` | Calls `.expect("valid encoded header must decode")` inside `#[kani::proof] fn kani_header_roundtrip_exact`. Harmless for verification and unreachable in production builds, noted here as the sole non-test `.expect(` hit across all 6 desktop crates. | Optional cleanup: replace `.expect(...)` with `match` + `assert!` for uniform lint hygiene across verification modules. | Closed (`5660a645`, `#534`) |

## 4. Verified Positive Controls

| ID | Control | Location | Result |
| --- | --- | --- | --- |
| `M65-OK-1` | Both `elysian-dm` and `elysian-greeter` enforce `#![forbid(unsafe_code)]`, zero `unsafe` blocks, zero production panics, 10 zero-`kani::assume` Kani proofs, and 2 Core-only zero-`sorry` Lean 4 proofs. | `crates/desktop/elysian-dm/src/lib.rs`; `crates/desktop/elysian-greeter/src/lib.rs` | Pass |
| `M65-OK-2` | `elysian-greeter` implements `SecretBuffer` with redacted `Debug`/`Display`, no `Clone`, control-byte rejection, and `zeroize_bytes()` on clear/drop (`fill(0)` + `compiler_fence(Ordering::SeqCst)` + `black_box`), zeroizes IPC request payloads after send, and `nix/modules/elysian-greeter.nix` defaults to `enable = false`, runs greeter UI as dedicated `elysian-greeter` system user (`0750 root elysian-greeter -`), denies 12 unsafe prefixes, and asserts `sun_path <= 107`. | `crates/desktop/elysian-greeter/src/secret.rs:33-38,126-135`; `crates/desktop/elysian-greeter/src/ipc.rs:144`; `nix/modules/elysian-greeter.nix:286-288` | Pass |
| `M66-OK-1` | All 4 compositor crates (`elysian-wayland-core`, `elysian-drm-kms`, `elysian-vk-compositor`, `elysian-kwin`) enforce `#![forbid(unsafe_code)]`, zero `unsafe` blocks, zero production panics, 21 zero-`kani::assume` Kani proofs, and 4 Core-only zero-`sorry` Lean 4 proofs. | `crates/desktop/elysian-{wayland-core,drm-kms,vk-compositor,kwin}/src/lib.rs` | Pass |
| `M66-OK-2` | `elysian-kwin` binds sockets with `sun_path <= 107`, symlink-free ancestor checks, `is_socket()` verification before unlink and on `Drop`, `2s` r/w timeouts, and iterative step-bounded `glob_match_bounded`. `nix/modules/elysian-kwin.nix` defaults to `enable = false`, uses zero-IFD, asserts `sun_path <= 107` on both sockets, enforces 12-prefix `isSafeAbsPath` denylist, and gates `cap_sys_nice+ep` behind opt-in `enableRtCapWrapper` requiring explicit `package != null`. | `crates/desktop/elysian-kwin/src/ipc.rs:340-390,436-445`; `crates/desktop/elysian-kwin/src/rules.rs:429-430`; `nix/modules/elysian-kwin.nix:280-290,320-325` | Pass |

## 5. Unverified Live Items (`PendingLive`)

- Live L1 boot and graphical login flow through `elysian-dm` + `elysian-greeter` (VT handoff, interactive PAM auth helper, home-directory mount/access, and session launch into `elysian-kwin`).
- Live Wayland client compatibility (Firefox, terminals, XWayland rootless apps) over `elysian-wayland-core` and `SCM_RIGHTS` FD passing.
- Live Vulkan 1.3/1.4 rendering, Kawase blur / SDF rounded-rect / HDR10 PQ tone-mapping shaders, `< 500 us` frame budget telemetry, and KMS direct-scanout / VRR / LFC execution on real DRM hardware (`[hardware-blocked: DAB-638]`).
- Full NixOS system evaluation and `security.wrappers.elysian-kwin` (`cap_sys_nice+ep`) runtime testing once `M65-5` and `M66-1`/`M66-2` are remediated.
