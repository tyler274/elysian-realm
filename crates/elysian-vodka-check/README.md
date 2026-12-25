# elysian-vodka-check

Pure-safe (`#![forbid(unsafe_code)]`, zero external dependencies) readiness,
integrity, and sandbox mount policy verifier for the hardened
`elysian.gaming.vodka` NixOS gaming stack (`MIT OR Apache-2.0`).

This crate contains clean-room verification logic only. It ships no GPL-3.0
code, no game assets, no saves, no caches, and no proprietary SDK binaries.

## Capabilities

- **GPU, Vulkan, and system readiness:** verifies `x86-64-v3` AVX2, `>= 8 GiB`
  VRAM, rejects software renderers (`llvmpipe`, `lavapipe`, `swiftshader`),
  checks `VK_KHR_synchronization2`, `VK_EXT_descriptor_indexing`,
  `VK_EXT_mesh_shader`, `VK_EXT_subgroup_size_control` (32-lane wave support),
  optional DXR extensions (`VK_KHR_ray_tracing_pipeline`,
  `VK_KHR_acceleration_structure`), `/dev/ntsync`, `vm.max_map_count`, and
  `NOFILE`.
- **Fail-closed `SHA256SUMS.txt` verification:** built-in pure-Rust FIPS 180-4
  SHA-256 implementation and strict manifest parser rejecting malformed digests,
  digest mismatches, duplicate entries, absolute paths, `..` traversal, NUL
  bytes, and backslashes.
- **Bubblewrap mount policy verification:** ensures the game directory is
  strictly read-only and blocks sensitive host paths (`~/.ssh`, `/etc/shadow`,
  `/etc/gshadow`, `/var/lib/sbctl`, `/boot`, `/root`, `/etc/sudoers`,
  `/proc/kcore`).
- **VODKA `0.9.2` GUI launch contract checks:** validates launcher version
  `>= 0.9.2`, disjoint `game_dir`/`save_dir`/`profile_dir` paths, display
  endpoint hygiene (`WAYLAND_DISPLAY` / `DISPLAY`), `/dev/ntsync`, bubblewrap
  isolation flags (`--unshare-all`, `--die-with-parent`, `--new-session`), and
  `no_new_privs`.
- **SDL3 `3.4.20` runtime and Wayland verification:** checks SDL3 `>= 3.4.20`,
  Wayland-first `SDL_VIDEODRIVER`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`
  hygiene, Vulkan Wayland WSI availability, and controller `hidraw` `uaccess`.
- **Frame-pacing jitter budget validator:** integer-only deterministic p50, p95,
  p99, spike, consecutive jitter, and dropped-frame basis-points checks against
  60/120/144 FPS budgets.
- **Mod-profile integrity and isolation:** enforces read-only mod overlays,
  component-aware directory separation across active profiles, constant-time
  SHA-256 verification of pinned entries, and a lock-free monotonic
  `AtomicProfileSwitchLatch`.

## Usage

```sh
elysian-vodka-check self-test
vulkaninfo | elysian-vodka-check parse-vulkaninfo
elysian-vodka-check verify-sha256sums /path/to/SHA256SUMS.txt /path/to/game
elysian-vodka-check check-mounts --game-dir /games/title --ro /usr
elysian-vodka-check check-gui-launch --vodka-version 0.9.2 --game-dir /games/title --save-dir /saves/title --profile-dir /profiles/default --wayland-display wayland-0 --sdl-version 3.4.20 --xdg-runtime-dir /run/user/1000
elysian-vodka-check check-frame-pacing --fps 60 --file frames_us.txt
elysian-vodka-check check-mod-profile --name default --profile-dir /profiles/default --game-dir /games/title --save-dir /saves/title --manifest /profiles/default/SHA256SUMS.txt --verify-files
```

## Verification

- `#![forbid(unsafe_code)]`, zero external runtime dependencies (`loom` is
  dev-only under `[target.'cfg(loom)'.dev-dependencies]`).
- Full 4-tool gate: host unit tests (`cargo test`), Loom DPOR
  (`#[cfg(all(test, loom))]`), Miri strict-provenance Tree Borrows with leak
  detection enabled, zero-`kani::assume` Kani proofs, and Verus invariants
  (`formal/verus/vodka_check_gui_invariants.rs` via
  `formal/proof-manifest.d/w59f-vodka-check.toml`).
- See `docs/book/src/ch21-vodka-gaming-stack.md` in
  `https://github.com/tyler274/elysian-realm`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
