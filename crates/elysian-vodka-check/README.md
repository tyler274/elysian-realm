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

## Usage

```sh
elysian-vodka-check self-test
vulkaninfo | elysian-vodka-check parse-vulkaninfo
elysian-vodka-check verify-sha256sums /path/to/SHA256SUMS.txt /path/to/game
elysian-vodka-check check-mounts --game-dir /games/title --ro /usr
```

## Verification

- `#![forbid(unsafe_code)]`, zero external dependencies.
- Host unit tests (`cargo test`), Miri strict-provenance Tree Borrows with leak
  detection enabled, and zero-`kani::assume` Kani proofs.
- See `docs/book/src/ch21-vodka-gaming-stack.md` in
  `https://github.com/tyler274/elysian-realm`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
