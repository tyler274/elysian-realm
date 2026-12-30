# elysian-install-gui

Pure-safe 6-step Wayland installer GUI core, HiDPI layout engine, deterministic SVG/PPM/TUI renderer, and locked-ZPool safety proofs for Elysia.

Part of the **Elysian Systems Stack**: [PhiLia093](https://github.com/tyler274/PhiLia093) | [Elysia](https://github.com/tyler274/Elysia) | [ElyLD](https://github.com/tyler274/ElyLD) | [ElyMalloc](https://github.com/tyler274/ElyMalloc) | [elysian-realm](https://github.com/tyler274/elysian-realm).

## Usage

Run the deterministic CLI renderer (`elysia-install-gui`):

```sh
cargo run -p elysian-install-gui --bin elysia-install-gui -- --help
```

Supports `1280x800@1x`, `1920x1080@2x`, and `2560x1600@2x` HiDPI scaling, WCAG AAA high-contrast styling, keyboard-only navigation, and red `LOCKED` anti-clobber states for detected ZPools.

## Safety and Verification

- `#![forbid(unsafe_code)]` with compile-time layout assertions across all viewport, step, and drawer combinations.
- Verified with host unit tests, strict-provenance Miri Tree Borrows, and zero-`kani::assume` Kani/CBMC proofs.

## Links and License

- Repository: https://github.com/tyler274/elysian-realm
- Companion UX audit harness: `nix/packages/installer-ux-vm/`
- License: MIT OR Apache-2.0.
