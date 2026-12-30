# elysian-zpool-compat

Pure-safe `#![no_std]` OpenZFS 2.3+ feature registry, fail-closed read-only vs read-write mount safety policy, and anti-clobber vdev label and uberblock fingerprinting.

Part of the **Elysian Systems Stack**: [PhiLia093](https://github.com/tyler274/PhiLia093) | [Elysia](https://github.com/tyler274/Elysia) | [ElyLD](https://github.com/tyler274/ElyLD) | [ElyMalloc](https://github.com/tyler274/ElyMalloc) | [elysian-realm](https://github.com/tyler274/elysian-realm).

## Usage

```toml
[dependencies]
elysian-zpool-compat = "0.1.0"
```

Evaluate active pool feature bitmasks with `MountSafetyPolicy` so pools containing any `for_write` feature without verified parity are refused read-write mounts, and inspect raw vdev label/uberblock slices with `detect_existing_zpool` so installers mark live pools `LOCKED`.

## Safety and Verification

- `#![no_std]` and `#![forbid(unsafe_code)]` with zero external dependencies and zero `alloc` in library code.
- Verified with host unit tests, dual-arch `no_std` checks, strict-provenance Miri Tree Borrows, and zero-`kani::assume` Kani/CBMC harnesses.

## Links and License

- Repository: https://github.com/tyler274/elysian-realm
- Book & Papers: https://github.com/tyler274/elysian-realm/tree/main/docs
- License: MIT OR Apache-2.0.
