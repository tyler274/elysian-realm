# elysian-relibc

Pure-Rust `#![no_std]` `#![forbid(unsafe_code)]` `elysian-relibc` ABI v1 bridge: POSIX syscall marshalling, ElyMalloc hooks, `pthread`/futex primitives, and `elysian-libc-oracle` conformance helpers.

Part of the **Elysian Systems Stack**: [PhiLia093](https://github.com/tyler274/PhiLia093) | [Elysia](https://github.com/tyler274/Elysia) | [ElyLD](https://github.com/tyler274/ElyLD) | [ElyMalloc](https://github.com/tyler274/ElyMalloc) | [elysian-realm](https://github.com/tyler274/elysian-realm).

## Usage

```toml
[dependencies]
elysian-relibc = "0.1.0"
```

Provides zero-C syscall ABI marshalling, allocator hook descriptors, and conformance validation for Elysia userspace profiles.

## Safety and Verification

- `#![no_std]` and `#![forbid(unsafe_code)]` with zero external runtime dependencies.
- Verified with host unit tests, strict-provenance Miri Tree Borrows, optional Loom concurrency tests, and zero-`kani::assume` Kani/CBMC harnesses.

## Links and License

- Repository: https://github.com/tyler274/elysian-realm
- Book & Papers: https://github.com/tyler274/elysian-realm/tree/main/docs
- License: MIT OR Apache-2.0.
