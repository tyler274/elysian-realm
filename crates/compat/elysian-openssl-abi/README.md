# `elysian-openssl-abi`

Clean-room, zero-dependency, `#![forbid(unsafe_code)]` OpenSSL 3.x ABI contract
and migration crate for Milestone `M67.3` (`DAB-3672`).

This crate implements no cryptographic primitives and no custom TLS wire
protocol. It models the adopt-and-extend compatibility boundary backed by
upstream `rustls/rustls-openssl-compat`, `zebra-rs/rustyssl`, and RustCrypto:

- `version`: `OPENSSL_3.{0,2,3,4,5}.0` version graph and GNU linker version script generator/validator for `libssl.so.3` and `libcrypto.so.3`.
- `registry`: live 534-symbol census family coverage table (Cyrene L0: 79 binaries, Elysian L1: 29 binaries) and fail-closed deprecation policy for all 14 legacy symbols (`ENGINE_*` x11, `MD5_*` x3).
- `err`: bounded pure-Rust `ERR_` error ring (`ERR_RING_CAPACITY = 64`).
- `bio`: bounded pure-Rust `BIO` memory buffer state machine (`BIO_MAX_BUFFER_BYTES = 65536`).
- `tls`: pure-Rust `SSL_CTX`/`SSL` TLS 1.2/1.3 AEAD cipher, ALPN, SNI, and peer-verification configuration state machine.
- `proofs/lean/ElysianOpensslAbi.lean`: Core-only Lean 4 invariants (zero `sorry`, zero custom axioms).
- `src/kani_proofs.rs`: zero-assume CBMC proof harnesses.
