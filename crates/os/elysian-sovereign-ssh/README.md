# elysian-sovereign-ssh

Pure-Rust `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]`, zero-C-dependency sovereign SSH-2.0 protocol engine implementing RFC 4253 (transport/framing/KEX), RFC 4252 (userauth), and RFC 4254 (channels) with mandatory Ed25519 key-only authentication (`DAB-522`).

Password authentication, keyboard-interactive authentication, SSH-1.x banners, weak key algorithms (`ssh-rsa`, `ssh-dss`, ECDSA), and legacy ciphers/KEX are rejected fail-closed. Cryptographic Ed25519 signature verification is abstracted behind the `Ed25519Verifier` trait so pure-Rust crypto backends plug in without C dependencies.

## Responsibilities

- **Wire Framing & Primitives (`wire`)**: RFC 4251/4253 bounded `WireReader`/`WireWriter`, strict `SSH-2.0-` banner parser (rejecting SSH-1.x, control bytes, oversized lines), and overflow-safe binary packet encode/decode (`SSH_MAX_PACKET_LEN = 35000`, `padding_length >= 4`, block alignment).
- **Sovereign Algorithm & Key-Only Policy (`policy`)**: Strict allowlists (`sntrup761x25519-sha512@openssh.com`/`curve25519-sha256`, `ssh-ed25519`, `chacha20-poly1305@openssh.com`/`aes256-gcm@openssh.com`, `hmac-sha2-256-etm@openssh.com`), username sanitizer, hard rejection of `password`/`keyboard-interactive`/`none`/`hostbased`, RFC 8709 Ed25519 public-key and signature blob validators (rejecting degenerate all-zero keys/signatures), and constant-time byte comparison (`ct_eq_bytes`).
- **Session & Channel State Machine (`session`)**: Enforces `AwaitBanner -> AwaitKexInit -> AwaitNewKeys -> AwaitServiceRequest -> AwaitUserAuth -> Authenticated` (absorbing `Revoked`), checked sequence numbers preventing wrap without rekey, bounded auth attempts (`MAX_AUTH_ATTEMPTS = 4`), RFC 4252 section 7 signed payload construction, RFC 4254 window-checked `"session"` channels (`SSH_MAX_CHANNELS = 16`), and the lock-free absorbing single-word `AtomicSshSessionLatch`.

## Verification

- Host tests: `cargo test --locked -p elysian-sovereign-ssh --target x86_64-unknown-linux-gnu`
- Loom DPOR: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release --locked -p elysian-sovereign-ssh --target x86_64-unknown-linux-gnu --lib loom_`
- Miri Tree Borrows (leak-ON): `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --locked -p elysian-sovereign-ssh --target x86_64-unknown-linux-gnu --lib`
- Kani (zero `kani::assume`): `cargo kani --manifest-path crates/elysian-sovereign-ssh/Cargo.toml --solver cadical --output-format=terse -j`
- Verus (standalone): `verus formal/verus/w92d_sovereign_ssh.rs`

## License

Dual-licensed under `MIT OR Apache-2.0`.
