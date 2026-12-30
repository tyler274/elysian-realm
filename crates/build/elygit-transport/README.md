# elygit-transport

Pure-Rust, zero-C, `#![forbid(unsafe_code)]` Git Smart HTTP/2 (`rustls`
contract) and SSH (`russh` contract) transport and Wire Protocol v2 crate
(`M17.4`, `DAB-1053`, `DAB-1049`) built on `elygit-core` and `elygit-merge`.

Zero external runtime dependencies (`loom` is strictly scoped to
`[target.'cfg(loom)'.dev-dependencies]`), verified by
`scripts/check-zero-c-deps.py`.

## Modules

- `pktline`: Git pkt-line framing (`0000` flush, `0001` delim, `0002`
  response-end) and sideband-64k channel multiplexing (`1`/`2`/`3`).
- `proto_v2`: Wire Protocol v2 capability negotiation, `ls-refs`, and `fetch`
  request/response codecs with strict refname and OID validation.
- `url`: Transport URL parser, Smart HTTP/2 and SSH exec command formatters
  matching `elysian-forge-git`, and fail-closed TLS (`rustls`) and ED25519 SSH
  host-key (`russh`) pinning policies.
- `session`: Ordered transport state machine enforcing pin verification before
  Protocol v2 negotiation and pack streaming, plus lock-free `TransportFence`.

## Verification

```sh
cargo +1.100.1 fmt -p elygit-transport -- --check
cargo +1.100.1 clippy --locked -p elygit-transport --all-targets -- -D warnings
cargo +1.100.1 test --locked -p elygit-transport
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +1.100.1 test --locked -p elygit-transport --lib --release
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --locked -p elygit-transport --lib
cargo +nightly kani -p elygit-transport --solver cadical --output-format=terse -j
python3 scripts/check-zero-c-deps.py
```
