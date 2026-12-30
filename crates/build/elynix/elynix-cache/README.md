# elynix-cache

Pure-safe (`#![forbid(unsafe_code)]`) Nix binary cache protocol
(`nix-cache-info`, `.narinfo`, NAR stream verification), traversal-proof path
validation, and concurrent upload deduplication for ElyNix (`DAB-745`).

## Modules

- `protocol`: `CacheInfo` codec, strict relative-path traversal guard
  (`validate_cache_rel_path`), fail-closed Ed25519 `.narinfo` verification
  reusing `elynix-narinfo`, full NAR size/SHA-256/structural verification
  reusing `elynix-nar`, and `MemoryBinaryCache`.
- `dedup`: atomic upload deduplication table verified under Loom
  (`LOOM_MAX_PREEMPTIONS=2`).

## Scope Note

Network HTTP/TLS transport and Ed25519 private-key signing are tracked as
follow-up work under `DAB-764`; signature verification uses the existing
pure-safe `elynix-narinfo::NarInfo::verify_signature` implementation.

## License

Dual-licensed under `MIT OR Apache-2.0`.
