# elysian-machine-cert

Clean-room, `#![forbid(unsafe_code)]`, `MIT OR Apache-2.0` unified end-to-end
machine-model certificate aggregator (`DAB-3466`, Milestone `M56.3`).

## Overview

`elysian-machine-cert` binds verified outputs from all six Elysian formal
machine-model and differential-oracle domains into a single canonical,
domain-separated SHA-256 certificate:

1. `rattle_antt`: clean-cache `antt-core --show` verdict and zero-C swap
   blueprint (`elysian-rattle-target`, `elysian-antt-bridge`).
2. `uefi`: measured-boot handover trace (`elysian-uefi-model`).
3. `x86_64`: canonical VA / paging trace (`elysian-x86-model-oracle`).
4. `aarch64`: Stage-1 translation trace (`elysian-aarch64-model`).
5. `riscv64`: Sv39, PMP, RVV 1.0, and `riscv_hwprobe` trace
   (`elysian-riscv64-model`).
6. `simpipe_diff`: `riscv_hwprobe` and RVV 1.0 differential parity report
   (`elysian-simpipe-oracle`).

## Verification Guarantees

- Domain-separated SHA-256 root digest over canonical domain ordering, schema
  version, monotonic epoch, artifact digest, check counts, per-domain digests,
  and length-prefixed labels (reusing `elysian_uefi_model::sha256`).
- Constant-time 32-byte digest comparison during certificate verification.
- Fail-closed rejection of missing, duplicated, or out-of-order domains,
  zero digests, mismatched artifact digests, failing trace events, invalid
  zero-C swap blueprints, and `simpipe` parity mismatches.
- Deterministic JSON serialization bounded by `MAX_CERT_JSON_BYTES` (32 KiB)
  using `elysian_antt_bridge::json_escape`.
- Standalone CLI (`emit`, `verify`, `self-test`, optional `--json`) and pure
  library oracle hook (`verify_machine_cert_summary`).

## CLI Usage

```sh
elysian-machine-cert emit [--json]
elysian-machine-cert verify [--json]
elysian-machine-cert self-test [--json]
```

## License

Dual-licensed under `MIT OR Apache-2.0`. Zero GPL/LGPL code or artifacts are
included.
