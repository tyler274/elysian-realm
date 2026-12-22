# elysian-asym-assurance

Pure-safe `#![no_std]` `#![forbid(unsafe_code)]` crate providing:

- Multi-topology asymmetric scheduler differential oracle covering AMD 9950X3D
  (dual-CCD V-Cache vs Frequency), Intel Hybrid (P/E/LPE), ARM64 X1E80100
  (Prime/Big/Efficiency), and Hard-RT fixed-OPP isolation enforcement.
- Unified Assurance Gate ratchet evaluator enforcing monotonic formal-proof and
  `forbid(unsafe_code)` metrics with zero escape regressions.
- Zero-allocation MCP JSON-RPC 2.0 frame validator enforcing size limits, object
  framing, version matching, safe method identifiers, and control-character
  rejection.
- Loom-checked atomic cross-CCD task migration coordinator (`CrossCcdSlot`).

Licensed under `MIT OR Apache-2.0`.
