# elysian-drm-kms

Clean-room atomic DRM/KMS commit planner, plane allocator, direct-scanout solver, VRR pacer, and EDID/HDR10 metadata layout (`DAB-3667`, Milestone M66.2).

Clean-room, pure-Rust, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`,
zero external runtime or C dependencies, licensed under `MIT OR Apache-2.0`.

## Modules

- `formats`: DRM FourCC formats, DMA-BUF modifiers, modifier negotiation, and checked framebuffer specs.
- `edid`: Checksum-verified EDID 1.3/1.4 and CTA-861 HDR10 parser, DPI calculation, 24-byte HDR10 InfoFrame encoding, and multi-monitor layout validation.
- `sync`: Explicit monotonic timeline `syncobj` tracking (`MAX_SYNCOBJS = 128`).
- `vrr`: Adaptive Sync / VRR envelope clamping, Low Framerate Compensation (LFC) frame multiplication, and vblank deadline pacing.
- `plane`: Plane capabilities, overflow-safe rectangle geometry, zero-copy direct-scanout eligibility solver, and CRTC plane allocator.
- `commit`: Atomic commit planner supporting `test_only`, `allow_modeset`, duplicate CRTC/plane rejection, explicit acquire fences, and atomic out-fence submission.

## Verification

- Miri-safe integration tests in `tests/drm_kms_tests.rs`.
- Zero-`kani::assume` bounded model-checking proofs in `src/kani_proofs.rs`.
- Lean proof constants in `proofs/lean/ElysianDrmKms.lean` remain bound by `proofs/manifest.toml`.
