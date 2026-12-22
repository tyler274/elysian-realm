# elysian-media-drm

Pure-safe, zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` policy
crate for hardware-accelerated media decode, EME/CDM capability negotiation
(`ClearKey` and `Widevine` with honest L3 vs L1 TEE distinction), HDMI/DP HDCP
`Type 0` / `Type 1` enforcement, and least-privilege CDM sandbox validation.

## Guarantees

- **Zero DRM circumvention**: Models playback policy faithfully and never
  spoofs hardware TEE (`HwTeeL1`) when only software CDM (`SwCdmL3`) is
  available.
- **No HDCP downgrade**: `Type 1` protected output strictly requires HDCP
  `2.2` or `2.3` in `Enabled` state; HDCP `1.4` is rejected fail-closed.
- **Least-privilege CDM sandbox**: Requires a read-only CDM directory and
  blocks sensitive host paths (`~/.ssh`, `/etc/shadow`, `/var/lib/sbctl`).
- **Dual-licensed**: `MIT OR Apache-2.0`.
