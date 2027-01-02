# Chapter 64. Production PipeWire, Pulse, ALSA, and JACK Stack (`M54`)

Milestone `M54` (`DAB-3456`, `DAB-3461`, `DAB-3462`, `DAB-3659`, `DAB-3660`)
advances the clean-room `#![forbid(unsafe_code)]` audio and media stack under
`crates/audio/` from protocol contracts to runnable daemons, hardened NixOS
service wiring, and symbol-versioned drop-in ABI facades.

## 64.1 Crate & Binary Inventory

| Component | Path | Role |
| --- | --- | --- |
| Core daemon | `crates/audio/elysian-pipewire-daemon/` | Hardened `protocol-native` Unix socket daemon (`M59-PW-1`, `M59-PW-2`, `M59-PW-4`, `M59-PW-5` remediations, `Core`/`Registry`/`Client`/`Node` dispatch) |
| PulseAudio compat | `crates/audio/elysian-pw-pulse/` | `elysian-pipewire-pulse` native protocol compatibility daemon (`no_std` library preserved) |
| ALSA bridge | `crates/audio/elysian-pw-alsa/` | `elysian-pw-alsa-bridge` PCM/CTL bridge daemon (`no_std` library preserved) |
| Multicall CLI | `crates/audio/elysian-pw-cli/` | `elysian-pw-cli` dispatching `pw-cli`, `pw-dump`, `pw-top`, `pw-link`, `pw-cat`, `pw-metadata`, and `wpctl` over 16-byte LE `protocol-native` frames with `--offline` fallback |
| `libpipewire-0.3` ABI | `crates/audio/elysian-libpipewire-abi/` | 45-symbol `libpipewire-0.3.map` version script, bounded `read_cstr_bounded` (`M59-PW-6`), optional live socket `Hello` handshake |
| `libjack` ABI | `crates/audio/elysian-libjack-abi/` | `libjack.map` version script, bounded C-string scanning, transport/MIDI wrappers |
| NixOS module | `nix/modules/elysian-pipewire-live.nix` | Dedicated `elysian-pipewire` system user (`0750 elysian-pipewire audio -`, `M59-PW-3`), hardened `isSafeAbsPath` (`M59-PW-4`), opt-in `enablePulseCompat`, `enableAlsaPlugin`, `enableCliSymlinks`, and `libPackage` overlay (`enable = false` default) |

## 64.2 Formal & Contract Links

- Lean 4 and Verus proofs live colocated under
  `crates/audio/elysian-pipewire-daemon/proofs/` and
  `crates/audio/elysian-libpipewire-abi/proofs/`.
- Prior audit and latency baselines are documented in
  `docs/security/m37-pipewire-jack-audio-audit.md`,
  `docs/security/m38-pipewire-abi-dropin-audit.md`,
  `docs/benchmarks/m37-pipewire-jack-latency.md`, and
  `docs/benchmarks/m38-pipewire-dropin-vs-upstream.md`.
- Cutover Purple-Team findings and remediation history appear in
  [Chapter 69](ch69-m59-cutover-audit-and-dogfood.md).

## 64.3 Unverified Live Items (`PendingLive`)

- Live `SCM_RIGHTS` FD passing, DMA-BUF video negotiation, and XDG Desktop
  Portal ScreenCast consent flows under Wayland remain `PendingLive`.
- Physical audio interface verification (Focusrite Scarlett 4i4 Gen 4 and
  ALC408x) remains `[hardware-blocked: DAB-638]`.
