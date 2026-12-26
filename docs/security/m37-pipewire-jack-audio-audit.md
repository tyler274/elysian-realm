# Milestone M37 Security Audit: PipeWire/JACK Audio Stack & ALSA `mmap` Ring

**Track**: Wave 96 Track `96E` (`DAB-1688`, `DAB-1213`)
**Role**: Independent Purple-Team (`crates/elysian-m37-audit/`)
**Audited commits (merged)**:
- `96A` (`tyler274/Elysia#205`, `ac215e40dcd864eb7804abff46bc28cb3b1d0824`): kernel ALSA PCM zero-copy `mmap` ring contract & `SNDRV_PCM_IOCTL_SYNC_PTR`
- `96B` (`tyler274/elysian-realm#359`, `ef58b109f73f5008da346cc347ea1a83787e6db6`): `crates/elysian-pipewire-proto/`
- `96C` (`tyler274/elysian-realm#360`, `340bb1af1606fda577b089a8611159cc0e158c88`): `crates/elysian-pipewire-graph/`

**In-flight (not yet merged/audited)**:
- `96D` (`DAB-1687`): `crates/elysian-jack-shim/` and `crates/elysian-audio-session/` (will require follow-up delta audit after merge).

## Executive Summary

All three merged crates/components enforce `#![forbid(unsafe_code)]` (or zero new
`unsafe` in `audio.rs`), zero external/C dependencies in `96B`/`96C`, zero
`kani::assume`, and zero Verus escapes. No critical or high-severity memory
safety, arbitrary code execution, or privilege escalation defects were found.
Six concrete low/informational hardening findings (`M37-1` through `M37-6`) are
recorded below.

## Threat Surface Assessment

| Surface | Attack Class | Status | Notes |
| --- | --- | --- | --- |
| `96B` `header.rs` | Oversized message OOM, `SCM_RIGHTS` FD exhaustion | PASS | `MAX_MSG_BYTES = 1 MiB`, `MAX_FDS_PER_MSG = 16`, negative/duplicate FD rejection. See `M37-3`. |
| `96B` `pod.rs` | Hostile SPA-Pod nesting, alignment, non-zero pad, OOM | PASS (hardening note) | `MAX_POD_BYTES = 64 KiB`, checked `align8`, UTF-8/NUL validation. See `M37-1`, `M37-2`. |
| `96B` `proxy.rs` | Core ID hijack, unbounded proxy table | PASS | Reserves ID `0`, bounds `MAX_PROXIES = 256`, absorbing `AtomicProtoLatch`. |
| `96A` `uapi.rs` / `iso_ring.rs` / `audio.rs` | ALSA `mmap` wraparound, `SYNC_PTR` TOCTOU/partial write | PASS (hardening note) | Overflow-free boundary math, `boundary <= i64::MAX`, `validate_user_buf` + `copy_{from,to}_user_slice`. See `M37-4`, `M37-5`. |
| `96C` `graph.rs` | Cyclic DAG, RT priority inversion, parallel edges | PASS (hardening note) | `MAX_GRAPH_NODES = 128`, `MAX_GRAPH_EDGES = 512`, Kahn cycle rejection, `DoubleBufferGraphSwap`, absorbing `AtomicNodeActivation`. See `M37-6`. |
| `96C` `dsp.rs` / `dll.rs` | Mixer `NaN`/`Inf` propagation, DLL runaway drift | PASS (hardening note) | `gain.is_finite()`, `convert_f32_to_s24` sanitizes non-finite, DLL clamped `[62_260, 68_812]`. See `M37-6`. |

## Findings

- **M37-1 (Low, `96B` `pod.rs`)**: `decode_inner` guards with
  `if depth > MAX_POD_DEPTH`, which permits depth indices `0..=16` (`17`
  container levels instead of `16`). Switch to `depth >= MAX_POD_DEPTH` (modeled
  in `check_spa_pod_envelope`) so nesting is strictly capped at `16`.
- **M37-2 (Low, `96B` `pod.rs`)**: `decode_inner` skips trailing 8-byte
  alignment padding bytes without asserting they are zero. Rejecting non-zero
  padding prevents covert-channel smuggling and enforces canonical encoding.
  Additionally, `encode_inner` allocates a temporary `Vec::new()` per nested
  container before checking the aggregate `MAX_POD_BYTES` budget.
- **M37-3 (Info, `96B` `header.rs`)**: `FdSlotTable::take(idx)` uses
  `Vec::remove`, shifting subsequent slot indices. Callers must not cache slot
  indices across `take` calls (or replace with a fixed slot array / tombstone).
- **M37-4 (Low, `96A` `audio.rs`)**: In `SNDRV_PCM_IOCTL_SYNC_PTR`,
  `self.ring.appl_ptr.store(...)` executes before `sp.avail_min` is validated
  against `PCM_RING_FRAMES`. Validate both `appl_ptr` and `avail_min` before
  mutating either (modeled in `check_sync_ptr_atomic_order`).
- **M37-5 (Info, `96A` `uapi.rs`)**: `AlsaSyncPtr::decode` strictly rejects
  `raw_state > 7` even when userspace only updates `control` fields
  (`SNDRV_PCM_SYNC_PTR_APPL | SNDRV_PCM_SYNC_PTR_AVAIL_MIN`) and leaves
  `s.status` uninitialized. Safe (fail-closed), but note for `alsa-lib`/PipeWire
  bring-up compatibility.
- **M37-6 (Low, `96C` `dsp.rs` & `graph.rs`)**: `mix_f32_in_place` verifies
  `gain.is_finite()` but does not sanitize non-finite (`NaN`/`Inf`) samples in
  `src`, allowing a single poisoned bus to propagate downstream. In `graph.rs`,
  `compile_dag` permits duplicate parallel `(src, dst)` edges (harmless for Kahn
  cycle detection, inflates `edge_count`).

## Hardware-Blocked Verification

- `[hardware-blocked: DAB-638]` Live low-latency ALSA `mmap` DMA playback and
  capture, physical HDA/UAC2/FPGA-DSP timing jitter, and multi-client PipeWire
  runtime fault injection remain unverified until target audio hardware is
  attached.
