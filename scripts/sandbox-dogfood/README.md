# sandbox-dogfood

Pure-stdlib, non-destructive end-to-end dogfooding harness (`DAB-1194`, `DAB-1185`) for the `elysian-fields` (`Bevy 0.20.1`, `AccessKit`, `hsr_by_brando`, `Voicebox`) and `elysia-kernel` sandbox profiles.

Exercises the full lifecycle inside an ephemeral tempdir with zero shell calls and zero mutations to live host ZFS pools:

```text
spawn -> build/test -> checkpoint -> mutate -> diff -> rollback (< 200 ms target) -> reap
```

Probes the host headless Lavapipe Vulkan ICD read-only, verifies drop-only spool mode `0o1733` and `AF_VSOCK` CID `>= 100`, blocks host X11/Wayland/nix-daemon/primary-card exposure, and emits structured `elysian-sandbox-dogfood/v1` JSON telemetry plus an honest friction log (`[hardware-blocked: DAB-638]` for live ZFS CoW cutover).

## Usage

```sh
python3 -B scripts/sandbox-dogfood/dogfood.py
python3 -B scripts/sandbox-dogfood/dogfood.py --profile elysian-fields --json-out report.json
python3 -W error -B -m unittest discover -s scripts/sandbox-dogfood -p 'test_*.py' -v
```
