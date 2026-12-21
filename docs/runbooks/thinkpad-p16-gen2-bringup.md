# ThinkPad P16 Gen 2 (`21FA002TUS`) Stage 4B Bring-Up Runbook (`DAB-667`, `Refs #42`)

This runbook defines the **non-destructive, read-only** Stage 4B bare-metal
verification and bring-up workflow for the **Lenovo ThinkPad P16 Gen 2 (SKU
`21FA002TUS`)** workstation profile defined in
`nix/profiles/workstations/thinkpad-p16-gen2/default.nix`.

## Target Hardware Baseline

| Subsystem | Expected Specification |
| --- | --- |
| CPU | Intel Core i7-13700HX (8P+8E, 24T — HWP / ITMT / HFI via `intel_pstate=active` + ACPI `_CPC`) |
| Memory | 32GB DDR5-5600 (4 SO-DIMM slots) |
| iGPU | Intel UHD Graphics (Raptor Lake), `PCI:0:2:0` (`0000:00:02.0`), `i915` / `drm-intel` |
| dGPU | NVIDIA RTX 2000 Ada Laptop 8GB GDDR6, `PCI:1:0:0` (`0000:01:00.0`), `nvidia-open` + GSP-RM + PRIME (`offload`/`sync`) + CUDA |
| Storage | Dual M.2 PCIe 4.0 x4 NVMe (TCG Opal2 capable) |
| Display | 16" WQXGA `2560x1600` `165Hz` IPS (~188.7 PPI) |
| Wireless | Intel Wi-Fi 6E AX211 (`iwlwifi`) + Bluetooth 5.3 (`btusb`) |
| Ports | 2x Thunderbolt 4 / USB4 (`bolt`) + SD Express 7.0 (`rtsx_pci_sdmmc`) |
| Audio | Realtek ALC3306 HDA |
| Camera | FHD + IR UVC (`uvcvideo`) |
| Power / EC | 94Wh battery, S0ix Modern Standby (`s2idle`), `thinkpad_acpi` |

## Safety Invariants

- The oracle (`elysian-thinkpad-p16-oracle`) is **strictly read-only**
  (`read_only: true`, `mutated_paths: []`, `secrets_read: false`).
- It **never** reads `product_serial`, `board_serial`, `chassis_serial`,
  `product_uuid`, or any key material (`.key`, `.pem`, `sbctl/keys/*`).
- All trial boots run from an external **LiveUSB** or secondary FAT32 ESP via
  one-shot `efibootmgr --bootnext`; never overwrite the existing Windows/Linux
  primary ESP or `BootOrder`.
- Never write personal serial numbers or access tokens into reports committed to
  Git.

## 1. Pre-Flight BIOS / UEFI Checklist

Before booting a trial image:

1. Confirm BIOS firmware is updated to the latest Lenovo release supporting S0ix
   and Intel Raptor Lake-HX microcode.
2. Under **Config -> Power**:
   - Confirm **Sleep State** is set to **Linux S3** or **Windows and Linux
     (Modern Standby / S0ix)** matching `mem_sleep_default=s2idle`.
3. Under **Config -> Thunderbolt 4**:
   - Enable USB4/TB4 DMA protection (`IOMMU` / `VT-d`).
4. Under **Config -> Display**:
   - Keep **Hybrid Graphics** enabled (required for `PCI:0:2:0` iGPU +
     `PCI:1:0:0` dGPU PRIME testing).
5. Under **Security -> Secure Boot**:
   - Record current PK/KEK/db state before enrolling any custom test keys; keep
     default vendor keys intact for dual-boot rollback.
6. Verify **TPM 2.0** (`Security Chip 2.0`) is enabled and accessible.

## 2. Read-Only Hardware Audit

Run the oracle against the live host (no root required for core sysfs/procfs
checks):

```bash
python3 -B nix/packages/thinkpad-p16-oracle/elysian_thinkpad_p16_oracle.py \
  probe-host --out ~/p16-gen2-audit.json
```

Validate the saved report:

```bash
python3 -B nix/packages/thinkpad-p16-oracle/elysian_thinkpad_p16_oracle.py \
  validate --report ~/p16-gen2-audit.json
```

Expected exit codes:
- `0`: All 13 gates passed on physical ThinkPad P16 Gen 2 hardware.
- `1`: One or more gates failed, or validation / path-safety guard rejected input.
- `2`: Honest `incomplete` — one or more gates reported `skipped:<reason>`
  (for example, non-P16 host or unprivileged checks requiring `dmidecode -t 17`
  or `sedutil-cli`).

Verify the JSON contains:
- `read_only: true`, `secrets_read: false`, `mutated_paths: []`
- `accounting_ok: true` and `overall.total: 13`
- No `pass` verdict on checks that could not be observed directly.

## 3. Non-Destructive Secondary-ESP / LiveUSB Boot

1. Record existing NVRAM entries before any change:
   ```bash
   efibootmgr -v > ~/p16-pre-trial-efibootmgr.txt
   ```
2. Flash or stage the trial image onto a dedicated USB drive (never internal
   M.2 NVMe disks).
3. Boot once via UEFI boot menu (`F12`) or `efibootmgr --bootnext <TrialNum>`.
4. Re-run `probe-host` from the trial environment and compare against
   `~/p16-gen2-audit.json`.

## 4. Subsystem Bring-Up Verification Matrix

### 4.1 CPU Hybrid Scheduling (i7-13700HX 8P+8E)
- Verify `cat /sys/devices/system/cpu/intel_pstate/status` returns `active`.
- Confirm 24 logical CPUs, `hwp` flag in `/proc/cpuinfo`, and ACPI `_CPC`
  presence under `/sys/devices/system/cpu/cpu0/acpi_cppc`.
- Note: **do not** pass deprecated `sched_itmt=1`; ITMT/HFI ranking activates
  automatically via `intel_pstate=active` + ACPI `_CPC`.

### 4.2 Hybrid Graphics (Intel UHD + RTX 2000 Ada Laptop)
- Confirm `0000:00:02.0` is bound to `i915` (or `xe`) and exposes DRM nodes.
- Confirm `0000:01:00.0` is bound to `nvidia` (`nvidia-open`,
  `nvidia-drm.modeset=1`, `NVreg_EnableGpuFirmware=1` for GSP-RM).
- In **PRIME offload** mode (`primeMode = "offload"`), verify dGPU enters
  runtime suspend (`runtime_status = suspended`) when idle.
- Verify CUDA compute probe (`nvidia-smi` / CUDA smoke test) wakes the dGPU
  cleanly and returns it to idle suspend afterward.

### 4.3 Storage & Memory (Privileged Read-Only Follow-Up)
- Check DDR5-5600 speed and 4 SO-DIMM slot population with:
  ```bash
  sudo dmidecode -t 17
  ```
- Confirm both M.2 NVMe slots enumerate at PCIe `16.0 GT/s PCIe` width `4`
  (Gen4 x4).
- Confirm TCG Opal2 capability read-only via `sedutil-cli --query /dev/nvmeXn1`
  without issuing locking/PSID commands.

### 4.4 Wi-Fi 6E AX211, Bluetooth 5.3, TB4/USB4, SD Express
- Confirm `wlan0` (or `wlp*`) uses `iwlwifi` and negotiates 6 GHz where
  supported by regulatory domain.
- Confirm `hci0` is active under `btusb` and pairs/disconnects cleanly.
- Confirm two Thunderbolt 4 / USB4 root domains exist under
  `/sys/bus/thunderbolt/devices/domain*`; verify `boltctl list` authorization
  policy.
- Confirm `rtsx_pci_sdmmc` binds cleanly and enumerates an SD test card if
  available.

### 4.5 Audio (ALC3306) & Camera (FHD + IR UVC)
- Verify `/proc/asound/card*/codec#*` reports `Realtek ALC3306` and speaker /
  headset routing functions under PipeWire.
- Verify at least two `uvcvideo` capture nodes appear for the FHD RGB and IR
  sensors.

### 4.6 Battery, S0ix (`s2idle`), & ThinkPad EC
- Confirm `BAT0/energy_full_design` reports ~94 Wh (`>= 85,000,000 uWh`).
- Confirm `/sys/power/mem_sleep` selects `[s2idle]`.
- Confirm `thinkpad_acpi` driver is bound for fan curve, charge threshold, and
  hotkey telemetry.
- Run one timed 5-minute `s2idle` suspend/resume test and confirm Wi-Fi,
  Bluetooth, audio, and both GPUs recover without errors.

### 4.7 Display HiDPI (`2560x1600`, 165Hz, 16")
- Compute recommended scaling with the oracle:
  ```bash
  python3 -B nix/packages/thinkpad-p16-oracle/elysian_thinkpad_p16_oracle.py \
    hidpi --width 2560 --height 1600 --diagonal-in 16.0
  ```
- At ~188.7 PPI, recommended Wayland scale is **`2.0x`** (`1280x800` logical,
  crisp integer scaling for XWayland and GTK/Qt) or **`1.5x`–`1.75x`**
  fractional scaling if additional workspace density is preferred.
- Confirm `165Hz` refresh rate via the active Wayland compositor query (e.g.,
  `wlr-randr` or `drm_info`), as `/sys/class/drm/*/modes` omits refresh rates.

## 5. Rollback & Crash-Bundle Handling

1. Reboot or power-cycle to clear one-shot `BootNext` and return automatically
   to the preserved primary OS entry.
2. Confirm `efibootmgr -v` matches `~/p16-pre-trial-efibootmgr.txt`.
3. Capture non-secret diagnostics (`dmesg`, `p16-gen2-audit.json`, compositor
   mode query, `/sys/fs/pstore/*` if present) and scrub any serial numbers or
   MAC addresses before sharing externally.
