# Chapter 14: Workstation Hardware Matrix

> **Status:** `[In Progress]` (reference profiles committed); physical ThinkPad P16 Gen 2 and Surface Pro 11 checks remain `[hardware-blocked: DAB-638]`.

This chapter documents the declarative, opt-in NixOS hardware profiles shipped
under `nix/hardware/` alongside their matching workstation base profiles under
`nix/profiles/workstations/`. Every profile defaults to `enable = false` so
unrelated hosts remain untouched.

## Supported Target Matrix

| Profile | Architecture | Module Path | Key Silicon | Graphics & Compute | Status |
| --- | --- | --- | --- | --- | --- |
| **Cyrene** (Desktop Reference) | `x86_64-linux` | `hosts/cyrene/default.nix` | AMD Zen 5 + dual NVMe OpenZFS | Discrete GPU + `elysian-cuda-vk` option | VM E2E verified; bare-metal pending |
| **Lenovo ThinkPad P16 Gen 2** (`21FA002TUS`) | `x86_64-linux` | `nix/hardware/thinkpad-p16-gen2.nix` | Intel Core i7-13700HX (`8P+8E` / `24T`), dual M.2 PCIe 4.0x4 NVMe Opal2, AX211, BT 5.3 | Intel UHD (Raptor Lake) + NVIDIA RTX 2000 Ada Laptop 8GB (PRIME offload/sync + `elysian-cuda-vk` fallback) | Eval tested (`tests/hardware-profiles-eval.sh`); bare-metal pending |
| **Microsoft Surface Pro 11** (`X1E80100`, `denali-oled`) | `aarch64-linux` | `nix/hardware/surface-x1e80100.nix` | Qualcomm Snapdragon X Elite 12-core Oryon (`X1E80100`), FastConnect 7800 (`ath12k`), SAM EC | Adreno X1-85 (Mesa Freedreno/Turnip Vulkan + `elysian-cuda-vk` fallback) | Eval tested (`tests/hardware-profiles-eval.sh`); bare-metal pending |

## Lenovo ThinkPad P16 Gen 2 (`21FA002TUS`)

Module: `nix/hardware/thinkpad-p16-gen2.nix` (option namespace `elysian.hardware.thinkpadP16Gen2`).

Composes `nix/profiles/workstations/thinkpad-p16-gen2` with:

- **Hybrid Graphics & CUDA Fallback**: Configures Intel UHD (`PCI:0:2:0`) +
  NVIDIA RTX 2000 Ada (`PCI:1:0:0`) with `primeMode = "offload"` (default) or
  `"sync"`, plus `hardware.nvidia.prime.offload.enableOffloadCmd`. Setting
  `cudaBackend = "auto"` or `"vulkan"` with `cudaVkPackage` enables
  `elysian.cudaVulkan` so CUDA workloads execute cleanly over Vulkan/SPIR-V 1.5.
- **Thermal & Power Profiles**: Enables `services.thermald`,
  `services.power-profiles-daemon`, and `powerManagement` tuned for 13th-gen
  Raptor Lake `intel_pstate=active` (HWP/ITMT/HFI) and `mem_sleep_default=s2idle`
  (94Wh battery, `thinkpad_acpi` EC).
- **Thunderbolt 4 / USB4 & Storage**: Enables `services.hardware.bolt`,
  `thunderbolt`, and `rtsx_pci_sdmmc` (SD Express 7.0), with dual M.2 NVMe
  Opal2 advertised in the hardware manifest.
- **HiDPI Wayland**: Defaults to Plasma on Wayland with `NIXOS_OZONE_WL=1`,
  `QT_ENABLE_HIGHDPI_SCALING=1`, and `ELYSIAN_DISPLAY_SCALE="1.25"` for the
  16-inch `2560x1600` 165Hz IPS panel.

## Microsoft Surface Pro 11 (`X1E80100`)

Module: `nix/hardware/surface-x1e80100.nix` (option namespace `elysian.hardware.surfaceX1e80100`).

Composes `nix/profiles/workstations/surface-arm64` with:

- **DTB & Firmware Staging**: Selects `qcom/x1e80100-microsoft-denali-oled.dtb`
  by default (parameterizable via `surfaceModel` and `dtbPath` for LCD and
  Surface Laptop 7 variants) for `PhiLia093` `aarch64-unknown-uefi`, with
  `hardware.enableRedistributableFirmware = true` and `pkgs.linux-firmware`.
- **Modem, Wi-Fi 7 & Bluetooth**: Loads `ath12k_pci` for FastConnect 7800
  (`qcom,wcn7850-pmu`), enables Bluetooth 5.4, and optionally enables
  `networking.modemmanager` for WWAN SKUs (`enableModem = true`).
- **Adreno X1-85 & Vulkan CUDA Translation**: Enables Mesa Freedreno/Turnip
  (`MESA_LOADER_DRIVER_OVERRIDE="freedreno"`) and `vulkan-loader`. Passing
  `cudaVkPackage` automatically activates `elysian.cudaVulkan` in `"vulkan"`
  mode with Lavapipe fallback when no render node is present.
- **Touch, HID & Power**: Includes `surface_aggregator`,
  `surface_aggregator_registry`, `surface_hid`, and `i2c_hid_of` in initrd,
  configures `services.libinput` tapping and natural scrolling, enables
  `services.power-profiles-daemon` and `s2idle` for Oryon CPPC/PSCI/SCMI power
  control, and sets `ELYSIAN_DISPLAY_SCALE="1.75"`.

## Verification & Honest Limits

Run offline NixOS module evaluation checks directly from the repository root:

```sh
bash tests/hardware-profiles-eval.sh
```

The test script checks `nixfmt --check`, `nix-instantiate --parse`, default-off
isolation, enabled option wiring, and `elysian.cudaVulkan` fallback integration
across both `x86_64-linux` and `aarch64-linux`.

- **Eval-verified only**: Neither laptop profile has been booted on physical
  ThinkPad P16 Gen 2 or Surface Pro 11 hardware in CI (`[hardware-blocked]`).
- **Zero personal identifiers**: Committed profiles contain only public SKU
  constants and standard PCI/DTS identifiers, with zero serial numbers, MAC
  addresses, or host-specific disk IDs.
- **Wave 41 companion modules**: Optional `nix/modules/media-drm-hdcp.nix`
  (`DAB-756`, `enable = false` default) and `nix/modules/ai-copilot.nix`
  (`DAB-721`, `enable = false` default) layer cleanly on top of all three
  profiles, and `nix/formal-toolchain/` pins `Lean 4.35.0`, `z3`, and `cvc5`
  across `x86_64-linux` and `aarch64-linux` (`DAB-758`, `#110`).
