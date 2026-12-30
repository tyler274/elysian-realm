# CUDA 11.8 ABI Snapshot (Unavailable in pinned nixpkgs)

- Pinned nixpkgs (`23bf3288d87fd6d46b0f2ef6e7050b770839f5d6`) removed `cudaPackages_11_8` (`tryEval` throws in `nixos-unstable`).
- Legacy compatibility relies on the common 348-byte `cudaDeviceProp` prefix, `LIBCUDART_11.0`/`LIBCUDART_12.0` version nodes, and per-major SONAME symlinks (`libcudart.so.10.2`, `libcudart.so.11.0`, `libcudart.so.12`).
- Supplying a legacy nixpkgs pin with `--include-dir` to `tools/cuda-abi-snapshot.py` populates `symbols.txt` and `layouts.json`.
