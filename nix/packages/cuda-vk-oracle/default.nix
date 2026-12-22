{
  lib,
  stdenv,
  python3,
  gcc,
  mesa,
  vulkan-loader,
}:
stdenv.mkDerivation {
  pname = "elysian-cuda-vk-oracle";
  version = "0.1.0-alpha.2";
  src = ./.;

  nativeBuildInputs = [
    gcc
    python3
  ];

  dontConfigure = true;
  dontBuild = true;

  installPhase = ''
    mkdir -p "$out/bin" "$out/share/cuda-vk-oracle"
    cp run_oracle.py "$out/bin/elysian-cuda-vk-oracle"
    chmod +x "$out/bin/elysian-cuda-vk-oracle"
    cp cuda_sdk_smoke.c test_cuda_vk_oracle.py "$out/share/cuda-vk-oracle/"
    substituteInPlace "$out/bin/elysian-cuda-vk-oracle" \
      --replace-fail "/usr/bin/env python3" "${python3}/bin/python3"
  '';

  passthru = {
    inherit mesa vulkan-loader;
  };

  meta = {
    description = "No-NVIDIA-GPU Mesa Lavapipe E2E oracle for elysian-cuda-vk (DAB-704)";
    license = [
      lib.licenses.mit
      lib.licenses.asl20
    ];
    mainProgram = "elysian-cuda-vk-oracle";
    platforms = lib.platforms.linux;
  };
}
