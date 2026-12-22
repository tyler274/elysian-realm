{
  lib,
  stdenv,
  python3,
  vulkan-loader,
}:
stdenv.mkDerivation {
  pname = "elysian-cuda-vk-hw-bench";
  version = "0.1.0-alpha.2";
  src = ./.;

  nativeBuildInputs = [ python3 ];

  dontConfigure = true;
  dontBuild = true;

  installPhase = ''
    mkdir -p "$out/bin" "$out/share/cuda-vk-hw-bench"
    cp run_bench.py "$out/bin/elysian-cuda-vk-hw-bench"
    chmod +x "$out/bin/elysian-cuda-vk-hw-bench"
    cp test_run_bench.py "$out/share/cuda-vk-hw-bench/"
    substituteInPlace "$out/bin/elysian-cuda-vk-hw-bench" \
      --replace-fail "/usr/bin/env python3" "${python3}/bin/python3"
  '';

  passthru = {
    inherit vulkan-loader;
  };

  meta = {
    description = "Cross-vendor Vulkan GPU verification and benchmark runner for elysian-cuda-vk (DAB-749)";
    license = [
      lib.licenses.mit
      lib.licenses.asl20
    ];
    mainProgram = "elysian-cuda-vk-hw-bench";
    platforms = lib.platforms.linux;
  };
}
