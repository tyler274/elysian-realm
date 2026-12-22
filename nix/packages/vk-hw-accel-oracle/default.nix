{
  lib,
  stdenv,
  python3,
  spirv-tools,
  vulkan-loader,
}:
stdenv.mkDerivation {
  pname = "elysian-vk-hw-accel-oracle";
  version = "0.1.0";
  src = ./.;

  nativeBuildInputs = [
    python3
  ];

  dontConfigure = true;
  dontBuild = true;

  installPhase = ''
    mkdir -p "$out/bin" "$out/share/vk-hw-accel-oracle"
    cp vk_hw_accel_oracle.py "$out/bin/elysian-vk-hw-accel-oracle"
    chmod +x "$out/bin/elysian-vk-hw-accel-oracle"
    cp test_vk_hw_accel_oracle.py "$out/share/vk-hw-accel-oracle/"
    substituteInPlace "$out/bin/elysian-vk-hw-accel-oracle" \
      --replace-fail "/usr/bin/env python3" "${python3}/bin/python3"
  '';

  passthru = {
    inherit spirv-tools vulkan-loader;
  };

  meta = {
    description = "SPIR-V 1.6 and live Vulkan Tensor/RT Core oracle for elysian-vk-hw-accel (DAB-750)";
    license = [
      lib.licenses.mit
      lib.licenses.asl20
    ];
    mainProgram = "elysian-vk-hw-accel-oracle";
    platforms = lib.platforms.linux;
  };
}
