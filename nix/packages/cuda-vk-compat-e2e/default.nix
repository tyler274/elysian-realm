{
  lib,
  stdenv,
  python3,
  mesa,
  vulkan-loader,
}:
stdenv.mkDerivation {
  pname = "elysian-cuda-vk-compat-e2e";
  version = "0.1.0-alpha.2";
  src = ./.;

  nativeBuildInputs = [ python3 ];

  dontConfigure = true;
  dontBuild = true;

  installPhase = ''
    mkdir -p "$out/bin" "$out/share/cuda-vk-compat-e2e"
    cp \
      run_compat.py \
      ratchet_check.py \
      real_world_probe.py \
      cuda-compat-matrix.json \
      test_cuda_vk_compat_e2e.py \
      "$out/share/cuda-vk-compat-e2e/"
    cat > "$out/bin/elysian-cuda-vk-compat-e2e" <<EOF
    #!/usr/bin/env bash
    exec ${python3}/bin/python3 -B "$out/share/cuda-vk-compat-e2e/run_compat.py" "\$@"
    EOF
    cat > "$out/bin/elysian-cuda-vk-compat-ratchet" <<EOF
    #!/usr/bin/env bash
    exec ${python3}/bin/python3 -B "$out/share/cuda-vk-compat-e2e/ratchet_check.py" "\$@"
    EOF
    cat > "$out/bin/elysian-cuda-vk-real-world-probe" <<EOF
    #!/usr/bin/env bash
    exec ${python3}/bin/python3 -B "$out/share/cuda-vk-compat-e2e/real_world_probe.py" "\$@"
    EOF
    chmod +x \
      "$out/bin/elysian-cuda-vk-compat-e2e" \
      "$out/bin/elysian-cuda-vk-compat-ratchet" \
      "$out/bin/elysian-cuda-vk-real-world-probe"
  '';

  passthru = {
    inherit mesa vulkan-loader;
  };

  meta = {
    description = "Unmodified nvcc CUDA binary compatibility matrix runner and shrink-only xfail ratchet (DAB-800)";
    license = [
      lib.licenses.mit
      lib.licenses.asl20
    ];
    mainProgram = "elysian-cuda-vk-compat-e2e";
    platforms = lib.platforms.linux;
  };
}
