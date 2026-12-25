# Builds unmodified CUDA test-corpus binaries with real nvcc for one toolkit
# across both -cudart=static and -cudart=shared linkages (DAB-800).
#
# Never injects NVIDIA runtime library paths into RUNPATH so the resulting ELF
# binaries resolve libcudart/libcublas/libnvrtc/libnvidia-ml/libcuda strictly
# through LD_LIBRARY_PATH at execution time.
{
  lib,
  python3,
  patchelf,
  cudaPackages,
  toolkitLabel,
  arch ? "80",
}:
let
  stdenv = cudaPackages.backendStdenv;
  hasCrt =
    builtins.hasAttr "cuda_crt" cudaPackages
    && lib.versionAtLeast cudaPackages.cuda_nvcc.version "13.0";
  ccclPkg =
    if
      builtins.hasAttr "cccl" cudaPackages && lib.versionAtLeast cudaPackages.cuda_nvcc.version "13.0"
    then
      cudaPackages.cccl
    else
      cudaPackages.cuda_cccl;
  nvcc = "${cudaPackages.cuda_nvcc}/bin/nvcc";
  cudart = cudaPackages.cuda_cudart;
  cublas = cudaPackages.libcublas;
  nvrtc = cudaPackages.cuda_nvrtc;
  nvml = cudaPackages.cuda_nvml_dev;

  ptxPrograms = [
    {
      name = "vector_add";
      extraFlags = "";
    }
    {
      name = "saxpy";
      extraFlags = "";
    }
    {
      name = "shared_reduce";
      extraFlags = "";
    }
    {
      name = "warp_shuffle_reduce";
      extraFlags = "";
    }
    {
      name = "atomics_histogram";
      extraFlags = "";
    }
    {
      name = "fp16_math";
      extraFlags = "";
    }
    {
      name = "streams_events";
      extraFlags = "";
    }
    {
      name = "cuda_graphs";
      extraFlags = "";
    }
    {
      name = "unified_memory";
      extraFlags = "";
    }
    {
      name = "device_props";
      extraFlags = "";
    }
    {
      name = "cublas_gemm";
      extraFlags = "-lcublas";
    }
    {
      name = "nvrtc_jit";
      extraFlags = "-lnvrtc -lcuda";
    }
    {
      name = "nvml_query";
      extraFlags = "-lnvidia-ml";
    }
  ];

  # Collect include and stub directories defensively across CUDA 11.8/12.x/13.x
  # split-output layouts in nixpkgs.
  includePkgs = [
    cudart
    (lib.getDev cudart)
    cudaPackages.cuda_nvcc
    ccclPkg
    (lib.getDev ccclPkg)
    cublas
    (lib.getDev cublas)
    nvrtc
    (lib.getDev nvrtc)
    nvml
    (lib.getDev nvml)
  ]
  ++ lib.optional hasCrt cudaPackages.cuda_crt
  ++ lib.optional (cudart ? include) cudart.include
  ++ lib.optional (cublas ? include) cublas.include
  ++ lib.optional (nvrtc ? include) nvrtc.include
  ++ lib.optional (nvml ? include) nvml.include;

  stubPkgs = [
    cudart
    (lib.getLib cudart)
  ]
  ++ lib.optional (cudart ? stubs) cudart.stubs
  ++ lib.optional (cublas ? stubs) cublas.stubs
  ++ lib.optional (cublas ? lib) cublas.lib
  ++ lib.optional (nvrtc ? stubs) nvrtc.stubs
  ++ lib.optional (nvrtc ? lib) nvrtc.lib
  ++ lib.optional (nvml ? stubs) nvml.stubs
  ++ lib.optional (nvml ? lib) nvml.lib;

  safeLabel = builtins.replaceStrings [ "." ] [ "-" ] toolkitLabel;
  hostRpath = lib.makeLibraryPath [
    stdenv.cc.cc.lib
    stdenv.cc.libc
  ];
in
stdenv.mkDerivation {
  pname = "elysian-cuda-vk-compat-corpus-${safeLabel}";
  version = cudaPackages.cuda_nvcc.version;
  src = ./corpus;

  nativeBuildInputs = [
    python3
    patchelf
  ];

  dontConfigure = true;
  dontPatchELF = true;
  dontStrip = true;

  buildPhase = ''
    runHook preBuild

    inc_flags=()
    for p in ${lib.concatMapStringsSep " " (x: lib.escapeShellArg (toString x)) includePkgs}; do
      if [[ -d "$p/include" ]]; then
        inc_flags+=("-I$p/include")
      fi
    done

    stub_flags=()
    # Prefer stubs/ directories before lib/ so we link strictly against stub
    # SONAMEs without baking NVIDIA runtime paths into RUNPATH.
    for p in ${lib.concatMapStringsSep " " (x: lib.escapeShellArg (toString x)) stubPkgs}; do
      for d in "$p/lib/stubs" "$p/stubs"; do
        if [[ -d "$d" ]]; then
          stub_flags+=("-L$d")
        fi
      done
    done
    # Ensure libcudart_static.a / libcudart.so can be found across both
    # single-output (12.x/13.x) and split-output (11.8) nixpkgs layouts.
    for p in ${
      lib.concatMapStringsSep " " (x: lib.escapeShellArg (toString x)) (
        [
          cudart
          (lib.getLib cudart)
        ]
        ++ lib.optional (cudart ? static) cudart.static
      )
    }; do
      if [[ -d "$p/lib" ]]; then
        stub_flags+=("-L$p/lib")
      fi
    done

    nvcc_ver="$("${nvcc}" --version | tr '\n' ' ' | sed 's/  */ /g; s/ *$//')"
    echo "Building CUDA compat corpus for toolkit=${toolkitLabel} arch=sm_${arch}/compute_${arch}: $nvcc_ver"

    for linkage in static shared; do
      outdir="build/$linkage"
      mkdir -p "$outdir"

      ${lib.concatMapStringsSep "\n" (prog: ''
        echo "  [$linkage] ${prog.name} (PTX compute_${arch})"
        "${nvcc}" -O2 -std=c++17 \
          -ccbin="${stdenv.cc}/bin/g++" \
          -gencode "arch=compute_${arch},code=compute_${arch}" \
          -cudart="$linkage" \
          "''${inc_flags[@]}" \
          "''${stub_flags[@]}" \
          "${prog.name}.cu" \
          ${prog.extraFlags} \
          -o "$outdir/${prog.name}"
        patchelf --set-rpath "${hostRpath}" "$outdir/${prog.name}"
      '') ptxPrograms}

      echo "  [$linkage] sass_only_fail_closed (SASS sm_${arch} only, zero PTX)"
      "${nvcc}" -O2 -std=c++17 \
        -ccbin="${stdenv.cc}/bin/g++" \
        -gencode "arch=compute_${arch},code=sm_${arch}" \
        -cudart="$linkage" \
        "''${inc_flags[@]}" \
        "''${stub_flags[@]}" \
        "sass_only_fail_closed.cu" \
        -o "$outdir/sass_only_fail_closed"
      patchelf --set-rpath "${hostRpath}" "$outdir/sass_only_fail_closed"

      # Fail the build if PTX accidentally leaked into the SASS-only binary.
      python3 - "$outdir/sass_only_fail_closed" <<'PY'
    import sys
    path = sys.argv[1]
    data = open(path, "rb").read()
    for marker in (b".target sm_", b".version 6.", b".version 7.", b".version 8.", b".version 9."):
        if marker in data:
            raise SystemExit(f"ERROR: unexpected PTX marker {marker!r} found in SASS-only binary {path}")
    PY
    done

    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p "$out/bin"
    cp -r build/* "$out/bin/"

    python3 - "$out" "${toolkitLabel}" "${cudaPackages.cuda_nvcc.version}" "${arch}" <<'PY'
    import json
    import subprocess
    import sys
    from pathlib import Path

    out_dir = Path(sys.argv[1])
    toolkit = sys.argv[2]
    nvcc_version = sys.argv[3]
    arch = sys.argv[4]

    def read_needed(binary: Path) -> list[str]:
        proc = subprocess.run(
            ["readelf", "-d", str(binary)],
            check=True,
            capture_output=True,
            text=True,
        )
        needed = []
        for line in proc.stdout.splitlines():
            if "(NEEDED)" in line and "[" in line and "]" in line:
                needed.append(line.split("[", 1)[1].split("]", 1)[0])
        return needed

    def read_runpath(binary: Path) -> str:
        proc = subprocess.run(
            ["readelf", "-d", str(binary)],
            check=True,
            capture_output=True,
            text=True,
        )
        for line in proc.stdout.splitlines():
            if "(RUNPATH)" in line or "(RPATH)" in line:
                if "[" in line and "]" in line:
                    return line.split("[", 1)[1].split("]", 1)[0]
        return ""

    entries = {}
    for linkage in ("static", "shared"):
        ldir = out_dir / "bin" / linkage
        entries[linkage] = {}
        for bin_path in sorted(ldir.iterdir()):
            if not bin_path.is_file():
                continue
            rpath = read_runpath(bin_path)
            if "cuda" in rpath.lower() or "nvidia" in rpath.lower():
                raise SystemExit(
                    f"ERROR: CUDA/NVIDIA path leaked into RUNPATH of {bin_path}: {rpath}"
                )
            entries[linkage][bin_path.name] = {
                "needed": read_needed(bin_path),
                "runpath": rpath,
                "sass_only": bin_path.name == "sass_only_fail_closed",
            }

    manifest = {
        "schema": "elysian-cuda-vk-compat-corpus/v1",
        "toolkit": toolkit,
        "nvcc_version": nvcc_version,
        "arch": f"sm_{arch}",
        "linkages": entries,
    }
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    PY
    runHook postInstall
  '';

  meta = {
    description = "Unmodified nvcc CUDA ${toolkitLabel} compatibility test corpus (static + shared cudart, DAB-800)";
    license = [
      lib.licenses.mit
      lib.licenses.asl20
    ];
    platforms = lib.platforms.linux;
  };
}
