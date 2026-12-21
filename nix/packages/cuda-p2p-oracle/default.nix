{ lib, stdenvNoCC, python3, makeWrapper }:

stdenvNoCC.mkDerivation {
  pname = "elysian-cuda-p2p-oracle";
  version = "0.1.0-alpha.2";

  src = ./.;

  nativeBuildInputs = [ makeWrapper ];
  nativeCheckInputs = [ python3 ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m py_compile elysian_cuda_p2p_oracle.py test_cuda_p2p_oracle.py
    python3 -W error -B -m unittest discover -s . -p 'test_*.py' -v
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p "$out/libexec/elysian-cuda-p2p-oracle" "$out/bin"
    cp elysian_cuda_p2p_oracle.py "$out/libexec/elysian-cuda-p2p-oracle/"
    makeWrapper ${lib.getExe python3} "$out/bin/elysian-cuda-p2p-oracle" \
      --add-flags "$out/libexec/elysian-cuda-p2p-oracle/elysian_cuda_p2p_oracle.py"
    runHook postInstall
  '';

  meta = {
    description = "Read-only CUDA SDK, io_uring dma-buf P2P, differential latency, and Qwen3-TTS WAV oracle";
    license = [ lib.licenses.mit lib.licenses.asl20 ];
    platforms = lib.platforms.linux;
    mainProgram = "elysian-cuda-p2p-oracle";
  };
}
