{
  lib,
  python3,
  bubblewrap,
  vulkan-tools,
}:
python3.pkgs.buildPythonApplication {
  pname = "elysian-vodka-oracle";
  version = "0.1.0";
  format = "other";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [ ];
  propagatedBuildInputs = [
    bubblewrap
    vulkan-tools
  ];

  installPhase = ''
    runHook preInstall
    mkdir -p $out/bin
    cp vodka_oracle.py $out/bin/elysian-vodka-oracle
    chmod +x $out/bin/elysian-vodka-oracle
    runHook postInstall
  '';

  meta = {
    description = "Headless verification oracle for elysian.gaming.vodka and elysian-vodka-check";
    license = with lib.licenses; [
      mit
      asl20
    ];
    platforms = lib.platforms.linux;
  };
}
