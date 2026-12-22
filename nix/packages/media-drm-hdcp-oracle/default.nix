{
  pkgs ? import <nixpkgs> { },
}:
pkgs.stdenvNoCC.mkDerivation {
  pname = "media-drm-hdcp-oracle";
  version = "0.1.0";
  src = ./.;

  nativeBuildInputs = [ pkgs.python3 ];

  installPhase = ''
    mkdir -p $out/bin
    cp oracle.py $out/bin/media-drm-hdcp-oracle
    chmod +x $out/bin/media-drm-hdcp-oracle
  '';

  meta = with pkgs.lib; {
    description = "Hardware decode, DRM/HDCP connector, and Widevine CDM sandbox probe oracle";
    license = [
      licenses.mit
      licenses.asl20
    ];
    platforms = platforms.linux;
  };
}
