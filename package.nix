{ lib, stdenv, cmake }:

stdenv.mkDerivation (finalAttrs: {
  pname = "nsproxy-flow";
  version = "1.1.1-flow.1";

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./CMakeLists.txt
      ./src
      ./lwip
      ./nsproxy-flow.1
      ./lwip-NOTICES
      ./COPYING
      ./README
      ./CHANGELOG.md
      ./tests/README
    ];
  };

  nativeBuildInputs = [ cmake ];

  doInstallCheck = stdenv.buildPlatform.canExecute stdenv.hostPlatform;
  installCheckPhase = ''
    runHook preInstallCheck
    "$out/bin/nsproxy-flow" --version | grep -Fx "nsproxy-flow v${finalAttrs.version}"
    test -s "$out/share/doc/nsproxy-flow/COPYING"
    test -s "$out/share/doc/nsproxy-flow/lwip/COPYING"
    test -s "$out/share/doc/nsproxy-flow/lwip-NOTICES"
    runHook postInstallCheck
  '';

  meta = {
    description = "Run Linux applications through a proxy with per-flow SOCKS5 UDP associations";
    license = [ lib.licenses.gpl2Plus lib.licenses.bsd3 ];
    mainProgram = "nsproxy-flow";
    platforms = lib.platforms.linux;
  };
})
