{
  description = "DKIM/DMARC parsing";

  inputs = {
    flake-utils.url = "github:numtide/flake-utils";
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = {
    nixpkgs,
    flake-utils,
    ...
  }:
    flake-utils.lib.eachDefaultSystem (system: let
      pkgs = nixpkgs.legacyPackages.${system};
      pname = "Dmarc-dotnet";
      dotnet-sdk = pkgs.dotnetCorePackages.combinePackages [
        pkgs.dotnetCorePackages.sdk_11_0
        pkgs.dotnetCorePackages.sdk_10_0
      ];
      dotnet-runtime = pkgs.dotnetCorePackages.runtime_10_0;
      version = "0.1";
      dotnetTool = dllOverride: toolName: toolVersion: hash:
        pkgs.stdenvNoCC.mkDerivation rec {
          name = toolName;
          version = toolVersion;
          nativeBuildInputs = [pkgs.makeWrapper];
          src = pkgs.fetchNuGet {
            pname = name;
            version = version;
            hash = hash;
            installPhase = ''mkdir -p $out/bin && cp -r tools/net*/any/* $out/bin'';
          };
          installPhase = let
            dll =
              if isNull dllOverride
              then name
              else dllOverride;
          in ''
            runHook preInstall
            mkdir -p "$out/lib"
            cp -r ./bin/* "$out/lib"
            # Project loading must use the pinned SDK even if PATH contains a newer dotnet.
            makeWrapper "${dotnet-sdk}/bin/dotnet" "$out/bin/${name}" \
              --set DOTNET_HOST_PATH "${dotnet-sdk}/bin/dotnet" \
              --add-flags "$out/lib/${dll}.dll"
            runHook postInstall
          '';
        };
    in {
      packages = let
        deps = builtins.fromJSON (builtins.readFile ./nix/deps.json);
      in {
        fantomas = dotnetTool null "fantomas" (builtins.fromJSON (builtins.readFile ./.config/dotnet-tools.json)).tools.fantomas.version (builtins.head (builtins.filter (elem: elem.pname == "fantomas") deps)).hash;
        fsharp-analyzers = dotnetTool "FSharp.Analyzers.Cli" "fsharp-analyzers" (builtins.fromJSON (builtins.readFile ./.config/dotnet-tools.json)).tools.fsharp-analyzers.version (builtins.head (builtins.filter (elem: elem.pname == "fsharp-analyzers") deps)).hash;
        default = pkgs.buildDotnetModule {
          inherit pname version dotnet-sdk dotnet-runtime;
          name = "Dmarc-dotnet";
          src = ./.;
          projectFile = "./Dmarc.App/Dmarc.App.fsproj";
          testProjectFile = "./Dmarc.Test/Dmarc.Test.fsproj";
          nugetDeps = ./nix/deps.json; # `nix build .#default.fetch-deps && ./result` and put the result here
          doCheck = true;
          # F# reserves space in the DLL for the *original* PDB path, even with
          # PathMap. On Darwin the build directory varies in length. Keep the
          # source path length fixed as well as mapping it in the debug data.
          postUnpack = ''
            fixedRoot=$(printf "source-%0*d" "$((96 - ''${#PWD}))" 0)
            mv "$sourceRoot" "$fixedRoot"
            sourceRoot="$fixedRoot"
          '';
          preBuild = ''
            dotnetBuildFlags+=("-p:PathMap=$PWD=/_")
          '';
          # Avoid the .App suffix. On macOS it caused both the launcher and its wrapper to exit with SIGKILL.
          meta.mainProgram = "dmarc";
          postInstall = ''
            mv "$out/lib/${pname}/Dmarc.App" "$out/lib/${pname}/dmarc"
          '';
          doInstallCheck = true;
          installCheckPhase = ''
            mkdir empty-mailbox
            "$out/bin/dmarc" empty-mailbox example.org reports@example.org > scan.txt
            grep -F 'No observations' scan.txt
          '';
        };
      };
      devShell = pkgs.mkShell {
        buildInputs = [dotnet-sdk];
        packages = [
          pkgs.alejandra
          pkgs.lychee
          pkgs.shellcheck
        ];
      };
    });
}
