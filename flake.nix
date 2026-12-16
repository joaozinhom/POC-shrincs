{
  description = "Krux SHRINCS POC dev shell (NixOS/Omarchy + macOS): Python/uv, host C core, Krux simulator, Renode 1.17.1 + RV64 GCC, and Docker/serial tools";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    # nixos-26.05 ships uv 0.11.x (below required-version >= 0.13.6) and Renode 1.16.1;
    # nixpkgs-unstable supplies uv >= 0.13.6 and pinned Renode 1.17.1 on Linux.
    nixpkgs-unstable.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, nixpkgs-unstable, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        pkgsUnstable = import nixpkgs-unstable { inherit system; };
        uv = pkgsUnstable.uv;
        python = pkgs.python312;
        isLinux = pkgs.stdenv.isLinux;
        isDarwin = pkgs.stdenv.isDarwin;
        rv64Gcc = pkgs.pkgsCross.riscv64-embedded.buildPackages.gcc;
        rv64Binutils = pkgs.pkgsCross.riscv64-embedded.buildPackages.binutils;
      in assert pkgs.lib.versionAtLeast uv.version "0.13.6"; {
        devShells.default = pkgs.mkShell {
          packages = [
            python
            uv
            pkgs.gnumake
            pkgs.pkg-config
            pkgs.just
            pkgs.gnused
            pkgs.coreutils
            pkgs.docker
            pkgs.openssl
            pkgs.git
            pkgs.screen
            pkgs.zlib
            pkgs.libffi
            pkgs.stdenv.cc.cc.lib
            pkgs.freetype
            pkgs.fontconfig
            pkgs.libpng
            pkgs.libjpeg
            pkgs.SDL2
            pkgs.SDL2_image
            pkgs.SDL2_mixer
            pkgs.SDL2_ttf
            pkgs.libusb1
          ]
          ++ pkgs.lib.optionals isLinux [
            pkgsUnstable.renode
            rv64Gcc
            rv64Binutils
            pkgs.libGL
            pkgs.glib
            pkgs.dbus
            pkgs.mtdev
            pkgs.libx11
            pkgs.libxext
            pkgs.libxrender
            pkgs.libxcb
            pkgs.libxrandr
            pkgs.libxinerama
            pkgs.libxcursor
            pkgs.libxi
            pkgs.libxxf86vm
          ];

          shellHook = ''
            export UV_PYTHON="${python}/bin/python3"
            export UV_PYTHON_DOWNLOADS=never
            export UV_CACHE_DIR="''${XDG_CACHE_HOME:-$HOME/.cache}/uv"
            mkdir -p "$UV_CACHE_DIR"

            export KRUX_ROOT="''${KRUX_ROOT:-$PWD/../krux}"
            export DOCKER_DEFAULT_PLATFORM="''${DOCKER_DEFAULT_PLATFORM:-linux/amd64}"

            if [ -z "''${SHRINCS_BIP_REF:-}" ]; then
              for cand in \
                "$PWD/vendor/shrincs-bip/impl/shrincs.py" \
                "$PWD/../shrincs-bip/impl/shrincs.py" \
                "$HOME/shrincs-bip/impl/shrincs.py"
              do
                if [ -f "$cand" ]; then
                  export SHRINCS_BIP_REF="$cand"
                  break
                fi
              done
            fi

            ${pkgs.lib.optionalString isLinux ''
              export RENODE="''${RENODE:-${pkgsUnstable.renode}/bin/renode}"
              export CROSS_PREFIX="''${CROSS_PREFIX:-riscv64-none-elf-}"

              export LD_LIBRARY_PATH="${pkgs.lib.makeLibraryPath [
                pkgs.stdenv.cc.cc.lib
                pkgs.zlib
                pkgs.libffi
                pkgs.freetype
                pkgs.fontconfig.lib
                pkgs.libpng
                pkgs.libjpeg
                pkgs.SDL2
                pkgs.SDL2_image
                pkgs.SDL2_mixer
                pkgs.SDL2_ttf
                pkgs.libusb1
                pkgs.libGL
                pkgs.glib
                pkgs.dbus.lib
                pkgs.mtdev
                pkgs.libx11
                pkgs.libxext
                pkgs.libxrender
                pkgs.libxcb
                pkgs.libxrandr
                pkgs.libxinerama
                pkgs.libxcursor
                pkgs.libxi
                pkgs.libxxf86vm
              ]}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

              export SDL_VIDEODRIVER="''${SDL_VIDEODRIVER:-x11}"
            ''}

            ${pkgs.lib.optionalString isDarwin ''
              if [ -z "''${RENODE:-}" ] && [ -x "$HOME/.local/renode/Renode.app/Contents/MacOS/renode" ]; then
                export RENODE="$HOME/.local/renode/Renode.app/Contents/MacOS/renode"
              fi
              if [ -z "''${CROSS_PREFIX:-}" ] && [ -x "$HOME/.local/xpacks/riscv-none-elf-gcc/xpack-riscv-none-elf-gcc-15.2.0-1/bin/riscv-none-elf-gcc" ]; then
                export CROSS_PREFIX="$HOME/.local/xpacks/riscv-none-elf-gcc/xpack-riscv-none-elf-gcc-15.2.0-1/bin/riscv-none-elf-"
              fi

              export DYLD_LIBRARY_PATH="${pkgs.lib.makeLibraryPath [
                pkgs.SDL2
                pkgs.SDL2_image
                pkgs.SDL2_mixer
                pkgs.SDL2_ttf
                pkgs.libusb1
              ]}''${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
            ''}

            echo "Krux SHRINCS POC dev shell ready ($(uname -sm))"
            echo "  Python:       $UV_PYTHON ($(${python}/bin/python3 --version))"
            echo "  uv:           $(uv --version)"
            echo "  RENODE:       ''${RENODE:-not found}"
            echo "  CROSS_PREFIX: ''${CROSS_PREFIX:-not found}"
            echo "  KRUX_ROOT:    $KRUX_ROOT"
            echo ""
            echo "First-time setup on NixOS:"
            echo "  uv sync --frozen"
            echo ""
            echo "Common commands:"
            echo "  uv run --no-sync poe test-simple"
            echo "  uv run --no-sync poe emulator-all"
            echo "  uv run --no-sync poe bench"
            echo "  uv run --no-sync poe bench-shrincs"
            echo "  uv run --no-sync poe simulator-amigo"
            echo ""
            echo "NOTE (NixOS/Omarchy): ensure your user is in [ \"dialout\" \"docker\" ]."
          '';
        };
      }
    );
}
