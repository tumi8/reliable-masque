{
  description = "quiche";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs?ref=nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs = {
        nixpkgs.follows = "nixpkgs";
      };
    };
  };
  outputs = { self, nixpkgs, flake-utils, rust-overlay }: 
    flake-utils.lib.eachDefaultSystem
      (system:
        let
          overlays = [ (import rust-overlay) ];
          pkgs = import nixpkgs {
            inherit system overlays;
          };
	  pythonEnv = pkgs.python3.withPackages (python-pkgs: with python-pkgs; [
	    pyroute2
	    numpy
	    psutil
	  ]);
          nativeBuildInputs = with pkgs; [
            rust-bin.stable.latest.default
            rust-analyzer
            cmake
            llvmPackages.libstdcxxClang
            llvmPackages.libcxx
            llvmPackages.libclang
            rustPlatform.bindgenHook
            llvmPackages.bintools
            libpcap
            emacs
	    emacsPackages.rustic
	    emacsPackages.lsp-mode
	    emacsPackages.undo-tree
	    emacsPackages.company
	    helix
	    pythonEnv
	    bat
	    tcpdump
	    iperf
	    openvpn
	    wireguard-tools
	    iptables
	    tshark

	    #moeprlnc
	    gnum4
	    libtool
	    autoconf
	    autoconf-archive
	    automake
	    pkg-config
          ];
          buildInputs = with pkgs; [];
        in with pkgs;
          {
	  devShells.default = mkShell.override { stdenv = pkgs.clangStdenv; } {
              inherit buildInputs nativeBuildInputs;
	      LIBCLANG_PATH = "${llvmPackages.libclang.lib}/lib";
              BINDGEN_EXTRA_CLANG_ARGS = "-isystem ${llvmPackages.libclang.lib}/lib/clang/${lib.getVersion clang}/include";
            };
          }
      );
}
