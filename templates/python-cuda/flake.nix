{
  description = "Python + PyTorch + CUDA dev shell for ML/LLM research.";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.05";

  outputs = { self, nixpkgs }: let
    system = "x86_64-linux";
    # Allow unfree for CUDA packages.  Do NOT set `cudaSupport = true`
    # globally here: without the cuda-maintainers binary cache that forces
    # multi-hour local CUDA source builds of scipy/matplotlib/etc., whereas
    # `torch-bin` / `torchvision-bin` already ship CUDA-enabled wheels.
    pkgs = import nixpkgs {
      inherit system;
      config = {
        allowUnfree = true;
      };
    };
  in {
    devShells.${system}.default = pkgs.mkShell {
      packages = with pkgs; [
        python311
        python311Packages.torch-bin
        python311Packages.torchvision-bin
        python311Packages.numpy
        python311Packages.scipy
        python311Packages.matplotlib
        python311Packages.jupyter
        python311Packages.ipython
        cudaPackages.cudatoolkit
        cudaPackages.cudnn
        uv
        ruff
      ];

      shellHook = ''
        export CUDA_HOME="${pkgs.cudaPackages.cudatoolkit}"
        # Expose ONLY the host NVIDIA driver libs (`libcuda.so*`,
        # `libnvidia-ml.so*`) via a narrow symlink directory instead of adding
        # `/usr/lib/x86_64-linux-gnu` to LD_LIBRARY_PATH (which breaks Nix's glibc).
        _nv_dir="$PWD/.direnv/nvidia-driver"
        mkdir -p "$_nv_dir"
        for _lib in /usr/lib/x86_64-linux-gnu/libcuda.so* \
                    /usr/lib/x86_64-linux-gnu/libnvidia-ml.so* \
                    /usr/lib/x86_64-linux-gnu/libnvidia-ptxjitcompiler.so*; do
          [ -e "$_lib" ] && ln -sf "$_lib" "$_nv_dir/$(basename "$_lib")"
        done
        export LD_LIBRARY_PATH="$_nv_dir:${pkgs.stdenv.cc.cc.lib}/lib''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
        unset _nv_dir _lib
        echo "Python $(python --version 2>&1 | cut -d' ' -f2) + CUDA ($CUDA_HOME)"
      '';
    };
  };
}
