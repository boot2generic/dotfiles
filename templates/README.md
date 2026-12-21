# Nix Flake Starter Templates

Parent: [README.md](../README.md)

This directory contains four Nix flake templates that activate isolated, per-project development shells via `direnv`.
When you enter a project directory, `direnv` adds the declared toolchain to `PATH`; when you leave, the system `PATH` returns to normal.

## Available Templates

| Template | Toolchain | Typical Use |
|---|---|---|
| [python/](python/) | Python 3.12, `uv`, virtual environment tools | Scripts, web services, general Python |
| [python-cuda/](python-cuda/) | Python 3.11, PyTorch (CUDA), NumPy, `cudaPackages` | Machine learning, inference, training |
| [node/](node/) | Node.js 20, `pnpm`, TypeScript | TypeScript and JavaScript web projects |
| [rust/](rust/) | Rust stable (`rustc`, `cargo`, `rust-analyzer`, `clippy`) | Systems programming, CLI tools, games |

## Apply a Template to a Project

1. Copy the chosen template into your project root:

```bash
cp -r ~/dotfiles/templates/python/. /path/to/your-project/
cd /path/to/your-project
```

2. If the project is a tracked repository, mark `flake.nix` as intent-to-add so Nix can read it:

```bash
# Run your VCS intent-to-add command if flake.nix is untracked.
```

3. Authorize `direnv` once for the project directory:

```bash
direnv allow
```

4. Verify that the shell loads the Nix-managed binary:

```bash
which python
python -c 'import sys; print(sys.version)'
```

## Edit and Update Pinned Versions

1. Change package attributes inside `flake.nix` to pin a different runtime version:

```nix
# Example: Python 3.12 -> Python 3.13 (`uv` is top-level pkgs.uv)
packages = with pkgs; [ python313 uv ];
```

2. Update `flake.lock` to pull a newer `nixpkgs` revision and reload the shell:

```bash
cd /path/to/your-project
nix flake update
direnv reload
```

> **Note:** `nixpkgs.legacyPackages.${system}` is the standard Nix flake pattern for accessing package sets; it is not deprecated.

## Remove a Project Nix Shell

1. Revoke `direnv` authorization and delete the local lock and hook files:

```bash
direnv revoke
rm flake.lock .envrc
```

2. Reclaim unused `/nix/store` paths when needed:

```bash
nix-collect-garbage --delete-older-than 30d
```

## Scope Boundaries

- Use flakes for per-project version isolation, reproducible builds, and rapid collaborator onboarding without `pyenv`, `nvm`, or `rustup override`.
- Keep system drivers, services, fonts, and desktop applications (`firefox-esr`, `obs-studio`) on `apt`.
- Keep globally required utilities on `apt` unless Debian ships an outdated release (for example, `yt-dlp`).
- See [readme/nix.md](../readme/nix.md) for the full Nix architecture and daemon configuration.
