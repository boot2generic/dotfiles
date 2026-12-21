# Nix Package Manager

Parent: [README.md](../README.md)

This page documents the multi-user Nix installation alongside `apt`, per-project flake workflows with `direnv`, CUDA binary caching, and cleanup.

`./local_setup.sh setup` installs Nix in multi-user daemon mode. Run `./local_setup.sh setup --no-nix` to skip Nix installation.

## Role Split: apt vs. Nix

| Scope | Package Manager |
|---|---|
| System packages, drivers, kernels, services | `apt` |
| Desktop GUI applications (`firefox-esr`, OBS, Discord) | `apt` or Flatpak |
| FHS-dependent prebuilt binaries (DaVinci Resolve, game launchers) | `apt`, or run via `nix-ld` / `steam-run` |
| Per-project reproducible development shells | Nix flakes + `direnv` |

## Common Nix Commands

| Goal | Command |
|---|---|
| Run a tool once without installing | `nix run nixpkgs#cowsay -- "hello"` |
| Open a temporary shell with tools | `nix shell nixpkgs#yt-dlp nixpkgs#ffmpeg-full` |
| Enter a project development shell | `nix develop` (automatic via `direnv` when `.envrc` contains `use flake`) |
| Install a user tool permanently | `nix profile install nixpkgs#yt-dlp` |
| List or remove profile tools | `nix profile list` / `nix profile remove <name>` |

## Flakes and direnv Workflow

Starter templates live in [templates/](../templates/):

| Template | Stack |
|---|---|
| `python/` | Python 3.12, `uv`, `ruff` |
| `python-cuda/` | Python 3.11, PyTorch (CUDA), `numpy`, `scipy`, `jupyter` |
| `node/` | Node.js 20, `pnpm`, TypeScript |
| `rust/` | Rust stable (`rustc`, `cargo`, `rust-analyzer`, `clippy`) |

To start a new project from a template:

1. Create the directory and copy the template files:
   ```bash
   mkdir my-experiment && cd my-experiment
   cp -r ~/dotfiles/templates/python-cuda/. .
   ```
2. Trust the `.envrc` file once and trigger `direnv`:
   ```bash
   direnv allow
   cd .
   ```
3. Verify the active interpreter and GPU access:
   ```bash
   which python
   python -c 'import torch; print(torch.cuda.is_available())'
   ```

After editing `flake.nix`, run `direnv reload`. Commit the generated `flake.lock` to pin all flake inputs.

## When to Use `nix profile install`

Use `nix profile install nixpkgs#<pkg>` only when a tool is absent from `apt` (such as `eza`) or when the `apt` package is too old (such as `yt-dlp`). Keep tools already provided by `apt` on `apt` to prevent `PATH` conflicts.

## Enable the CUDA Binary Cache

To avoid building CUDA from source when using `python-cuda`, add the community CUDA cache to `/etc/nix/nix.conf` once as root:

```bash
sudo tee -a /etc/nix/nix.conf > /dev/null <<'EOF'

# CUDA prebuilt-binary cache (keys verified at https://app.cachix.org/cache/cuda-maintainers)
extra-substituters = https://cuda-maintainers.cachix.org
extra-trusted-public-keys = cuda-maintainers.cachix.org-1:0dq3bujKpuEPMCX6U4WylrUDZ9JyUG0VpVZa7CNfq5E=
EOF

sudo systemctl restart nix-daemon
```

## Disk Garbage Collection

`/nix/store` retains older generations until pruned. Run garbage collection periodically (CUDA flakes can reclaim 20–50 GB):

```bash
# Remove unreferenced store paths older than 30 days
nix-collect-garbage --delete-older-than 30d

# Remove all unreferenced store paths immediately
nix-collect-garbage -d
```

## Uninstall Nix

To remove a multi-user Nix installation on Debian:

```bash
sudo systemctl stop nix-daemon.socket nix-daemon.service
sudo systemctl disable nix-daemon.socket nix-daemon.service
sudo rm -rf /etc/nix /nix /var/root/.nix-* /var/root/.cache/nix
sudo userdel -r nixbld1 ... nixbld32 2>/dev/null
sudo groupdel nixbld
sudo rm /etc/profile.d/nix.sh
rm -rf ~/.nix-* ~/.cache/nix ~/.config/nix
```

Remove the `nix-direnv` source line from `~/.config/direnv/direnvrc` after uninstalling if you no longer use Nix. Existing project `flake.nix` files remain readable as documentation.
