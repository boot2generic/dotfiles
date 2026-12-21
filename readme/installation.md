# Installation and Provisioning

Parent: [README.md](../README.md)

This guide covers all four installation paths, the six setup stages, named machine profiles, offline bundles, host overrides, and update workflows.

## Choose an Installation Path

| Scenario | Path | Command |
|---|---|---|
| Local physical desktop (KDE Plasma 6 Wayland) | Path A | `./local_setup.sh setup --profile=nvidia` or `--profile=intel-amd` |
| Local X11 desktop or VM (i3 + Conky + Polybar) | Path A | `./local_setup.sh setup --profile=vm` (or `--desktop=i3`) |
| Local headless server or developer server | Path A | `./local_setup.sh setup --profile=headless` or `--profile=dev-server` |
| Local shell-only or air-gapped machine | Path D | `./scripts/install-shell.sh [--offline]` |
| Remote desktop VM over SSH (unattended pexpect) | Path B | `python3 vm_automation.py setup --bypass` |
| Remote shell-only server over SSH (Debian/RHEL) | Path C | `./scripts/provision-server.sh user@host` |

## Path A: Local Provisioning (`local_setup.sh`)

`./local_setup.sh setup` executes six idempotent stages in order: **1. `install` -> 2. `deploy` -> 3. `apps` -> 4. `terminal` -> 5. `validate` -> 6. `security`**.
Run any stage standalone (`./local_setup.sh deploy`, `terminal`, `validate`, `baseline`, `harden`, `unharden`) to resume or re-apply.

### Named Profiles

Interactive `setup` presents a numbered profile menu with a hardware-detected default. Pass `--profile=NAME` for unattended runs (mutually exclusive with `--desktop`, `--nvidia`, `--i3`, `--plasma`).

| Profile | Equivalent Flags | Result |
|---|---|---|
| `nvidia` | `--desktop=plasma --nvidia` | Plasma 6 Wayland, NVIDIA stack, all apps, security panel widget, `sectop` |
| `intel-amd` | `--desktop=plasma` | Plasma 6 Wayland, auto-detected Intel/AMD GPU, all apps, widget, `sectop` |
| `vm` / `i3` | `--desktop=i3 --no-gpu` | X11 i3 desktop, Conky HUD, Polybar security pill, `sectop` scratchpad |
| `dev-server` | `--desktop=headless` + Nix | Zero GUI, dev toolchain, Nix, CLI security apps, `sectop`, full hardening |
| `headless` | `--desktop=headless --no-nix` | Lean zero-GUI server, CLI security apps, `sectop`, full hardening |
| `minimal` | Terminal stack only | `zsh`, `tmux`, Neovim, Starship, `sectop` (no desktop or firewall changes) |

### Key Flags and Modes

| Flag | Effect |
|---|---|
| `--interactive` / `-i` | Default on a TTY. Explains each stage and asks `Y/n/q`. Requests `sudo` once at start. |
| `--bypass` / `--yes` / `-y` | Runs all stages with no stage prompts. Default when stdin is not a TTY. |
| `--cuda`, `--steam`, `--debian-nvidia` | Physical NVIDIA options: CUDA toolkit, `steam-installer`, or Debian stock 550 driver. |
| `--no-apps`, `--apps=tier1,tier4`, `--apps-dry-run` | Skip apps, filter stage 3 by tier, or dry-run the manifest pipeline. |
| `--ai-tools=all\|antigravity,claude-code,herdr\|none` | Install checksum-verified AI CLIs (`agy`, `claude`, `herdr`) into `~/.local/bin`; `--no-ai-tools` skips the prompt. Standalone: `./local_setup.sh ai-tools`. |
| `--telemetry-mode=workstation\|server\|auto` | Control connection profiling (`workstation` folds verified desktop apps; `server` shows raw sockets). |
| `--no-nix`, `--no-wifi-takeover`, `--no-drivers` | Opt out of Nix daemon, automatic NetworkManager Wi-Fi handover, or GPU driver install. |

## Path B: Remote Desktop VM (`vm_automation.py`)

`vm_automation.py` provisions a virgin Debian VM over SSH. It is an older X11-only mirror and lacks full physical-hardware parity with `local_setup.sh`.

> **Note:** Never commit credentials or pass passwords via `$VM_PASS` on shared hosts. Store the one-time bootstrap password in a mode-`0600` file and shred it after copying your SSH key.

```bash
export VM_HOST=<ip-or-hostname>
export VM_USER=<username>
install -d -m 0700 ~/.config/dotfiles
umask 077 && printf '%s\n' '<password>' > ~/.config/dotfiles/vm_pass
python3 vm_automation.py bootstrap
ssh-copy-id "${VM_USER}@${VM_HOST}"
shred -u ~/.config/dotfiles/vm_pass
python3 vm_automation.py setup --bypass
```

## Path C and Path D: Shell-Only and Air-Gapped Installs

Both `scripts/provision-server.sh` (remote SSH, requires passwordless `sudo`) and `scripts/install-shell.sh` (local) share `scripts/lib/install-common.sh` and support Debian/Ubuntu (`apt`) and RHEL/Rocky/Alma/Fedora (`dnf`).
They install `zsh`, `tmux`, Neovim, Starship, Oh My Zsh, `fzf`, `ripgrep`, `fd-find`, `bat`, `direnv`, `sbx`, and `sectop` with zero GUI packages.

```bash
# Path C (remote server over SSH)
./scripts/provision-server.sh user@host [--no-nvim] [--no-omz] [--dry-run]

# Path D (local online or offline)
./scripts/install-shell.sh [--offline] [--no-nvim] [--no-omz] [--dry-run]
```

### Build and Verify an Offline Bundle

1. On an online Debian/Ubuntu machine matching the target distro, major version, and CPU architecture, build the bundle:

```bash
BUNDLE_SIGNING_KEY=<keyid> ./scripts/build-bundle.sh
```

2. Copy the repository directory (including `bundle/`, ~150-250 MB) to the air-gapped target.
3. Run `./scripts/install-shell.sh --offline` on the target.

The offline installer verifies `bundle/manifest.sha256` and `bundle/manifest.sha256.asc` (when signed and `gpg` is present). Set `INSTALL_SKIP_BUNDLE_CHECK=1` only as an emergency bypass. Offline mode skips `lazy.nvim` network sync.

## Feature-Parity Matrix

| Capability | A. `local_setup.sh` | B. `vm_automation.py` | C. `provision-server.sh` | D. `install-shell.sh` |
|---|:-:|:-:|:-:|:-:|
| Target stack / location | Full GUI or headless / local | i3 X11 / remote SSH | Shell + `sectop` / remote SSH | Shell + `sectop` / local |
| Plasma 6 Wayland + SDDM + PipeWire | Yes | No | N/A | N/A |
| NVIDIA Wayland, open-DKMS, `--cuda`, `--steam` | Yes | Basic | N/A | N/A |
| Distros (`apt` / `dnf`) | `apt` only | `apt` only | `apt` + `dnf` | `apt` + `dnf` |
| Offline GPG-signed bundle (`--offline`) | No | No | No | Yes (`apt`) |
| 28-app manifest installer + Nix flakes | Yes | No | No | No |
| Full hardening (`eBPF`, `nftables`, USBGuard, Policy Seal) | Yes | Basic | N/A | N/A |
| `sbx` (`--hardened-malloc`) + `sectop` | Yes | No | Yes | Yes |
| Automated tests (`tests/run-tests.sh`) | Yes | N/A | N/A | N/A |

## Per-Host Overrides (`~/.config/dotfiles-local/`)

During `deploy`, files under `~/.config/dotfiles-local/<tool>/` are overlaid onto `~/.config/<tool>/` without `--delete`.
Use this directory for machine-specific tweaks such as monitor font sizes or local overrides.

```bash
./local_setup.sh --show-overrides             # show [add]/[override]/[same]/[extra]
DOTFILES_NO_LOCAL=1 ./local_setup.sh deploy   # clean repo deploy without local overlay
```

## First-Boot Hygiene and Updates

Perform these one-time tasks outside the automated script:
- Enable **LUKS full-disk encryption** during OS installation (and choose `btrfs` if you want snapshots).
- Configure personal VCS identity (`user.name`, `user.email`), SSH keys, and GPG keys out of band.
- Review and apply BIOS/EC updates via `sudo fwupdmgr refresh && sudo fwupdmgr get-updates && sudo fwupdmgr update`.
- Avoid logging into both Plasma and i3 under the same user in one boot; `kwallet`/`gnome-keyring` and `knotifications`/`dunst` conflict on D-Bus.

Update configs without reinstalling packages:

```bash
./local_setup.sh deploy && ./local_setup.sh terminal
```

Reload active sessions in place: i3 (`Mod+Shift+c` / `Mod+Shift+r`), Polybar (`~/.config/polybar/launch.sh`), `tmux` (`Ctrl-b R`), `zsh` (`reload`), Neovim (`:Lazy sync`).
