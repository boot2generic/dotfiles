# Cyberpunk Neon Dotfiles

This repository configures a self-contained desktop and server environment for **Debian 12 / 13 / newer**.
It provides KDE Plasma 6 (Wayland), i3 (X11), and headless server profiles with a shared terminal stack, a 28-app manifest installer, and defense-in-depth security controls.

## Quick Start

> **Warning:** Do not run `local_setup.sh` as `root`. The script invokes `sudo` when elevated privileges are required.

1. Clone this repository to `~/dotfiles` and enter the directory.
2. Run the six-stage setup pipeline (`install -> deploy -> apps -> terminal -> validate -> security`):

```bash
./local_setup.sh setup                # interactive mode (prompts before each stage)
./local_setup.sh setup --bypass       # unattended mode (one sudo prompt)
./local_setup.sh setup --profile=nvidia
```

3. Log out and log in to start the configured desktop session.

## Component Stack

| Layer | Plasma 6 (Wayland) | i3 (X11) | Headless / Server |
|---|---|---|---|
| Window manager / compositor | KWin Wayland + SDDM | i3-gaps + picom + LightDM | None |
| Status bar / launcher | Plasma panel + KRunner | Polybar + Rofi + Dunst | None |
| Security monitoring | `org.dotfiles.securitypanel` + `sectop` | Conky HUD + Polybar pill + `sectop` | `sectop` TUI |
| Terminal & shell | Alacritty + `zsh` + Oh My Zsh + Starship | Same | `zsh` + Oh My Zsh + Starship |
| Multiplexer & editor | `tmux` + TPM + Neovim (`lazy.nvim`) | Same | Same |
| Application layer | 28 entries in `config/apps/apps.toml` | Same | CLI security subset |
| Hardening layer | UFW, `nftables`, `dotfiles-ebpf-guard`, AppArmor, USBGuard, `sbx`, `hardened_malloc`, DoT, `auditd`, Ed25519 Policy Seal | Same | Same |

## Documentation Index

### Installation and Reference

| Page | Scope |
|---|---|
| [readme/installation.md](readme/installation.md) | Four install paths, six setup stages, six named profiles, feature-parity matrix, offline bundles, overrides |
| [readme/cheatsheet.md](readme/cheatsheet.md) | Plasma, i3, media, `tmux`, Neovim, and `zsh` keybindings plus `local_setup.sh` and `scripts/*.sh` CLI reference |
| [readme/apps.md](readme/apps.md) | User guide for the 28-app manifest installer, tiers 1-4, profiles, pin modes, and host overrides |
| [config/apps/README.md](config/apps/README.md) | Developer schema v2 specification, four install methods, lockfiles, browser policies, and validator rules |
| [templates/README.md](templates/README.md) | Nix flake starter templates (`python`, `python-cuda`, `node`, `rust`) |

### Security and Monitoring

| Page | Scope |
|---|---|
| [readme/security.md](readme/security.md) | Threat model, security architecture overview, and posture checks |
| [readme/security-hardening.md](readme/security-hardening.md) | Narrow `sudo`, UFW, `nftables` egress guard, AppArmor, `sbx`, `hardened_malloc`, USBGuard, YubiKey, MOK |
| [readme/security-monitoring.md](readme/security-monitoring.md) | 40-check monitoring, `sectop`, telemetry modes (`workstation` vs `server`), `audit.sh`, `dotfiles-doctor.sh` |
| [readme/security-ebpf-and-threat-intel.md](readme/security-ebpf-and-threat-intel.md) | `dotfiles-ebpf-guard` (`ebpf-status`) and zero-leak local IP/CIDR threat-intelligence feeds (`threat-intel`) |
| [readme/security-policy-and-logs.md](readme/security-policy-and-logs.md) | Step-up PAM authorization (`policy-auth.sh`), Ed25519 Policy Seal, `chattr +i`, Tier-2 append-only logs |
| [readme/security-audit-and-supply-chain.md](readme/security-audit-and-supply-chain.md) | Seven-gate `security-audit`, GPG/SHA-256 supply-chain verification, and forensic scan |
| [readme/vpn.md](readme/vpn.md) | Mullvad VPN, WireGuard tunnels, kill switches, and split-tunnel exclusions |

### Desktop and System

| Page | Scope |
|---|---|
| [readme/plasma.md](readme/plasma.md) | KDE Plasma 6 Wayland profiles, `CyberpunkCyan` and `cyberpunk-glass` themes, shortcuts, widget, sticky notes |
| [readme/plasma-nvidia-and-displays.md](readme/plasma-nvidia-and-displays.md) | NVIDIA Wayland kernel stack, Steam CEF fix, `kscreen-baseline.py`, multi-monitor refresh, VRR, and HDR |
| [readme/system.md](readme/system.md) | System hub, `config/system/` deployed hooks, `BASE_PACKAGES`, drift monitoring |
| [readme/system-hardware-and-drivers.md](readme/system-hardware-and-drivers.md) | Hardware/VM detection (`detect-hw.sh`), GPU stacks, CPU microcode, desktop vs laptop power, LVFS firmware |
| [readme/system-network-and-audio.md](readme/system-network-and-audio.md) | NetworkManager Wi-Fi takeover, PipeWire/PulseAudio, brightness, CopyQ auto-clear, screenshots |
| [readme/troubleshooting.md](readme/troubleshooting.md) | Symptom, cause, and fix tables for Plasma/NVIDIA, `widget-diag`, Wi-Fi, audio, fonts, offline bundles, `unharden` |
| [readme/i3.md](readme/i3.md) | i3 window manager workspaces, layouts, and X11 bindings |
| [readme/polybar.md](readme/polybar.md) | Polybar modules, security pill, battery/Wi-Fi indicators, and relaunch |
| [readme/picom.md](readme/picom.md) | Picom compositor backends (`xrender` vs `glx`) |
| [readme/rofi.md](readme/rofi.md) | Rofi application launcher and window switcher |
| [readme/dunst.md](readme/dunst.md) | Dunst notification daemon styling and history |
| [readme/conky.md](readme/conky.md) | Conky X11 HUD and shared Python data helpers |
| [readme/wallpaper.md](readme/wallpaper.md) | Procedural cyberpunk wallpaper generator |
| [readme/lockscreen.md](readme/lockscreen.md) | `i3lock` neon overlay renderer |

### Shell, Editor, and Development Tools

| Page | Scope |
|---|---|
| [readme/zsh.md](readme/zsh.md) | `zsh`, Oh My Zsh, Starship prompt, aliases, and helper functions |
| [readme/alacritty.md](readme/alacritty.md) | Alacritty terminal emulator fonts, colors, and bindings |
| [readme/tmux.md](readme/tmux.md) | `tmux` panes, sessions, TPM plugins, and `tmux-resurrect` |
| [readme/nvim.md](readme/nvim.md) | Neovim `lazy.nvim` plugins, LSP, Telescope, and Tree-sitter |
| [readme/fzf.md](readme/fzf.md) | Fuzzy finder bindings and shell recipes |
| [readme/cli-tools.md](readme/cli-tools.md) | `bat`, `grc`, `ripgrep`, `fd`, `htop`, `btop`, `fastfetch`, `lm-sensors` |
| [readme/nix.md](readme/nix.md) | Nix package manager with apt-default, per-project `direnv` dev shells |

## Color Palette

All desktop and terminal tools share the Cyberpunk Neon color tokens.

| Role | Hex | Role | Hex |
|---|---|---|---|
| Background | `#0d0d1a` | Green (ok) | `#00ff41` |
| Surface | `#1a1a2e` | Yellow (warn) | `#ffcc00` |
| Foreground | `#e2e2ff` | Red (alert) | `#ff0055` |
| Cyan (accent) | `#00e5ff` | Purple | `#9900ff` |
| Magenta (secondary) | `#ff00cc` | | |

## Verification Commands

Run these read-only checks to verify code integrity, security posture, and desktop telemetry:

```bash
./tests/run-tests.sh                  # pytest + bats + 7-gate security audit
./local_setup.sh security-audit       # standalone 7-gate security regression audit
./local_setup.sh status               # posture dashboard (hardening, LUKS, pins, drift)
./local_setup.sh ebpf-status          # verify dotfiles-ebpf-guard status
./local_setup.sh hardened-malloc status
./local_setup.sh threat-intel status  # inspect local threat-intel feed index
./local_setup.sh telemetry-mode status
./local_setup.sh widget-diag          # diagnose Plasma security panel widget
```

## License

This project is licensed under **AGPL-3.0-or-later** (see [LICENSE](LICENSE)) with mandatory attribution and trademark terms in [NOTICE](NOTICE). `config/system/usr/local/lib/dotfiles/dotfiles-ebpf-guard.c` is licensed under **GPL-2.0-or-later** for Linux kernel eBPF compatibility.

For closed-source, proprietary, or commercial licensing without AGPL-3.0 obligations, contact `boot2generic` at [https://github.com/boot2generic](https://github.com/boot2generic).
