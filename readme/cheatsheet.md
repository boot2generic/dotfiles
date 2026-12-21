# Keybindings and CLI Cheatsheet

Parent: [README.md](../README.md)

This page provides a compact reference for desktop keybindings, terminal shortcuts, `local_setup.sh` subcommands, and `scripts/*.sh` utilities.

## KDE Plasma 6 (Wayland) Shortcuts

Press `Meta+/` at any time to display the live shortcut popup generated from `~/.config/kglobalshortcutsrc`.

| Keys | Action |
|---|---|
| `Meta+Return` / `Ctrl+Alt+T` | Open Alacritty |
| `Meta+1`..`Meta+4` / `Ctrl+F1`..`F4` | Switch to virtual desktop 1-4 |
| `Meta+Shift+1`..`Meta+Shift+4` | Move focused window to desktop 1-4 |
| `Meta+period` / `Meta+comma` | Cycle desktop right / left (also `Meta+Ctrl+Left/Right`) |
| `Meta+Tab` / `Meta+W` | Open Overview (present windows) |
| `Meta+Q` / `Alt+F4` | Close focused window |
| `Meta+Shift+N` | Toggle floating Cyber Notes sticky-note window |
| `Meta+/` | Open live hotkey cheatsheet popup |

## i3 (X11) Shortcuts (`Mod` = Super)

| Keys | Action |
|---|---|
| `Mod+Return` / `Mod+d` / `Mod+Tab` | Open Alacritty / Rofi launcher / Rofi window switcher |
| `Mod+e` / `Mod+b` / `Mod+Shift+b` | Open Thunar / LibreWolf / Mullvad Browser |
| `Mod+h/j/k/l` / `Mod+Shift+h/j/k/l` | Focus window / move window |
| `Mod+1..0` / `Mod+Shift+1..0` | Switch workspace 1-10 / move window to workspace |
| `Mod+f` / `Mod+r` / `Mod+Shift+q` | Toggle fullscreen / resize mode (`Esc` exits) / kill window |
| `Mod` + left-drag / right-drag | Move / resize window (drag titlebar to swap tiled windows) |
| `Mod+Shift+s` / `Mod+Shift+n` | Toggle `sectop` scratchpad / Cyber Notes scratchpad |
| `Mod+Shift+x` or `Mod+Del` / `Mod+Shift+e` | Lock screen / quit i3 (with confirmation) |
| `Mod+Shift+w` / `Mod+n` / `XF86WLAN` | `nm-connection-editor` / `nmtui` / toggle Wi-Fi radio (`rfkill`) |
| `Print` / `Mod+Print` | Capture full screen / drag-select region (`scrot`) |

## Media and Brightness Keys

| Keys | Action |
|---|---|
| `XF86AudioRaiseVolume` / `Mod+F12` | Raise volume 5% |
| `XF86AudioLowerVolume` / `Mod+F11` | Lower volume 5% |
| `XF86AudioMute` / `Mod+m` | Toggle audio mute |
| `XF86AudioMicMute` | Toggle microphone mute |
| `XF86AudioPlay` / `Mod+F9` (also `XF86AudioPause`) | Toggle play/pause |
| `XF86AudioNext` / `Mod+F10` | Next track |
| `XF86AudioPrev` / `Mod+F8` | Previous track |
| `XF86AudioStop` | Stop playback |
| `XF86MonBrightnessUp` / `XF86MonBrightnessDown` | Adjust backlight in 5% steps (`brightnessctl`) |

## `tmux`, Neovim, and `zsh`

| Tool | Keys / Command | Action |
|---|---|---|
| `tmux` (`Ctrl-b`) | `\|` / `-` | Split horizontal / vertical |
| `tmux` | `Ctrl-h/j/k/l` / prefix `H/J/K/L` | Navigate panes (vim-aware) / resize pane |
| `tmux` | prefix `r` / `R` / `S` | Rename window+pane / reload `tmux.conf` / choose session |
| `tmux` | prefix `C-f` / `F` / `Shift-Left/Right` | Fuzzy-open file in `nvim` / `tmux-fzf` menu / switch window |
| Neovim (`Space`) | `<leader>ff` / `<leader>fg` / `<leader>fb` | Telescope find files / live grep / buffers |
| Neovim | `<leader>e` / `gd` / `K` / `<leader>ca` | File tree / go to definition / hover docs / code action |
| Neovim | `s` / `S` / `<leader>w` / `<leader>q` | Flash jump / Tree-sitter jump / save / quit |
| `zsh` | `ff [dir]` / `fcd [dir]` / `fcp [dir]` | `fzf` open in `nvim` / `cd` to dir / copy path to clipboard |
| `zsh` | `mkcd <dir>` / `reload` / `set-title TEXT` | Create+enter dir / source `~/.zshrc` / set sticky title (`Ctrl-X t`) |
| `zsh` | `Ctrl-r` / `Ctrl-t` / `Alt-c` / Double-`Esc` | History search / insert path / `cd` subdir / prepend `sudo` |

## `local_setup.sh` Security and Diagnostics CLI

| Command | Purpose |
|---|---|
| `./local_setup.sh status` | Read-only security dashboard (hardening, LUKS, pins, drift, alerts) |
| `./local_setup.sh security-audit` | Run the 7-gate security regression audit |
| `./tests/run-tests.sh` | Run full test suite (`pytest`, `bats`, and 7-gate audit) |
| `./local_setup.sh ebpf-status` | Check `dotfiles-ebpf-guard` service and anti-tamper state |
| `./local_setup.sh hardened-malloc [status\|install]` | Manage GrapheneOS `hardened_malloc` (`sbx --hardened-malloc -- <cmd>`) |
| `./local_setup.sh threat-intel [status\|update\|lookup\|deny\|allow]` | Manage local IP/CIDR threat-intelligence feeds and custom IOCs |
| `./local_setup.sh telemetry-mode [workstation\|server\|status]` | Switch between app-profiled verdicts and raw socket visibility |
| `./local_setup.sh widget-diag` | Diagnose `plasmashell`, poller service, and security panel widget state |
| `./local_setup.sh forensic-scan` | Run 12-vector rootkit and alert-triage forensic scan |
| `./local_setup.sh harden` / `unharden` / `baseline` | Apply, revert (PAM/key gated), or sweep security hardening baseline |
| `./local_setup.sh lan-allow <ip>` / `usb-allow <id>` | Allowlist trusted LAN peer or USBGuard device (policy-auth gated) |
| `./local_setup.sh yubikey-{enroll,enable,disable}` | Manage hardware FIDO2/U2F PAM `sudo` authentication |
| `./local_setup.sh policy-{key,verify,disable}` / `enroll-mok` | Manage Ed25519 Policy Seal or Secure Boot DKMS MOK key |
| `./local_setup.sh ai-tools` / `--show-overrides` | Install optional AI CLIs (`agy`, `claude`, `herdr`) / list local overrides |

## `scripts/*.sh` Utility Reference

| Script | Purpose |
|---|---|
| `scripts/apps-cli.sh` | Manage 28-app manifest (`validate`, `list`, `install`, `status`, `freeze`, `unfreeze`, `refresh`, `verify`, `remove`) |
| `scripts/verify-pins.sh` / `refresh-pins.sh` / `refresh-keys.sh` | Verify hashes/freshness (exit 0/1/2/3), refresh upstream pins, or rotate single-app GPG keys |
| `scripts/audit.sh` / `dotfiles-doctor.sh` | Cron-friendly drift diff (exit 0/1/2) and full workstation health report (`--brief`, `--no-color`) |
| `scripts/take-over-wifi.sh` / `diagnose-wifi.sh` | Hand Wi-Fi to NetworkManager (`--yes`, `--revert`) or dump PSK-redacted diagnostics |
| `scripts/provision-server.sh` / `install-shell.sh` / `build-bundle.sh` | Provision remote or local shell-only machines and build GPG-signed offline bundles |
| `scripts/sandbox-run.sh` (`sbx` / `sbx-offline`) | Run apps in a Bubblewrap credential/persistence sandbox (`--hardened-malloc`) |
| `scripts/notes-ctl.sh` (`notes` / `cybernotes`) | Edit plain-Markdown sticky notes (`notes [todo\|scratch\|add\|show\|list\|path\|--gui]`) |
| `scripts/policy-auth.sh`, `egress-lan-ctl.sh`, `usbguard-ctl.sh`, `yubikey-pam.sh`, `secureboot-mok.sh`, `vpn-exclude.sh` | Underlying security policy, egress firewall, USBGuard, YubiKey, MOK, and VPN split-tunnel CLIs |
