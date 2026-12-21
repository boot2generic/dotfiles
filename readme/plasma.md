# KDE Plasma 6 (Wayland) Desktop

Parent: [README.md](../README.md)

This page documents the KDE Plasma 6 Wayland stack, named profiles, `CyberpunkCyan` and `cyberpunk-glass` themes, global shortcuts, lockscreen wallpaper sync, the native security panel widget, and desktop sticky notes.
For NVIDIA Wayland kernel settings, Steam CEF fixes, and multi-monitor `kscreen-baseline.py` management, see [plasma-nvidia-and-displays.md](plasma-nvidia-and-displays.md).

## When to Select Plasma vs. i3

| Use Plasma 6 Wayland | Use i3 X11 |
|---|---|
| Physical desktop with discrete NVIDIA GPU | Minimal RAM/CPU footprint or VM without strong KMS |
| Multi-monitor mixed refresh rates (240 Hz + 144 Hz + 60 Hz) | Full keyboard-driven tiling and Polybar scripting |
| Native VRR/Adaptive Sync, HDR, and fractional scaling | Lightweight laptop or X11-only workflow |

Both stacks share Alacritty, `zsh`, Oh My Zsh, Starship, `tmux`, Neovim, and the `~/.config/conky/*.py` monitoring helpers.

### Plasma Package Stack (`DESKTOP_PLASMA_PACKAGES`)

| Layer | Plasma Packages | Replaces (i3 Path) |
|---|---|---|
| Core desktop & WM | `plasma-desktop`, `plasma-workspace`, `kwin-wayland`, `kwin-x11`, `kwin-style-breeze` | i3, Polybar, Picom, Rofi |
| Display manager & Wayland | `sddm`, `sddm-theme-breeze`, `xwayland`, `qt6-wayland` | LightDM, X11 stack |
| Audio & tray | `pipewire`, `pipewire-pulse`, `wireplumber`, `pavucontrol-qt`, `plasma-nm`, `plasma-pa`, `upower` | PulseAudio, `nm-applet` |
| Utilities & lockscreen | `wl-clipboard`, `kde-spectacle`, `konsole`, `dolphin`, `kwallet6`, `polkit-kde-agent-1`, `kde-config-screenlocker`, `plasma-systemmonitor` | `xclip`, `scrot`, Thunar, `i3lock` |

## Profiles and Switching Desktops

| Profile | Equivalent Flags | Desktop / Monitoring Surface |
|---|---|---|
| `nvidia` | `--desktop=plasma --nvidia` | Plasma 6 Wayland + NVIDIA stack + `org.dotfiles.securitypanel` + `sectop` |
| `intel-amd` | `--desktop=plasma` | Plasma 6 Wayland + Intel/AMD drivers + `org.dotfiles.securitypanel` + `sectop` |
| `vm` / `i3` | `--desktop=i3 --no-gpu` | i3 X11 + Conky HUD + Polybar security pill + `sectop` scratchpad |
| `dev-server` / `headless` | `--desktop=headless` (`--no-nix` on `headless`) | Zero GUI + CLI security apps + `sectop` TUI |
| `minimal` | Terminal stack only | Shell + `sectop` TUI only |

Switch between installed desktop stacks on the same host:

```bash
./local_setup.sh setup --plasma --bypass
# Switch back to i3:
./local_setup.sh setup --i3 --bypass && sudo systemctl disable sddm && sudo systemctl enable lightdm
```

> **Note:** On Plasma profiles, `deploy` retires Conky's autostart entry, KWin pin (`conky-desktop-pin`), and running process so Conky never overlaps the native widget, while retaining `conky-all` and `~/.config/conky/*.py` as the shared data layer.

## Themes, Window Decorations, and Panel

- **Color scheme (`CyberpunkCyan`)**: Applied via `plasma-apply-colorscheme CyberpunkCyan` (`#0d0d1a` background, `#e2e2ff` foreground, `#00e5ff` accent, `#00ff41` positive, `#ffcc00` neutral, `#ff0055` negative, `#ff00cc` secondary). Inherited by KWin, KRunner, KNotifications, GTK apps (`plasma-integration`), Konsole, and `kscreenlocker`.
- **Plasma desktop theme (`cyberpunk-glass`)**: Deployed from `config/plasma/desktoptheme/cyberpunk-glass` to provide a Breeze-dark frosted-glass translucent panel.
- **Window decorations**: `config/plasma/kdeglobals` (`[WM] activeBackground=13,13,26`, `activeBlend=0,229,255`) and `config/plasma/breezerc` (`BorderSize=Normal`, `DrawBackgroundGradient=false`) blend the title bar into Alacritty with a 2 px cyan focus border.
- **Panel**: `~/.config/plasma/apply-theme.sh` configures a 28 px autohide panel via `qdbus6 org.kde.plasmashell /PlasmaShell evaluateScript` and adds a top-level `org.kde.plasma.battery` widget. Override at runtime with `PANEL_HEIGHT=24 PANEL_HIDING=none ./config/plasma/apply-theme.sh` (`autohide`, `none`, `dodgewindows`, `windowsbelow`).

## Global Shortcuts (`kga_push.py` and `cheatsheet.sh`)

`config/plasma/kglobalshortcutsrc` configures four virtual desktops (`[Desktops] Number=4 Rows=1` in `kwinrc`) and i3-style shortcuts (`Meta+Return`, `Meta+1..4`, `Meta+Shift+1..4`, `Meta+period`/`Meta+comma`, `Meta+Tab`/`Meta+W`, `Meta+Q`, `Meta+Shift+N`, `Meta+/`).

- **Conflict clearing**: Explicitly sets `none,none` on three colliding defaults: `[plasmashell] activate task manager entry 1..4`, `[plasmashell] manage activities`, and `[services][org.kde.plasma.emojier.desktop] _launch`.
- **Live D-Bus push (`kga_push.py`)**: Because `kglobalaccel` runs inside `kwin_wayland` on Plasma 6, `apply-theme.sh` runs `config/plasma/kga_push.py` over a single `python3-dbus` session connection using `org.kde.KGlobalAccel.setShortcut` with flag `4` (`NoAutoloading`) so shortcuts apply immediately without killing windows (falls back to `dbus-send` if `python3-dbus` is absent).
- **Live cheatsheet (`Meta+/`)**: Runs `config/plasma/cheatsheet.sh`, which parses `~/.config/kglobalshortcutsrc` dynamically and renders via `kdialog`, `zenity`, `yad`, or stdout.
- **No KWin tiling scripts**: Polonium and Bismuth are intentionally omitted (not packaged in Debian Trixie; Meta keybindings conflict with `Meta+1..4` and `Meta+Q`).

## Lockscreen Wallpaper Sync (`sync-lockscreen-wallpaper.py`)

`apply-theme.sh` applies the default wallpaper once and writes `~/.local/state/dotfiles/wallpaper-managed` so future deploys preserve your custom wallpaper.
`~/.config/plasma/sync-lockscreen-wallpaper.py` runs at deploy, at login, and automatically whenever `~/.config/plasma-org.kde.plasma.desktop-appletsrc` changes (via `dotfiles-wallpaper-sync.path`) to mirror your desktop image or slideshow (`org.kde.image`, `org.kde.slideshow`) into `~/.config/kscreenlockerrc`.
Opt out permanently with `touch ~/.config/dotfiles-local/keep-lockscreen-wallpaper`.

## Security Panel Widget (`org.dotfiles.securitypanel`)

The top-right desktop widget replaces Conky with a native Plasma 6 applet fed by the systemd user service `dotfiles-security-panel.service`.

- **Pipeline**: `dotfiles-auto-baseline.service` -> `~/.config/conky/*.py` helpers + sub-second `inotify`/`udevadm` wakeups -> `poller.py` -> atomic mode-`0600` `$XDG_RUNTIME_DIR/dotfiles/security-panel.json` -> `org.dotfiles.securitypanel`.
- **Features**: Exception-First `HEALTH` bar (collapses OK checks, hoists WARN/BAD), self-hiding 90 s `RECENT ALERTS` latch, clickable forensic drawers with process ancestry and 1-click `[copy]` remediation commands, inline Unicode sparklines (`SYSTEM`, `GPU`, `DISK`, `NETWORK`), `CAPTURE` (mic/cam/screencast), `CLIPBOARD`, `INBOUND DEFENSE`, `LISTENING PORTS`, and `CONNECTIONS` (`workstation` app drawers with `expand apps (N)` toggle or `server` raw mode).
- **Diagnostics and uninstall**: Run `./local_setup.sh widget-diag` to verify widget health (see [troubleshooting.md](troubleshooting.md)). To uninstall:

```bash
systemctl --user disable --now dotfiles-security-panel
kpackagetool6 -t Plasma/Applet -r org.dotfiles.securitypanel
```

## Desktop Sticky Notes (`org.dotfiles.cybernotes` and `notes-ctl.sh`)

`org.dotfiles.cybernotes` is a CyberpunkCyan plain-Markdown sticky-note widget with live two-way `KDirWatch` sync backed by `~/.local/share/plasma_notes` (mode `0700`, files `0600`) and symlinked at `~/.local/share/dotfiles/notes`.
Press `Meta+Shift+N` on Plasma (or `Mod+Shift+n` on i3) to toggle the floating window, or manage notes from any terminal or SSH session:

```bash
notes                  # open quicknotes.md in $EDITOR
notes todo             # open todo.md (`notes scratch` for scratch.md)
notes add "Check pins" # append `- [ ] Check pins` to quicknotes.md
notes list             # list all notes with line and open-task counts
notes show [tab]       # print note contents (`notes --gui` toggles window)
```
