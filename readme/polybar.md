# Polybar Status Bar

Parent: [README.md](../README.md)

This page documents Polybar modules, the `security` posture pill, mouse actions, multi-monitor behavior, customization, and troubleshooting. i3 starts Polybar at session launch through `launch.sh`.

- **Configuration:** `~/.config/polybar/config.ini`
- **Launcher:** `~/.config/polybar/launch.sh`
- **Reload:** Run `~/.config/polybar/launch.sh` or press `Mod+Shift+c` in i3.

## Bar Layout and Modules

```text
workspaces | window-title        date        security | cpu mem eth wlan | mullvad wireguard | vol bat tray
```

| Module | Function |
|---|---|
| `i3` | Workspace indicators (click to switch) |
| `xwindow` | Focused window title |
| `date` | Date and 24-hour clock (centered) |
| `security` | Live 37-check security posture pill (green `OK`, amber `WARN`, red `ALERT`), polled every 4 s via `~/.config/polybar/scripts/security-status.sh` |
| `cpu` / `memory` | CPU percentage and RAM usage |
| `eth` | Wired link throughput; hides automatically when no cable is connected |
| `wlan` | Wi-Fi signal ramp, SSID, and download speed; hides when no Wi-Fi interface exists |
| `mullvad` | Mullvad VPN state (3 s interval; see [vpn.md](vpn.md)) |
| `wireguard` | Active WireGuard tunnel and endpoint (5 s interval; see [vpn.md](vpn.md)) |
| `pulseaudio` | Volume level and mute state |
| `battery` | Charge level and charging icon; hides on desktops and VMs |
| `tray` | System tray icons (`nm-applet`, `mullvad-vpn`) |

Both VPN modules run helper scripts under `~/.config/polybar/scripts/`.

## Mouse Actions and `sectop` Scratchpad

| Module | Mouse Action | Result |
|---|---|---|
| `i3` | Left-click / scroll | Switch workspace |
| `security` | Left-click | Toggle floating `sectop` scratchpad (`~/.config/i3/scripts/toggle-sectop.sh`, same as `Mod+Shift+s`) |
| `security` | Right-click | Toggle Conky overlay (`security-status.sh --toggle-conky`) |
| `cpu` | Left-click | Open `top -o %CPU` in Alacritty |
| `wlan` | Left / Right / Middle | Open `nm-connection-editor` / open `nmtui` in Alacritty / toggle Wi-Fi via `rfkill` |
| `mullvad` | Left / Right | Toggle Mullvad VPN / open Mullvad menu |
| `wireguard` | Left | Open WireGuard menu |
| `pulseaudio` | Scroll / Click | Adjust volume / open `pavucontrol` |
| `battery` | Left / Right | Run `acpi -V` in Alacritty / run `sudo tlp-stat -b` |

## Multi-Monitor Support

`~/.config/polybar/launch.sh` enumerates connected outputs with `xrandr` and launches one `[bar/main]` instance per output by exporting `MONITOR=<name>`. After connecting or disconnecting a display, run `~/.config/polybar/launch.sh`.

## Add, Remove, or Adjust Modules

1. Open `~/.config/polybar/config.ini`.
2. Edit `modules-left`, `modules-center`, or `modules-right` under `[bar/main]`.
3. Define a matching `[module/<name>]` block for any new module.
4. Run `~/.config/polybar/launch.sh` to apply changes.

Example temperature module:

```ini
[module/temperature]
type             = internal/temperature
interval         = 2
thermal-zone     = 0
warn-temperature = 80
format           = <ramp> <label>
label            = %temperature-c%
```

If `battery` does not render on a laptop, list power supplies with `ls /sys/class/power_supply/` and update `battery` and `adapter` under `[module/battery]` (common ThinkPad names: `BAT0`/`BAT1` and `ADP1`/`AC`).

## Appearance and Fonts

- **Colors:** Edit `[colors]` at the top of `config.ini` to update all `${colors.<name>}` references.
- **Fonts:** Uses `JetBrainsMono Nerd Font` (10 pt) with `font-3` (`JetBrains Mono`) and `font-4` (`DejaVu Sans Mono`) fallbacks so text still renders if the Nerd Font is absent.
- **Geometry:** Set `height = 32` and `top = true` (or `false` for a bottom bar) in `[bar/main]`.

## Troubleshooting

| Symptom | Cause and Fix |
|---|---|
| Empty boxes instead of icons | Nerd Font missing; re-run the `terminal` install phase |
| Workspace module empty | i3 IPC socket unavailable; verify i3 is running |
| Volume module reports no sink | PulseAudio is stopped; run `pulseaudio --start` |
| `wlan` module hidden | No wireless device present (expected on VMs and desktops) |
| `eth` module hidden | No Ethernet cable connected (expected behavior) |
| `battery` module hidden | No `/sys/class/power_supply/BAT*` device (expected on desktops/VMs) |
| `battery` shows 0% or wrong value | Update `battery=` and `adapter=` from `/sys/class/power_supply/` |
| Bar overlaps fullscreen windows | Reserved by `default_border` gap settings in i3 |
| Multiple stacked bars on one monitor | Kill stale instances: `pkill polybar; ~/.config/polybar/launch.sh` |

## Further Reading

- [Polybar Wiki](https://github.com/polybar/polybar/wiki)
- `man polybar`
- [config/polybar/config.ini](../config/polybar/config.ini)
- [config/polybar/launch.sh](../config/polybar/launch.sh)
