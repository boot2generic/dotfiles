# Network, Wi-Fi, Audio, Clipboard, and Screenshots

Parent: [system.md](system.md)

This page covers NetworkManager Wi-Fi handover, PipeWire and PulseAudio controls, brightness, clipboard auto-clear, X11 display layout, VPN quick commands, and screenshots.

## NetworkManager and Wi-Fi Interfaces

| Tool | Launch | Typical Use |
|---|---|---|
| `plasma-nm` / `nm-applet` | System tray icon | Quick SSID selection and status |
| `nm-connection-editor` | `Mod+Shift+w` (i3) or click Polybar `wlan` | Edit credentials, certificates, VPN profiles |
| `nmtui` | `Mod+n` (i3) or right-click Polybar `wlan` | Terminal recovery or SSH configuration |
| `nmcli` / `iw` / `rfkill` | Any shell (`XF86WLAN` toggles Wi-Fi) | Scripting, low-level diagnostics, radio kill switch |

```bash
nmcli device status                                  # interface states
nmcli device wifi list                               # scan nearby SSIDs
nmcli device wifi connect "SSID" password "secret"   # connect to network
iw dev wlan0 link                                    # signal strength and bitrate
rfkill toggle wifi                                   # software radio toggle
```

### NetworkManager Wi-Fi Takeover (`unmanaged` / `unavailable`)

If `nmcli device status` reports `unmanaged` or `unavailable`, another backend (`ifupdown`, `iwd`, standalone `wpa_supplicant`, or `systemd-networkd`) owns the Wi-Fi card.

> **Warning:** Do not switch a remote Wi-Fi interface to `managed=true` without importing credentials first; changing backends drops the active link immediately.

On physical hosts, `./local_setup.sh setup` runs `auto_wifi_takeover` after stage 5 (`validate`) whenever credentials exist in `/etc/network/interfaces` (skip with `--no-wifi-takeover`). Run the guarded script manually any time:

```bash
~/dotfiles/scripts/take-over-wifi.sh          # interactive handover or persistence repair
~/dotfiles/scripts/take-over-wifi.sh --yes    # non-interactive mode
~/dotfiles/scripts/take-over-wifi.sh --revert # restore backup and prior backend
~/dotfiles/scripts/diagnose-wifi.sh           # read-only, PSK-redacted diagnostic dump
```

`take-over-wifi.sh` completes both halves of the migration:
1. **Runtime**: Pre-imports SSID and PSK from `/etc/network/interfaces` (via `sudo`, because root-owned mode `0600` files hide stanzas from unprivileged `grep`) as an autoconnect NetworkManager profile, stops conflicting backends, restarts NetworkManager, and waits up to 15 s for reconnect.
2. **Persistent**: Comments out Wi-Fi blocks in `/etc/network/interfaces` and `/etc/network/interfaces.d/*` (with timestamped `.bak.<TS>` backups), writes `/etc/NetworkManager/conf.d/10-globally-managed-devices.conf` (`[ifupdown] managed=true`), and disables standalone boot units.

> **Note:** `wpa_supplicant.service` showing `active` while `disabled` is normal; NetworkManager activates it on demand over D-Bus. If NM already owns the card, re-running `take-over-wifi.sh` repairs only the persistent files without dropping your active link.

If the automated script does not match your backend, hand over the interface manually from a wired or local console:

```bash
sudo systemctl disable --now iwd                     # or comment out wifi stanza in /etc/network/interfaces
sudo install -d -m 0755 /etc/NetworkManager/conf.d
printf '[ifupdown]\nmanaged=true\n' | sudo tee /etc/NetworkManager/conf.d/10-globally-managed-devices.conf >/dev/null
sudo systemctl restart NetworkManager
nmcli device wifi connect "YOUR_SSID" password "YOUR_PASSWORD"
```

## Audio (PipeWire / PulseAudio) and Media Controls

Plasma installs **PipeWire** (`pipewire`, `pipewire-pulse`, `wireplumber`, `pavucontrol-qt`). i3 installs **PulseAudio** (`pulseaudio`, `pavucontrol`). Both expose `pactl` and `playerctl` (MPRIS).

| Helper / Command | Purpose |
|---|---|
| `~/.config/i3/scripts/volume.sh {up\|down\|mute\|mute-mic\|get}` | Adjust volume via `pactl` and emit a Dunst notification |
| `~/.config/i3/scripts/media.sh {playpause\|play\|pause\|next\|prev\|stop}` | Control active MPRIS player via `playerctl` |
| `pactl list short sinks` / `pactl set-sink-volume @DEFAULT_SINK@ +5%` | Inspect audio outputs and adjust sink volume |
| `playerctl --list-all` / `playerctl metadata --format '{{ artist }} - {{ title }}'` | List active players or print track metadata |

## Screen Brightness (`brightnessctl`)

`XF86MonBrightnessUp` and `XF86MonBrightnessDown` step backlight brightness by 5% on laptops.

```bash
brightnessctl                # show current brightness
brightnessctl set 50%        # set absolute level
brightnessctl set +10%       # increase by 10% (`10%-` to decrease)
```

## Clipboard and Auto-Clear (`CopyQ`, `clipboard-autoclear.sh`)

- **X11 (i3)**: Uses `xclip` for `PRIMARY` (middle-click) and `CLIPBOARD` (`Ctrl+C`/`Ctrl+V`). `tmux` copy mode (`y`), `zsh` (`fcp`), and Neovim (`"+y`, `"+p`) all target `CLIPBOARD`.
- **Wayland (Plasma)**: Uses `wl-clipboard` (`wl-copy` / `wl-paste`) plus `CopyQ`. `local_setup.sh` disables Klipper scrollback (`KeepClipboardContents=false`, `MaxClipItems=1`) so Klipper and CopyQ do not fight over selection ownership.
- **Clipboard auto-clear**: `~/.config/plasma/clipboard-autoclear.sh` (autostarted via `~/.config/autostart/clipboard-autoclear.desktop` with `OnlyShowIn=KDE`) overwrites the Wayland clipboard with an empty offer after `CLIPBOARD_CLEAR_TIMEOUT` seconds (default: `30`). Overwriting avoids KWin/Klipper restoring the previous entry on selection release. Tune the timeout in `~/.config/environment.d/clipboard-autoclear.conf`.

## X11 Display Layout, VPN, and Screenshots

- **X11 displays**: Run `arandr` (GUI) or `xrandr --output HDMI-1 --auto --right-of eDP-1`, then relaunch Polybar via `~/.config/polybar/launch.sh`. (For Plasma Wayland displays, see [plasma-nvidia-and-displays.md](plasma-nvidia-and-displays.md).)
- **VPN quick reference**: Run `mullvad status`, `mullvad connect`, `mullvad disconnect`, or `sudo wg-quick up <name>` (`/etc/wireguard/<name>.conf`). See [vpn.md](vpn.md) for full kill-switch and split-tunnel configuration.
- **Screenshots**: Plasma uses `kde-spectacle`. i3 uses `scrot` (`Print` full screen, `Mod+Print` region saved to `~/Pictures/screenshot-<ts>.png`; CLI: `scrot -s`, `scrot -u`, `scrot -d 5`, or `scrot -e 'xclip -selection clipboard -t image/png -i $f'`).
