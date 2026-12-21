# Conky — i3 Desktop Monitor & Shared Telemetry

This guide documents the i3 X11 Conky HUD layout, display scaling, launch and reload commands, and the shared Python telemetry modules under `~/.config/conky/`.

Parent: [README.md](../README.md)

---

## Plasma Transition Note

On the **KDE Plasma** profile, the native `org.dotfiles.securitypanel` desktop widget replaces the Conky window in the top-right corner (see [plasma.md](plasma.md) and [security-monitoring.md](security-monitoring.md)).

The `~/.config/conky/` directory deploys on both Plasma and i3 profiles because its Python scripts act as the shared telemetry engine for Plasma, i3 Conky, and `sectop`. `conky-all` also remains installed so switching back to i3 requires no package changes. Everything in the window and layout sections below applies to the **i3 X11** profile.

---

## i3 Panel Layout & Window Behavior

[`~/.config/conky/conky.conf`](../config/conky/conky.conf) defines a single transparent floating panel anchored top-right (earlier `conky-listen.conf` content is merged into this file).

| Property | Default Setting | Purpose |
|---|---|---|
| Width & truncation | `460 px` width, 24-char process limit | Fits the `CONNECTIONS` table without clipping rates; places process name last. |
| Refresh interval | `update_interval = 5` | Reduces repaint frequency and compositor load. |
| Window type | `own_window_type = 'override'` | Keeps i3 from managing, tiling, or restacking Conky without `xdotool`/`wmctrl` daemons. |
| Picom anti-flicker | `fade-exclude`, `100` opacity rule, `wintypes.desktop` | Stops picom focus-triggered fade/opacity blits on XRender and Hyper-V backends. |

### Rendered Sections (Top to Bottom)

1. **SYSTEM** — hostname, kernel version, and uptime.
2. **CPU** — model, usage bar, frequency, and temperature.
3. **MEMORY** — RAM and swap usage bars.
4. **DISK** — `/` usage and disk I/O rates.
5. **NETWORK** — IP address, upload/download speeds, and sparkline graphs per interface.
6. **LISTENING PORTS** — `proto :port process` for every bound socket (`listenports.py`).
7. **CONNECTIONS** — direction, remote host, live bandwidth, and process (`netstat.py`).
8. **NEW PROCESSES** — PIDs started since the prior poll (`newprocs.py`).
9. **TOP PROCESSES** — top 5 processes by CPU and memory.

### Automatic & Manual Display Scaling

At load time, the Lua config scales fonts, widths, and gaps by `primary output width / 1920` via `xrandr`, clamped to `0.75–3.0`. Precedence order: `~/.config/conky/scale` -> `$CONKY_SCALE` -> `xrandr` auto-detect -> `1.0`.

```bash
# Persistent override (survives deploy rsync --delete via dotfiles-local overlay):
mkdir -p ~/.config/dotfiles-local/conky
echo 1.5 > ~/.config/dotfiles-local/conky/scale

# Temporary one-shot test:
CONKY_SCALE=1.5 ~/.config/conky/launch.sh
```

---

## Launch, Reload & Debugging

i3 starts Conky via `exec_always --no-startup-id ~/.config/conky/launch.sh`, which runs `pkill -u $UID -x conky` (with bounded wait and `SIGKILL` fallback) followed by `conky -c conky.conf -d`.

```bash
Mod+Shift+c                                # reload i3, picom, and Conky after config edits
~/.config/conky/launch.sh                  # restart Conky without reloading i3
pkill conky                                # stop Conky
conky -c ~/.config/conky/conky.conf        # run in foreground to view stderr errors
```

To disable autostart, comment out the `launch.sh` line in `~/.config/i3/config` and press `Mod+Shift+c`.

---

## Shared Python Telemetry Modules (`~/.config/conky/`)

Every security and telemetry surface reads from these shared modules (detailed in [security-monitoring.md](security-monitoring.md)):

| Module | Function |
|---|---|
| `health.py` | 41-check real-time security and system posture engine (hardening, Policy Seal, eBPF, LAN egress, USBGuard, drift, `auditd`). |
| `listenports.py` | Runs `sudo -n ss -nlp` (falls back to unprivileged `ss`) and flags non-packaged or `(deleted)` listeners. |
| `netstat.py` | Runs `sudo -n ss -nip` for live connections, per-socket bandwidth, app folding, beacons, VPN bypass, and LAN sweeps. |
| `newprocs.py` | Diffs `/proc` across polls to show newly started PIDs without requiring `sudo`. |
| `inbound_data.py` & `capture_data.py` | Aggregates UFW/SSH probes, ARP flips, and PipeWire/`/dev/video*` camera/mic capture activity. |
| `proc_forensics.py` & `threat_intel.py` | Verifies binary provenance/anti-masquerading and matches public IPs against the local 7-feed Threat-Intel index. |
| `seclog.py`, `integrity.py`, `auto_baseline.py`, `ebpf_client.py` | Manages Tier-1/Tier-2 event logs, canary sentinels, reboot auto-baselining, and eBPF event stream queries. |

---

## Customization & Useful Variables

Edit `conky.config` (`alignment`, `gap_x`, `gap_y`, `minimum_width`, `maximum_width`) and `conky.text` in `~/.config/conky/conky.conf`, then run `~/.config/conky/launch.sh`.

| Variable | Output | Variable | Output |
|---|---|---|---|
| `${time %H:%M}` | Current time | `${fs_used /} / ${fs_size /}` | Root disk usage |
| `${cpu}` / `${cpu cpu0}` | Total or per-core CPU % | `${downspeed wlan0}` / `${upspeed wlan0}` | Interface RX/TX speed |
| `${cpubar 4,100}` | 4x100 px CPU bar | `${addr eth0}` | Interface IP address |
| `${mem}` / `${memperc}` | RAM used / % | `${top name 1}` / `${top mem name 1}` | Top CPU / RAM process |
| `${swap}` / `${swapperc}` | Swap used / % | `${color #00e5ff}` / `${font JetBrains Mono:size=10}` | Hex color / font switch |

---

## Troubleshooting

| Symptom | Cause & Fix |
|---|---|
| Panel does not appear | Run `conky -c ~/.config/conky/conky.conf` in a terminal to read syntax or script errors. |
| Black opaque background | Start `picom`; `own_window_argb_visual = true` and `own_window_transparent = true` require a compositor. |
| Broken icons or glyphs | Reinstall JetBrainsMono Nerd Font (`./local_setup.sh setup` or `apps-cli.sh`). |
| Conky steals window focus | Verify `own_window_type = 'override'` (never `'normal'`) in `~/.config/conky/conky.conf`. |
