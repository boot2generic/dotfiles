# System Integration and Hardware

Parent: [README.md](../README.md)

This hub indexes hardware detection, GPU drivers, power management, networking, audio, desktop utilities, system hooks, and troubleshooting guides.

## System Documentation

| Page | Scope |
|---|---|
| [system-hardware-and-drivers.md](system-hardware-and-drivers.md) | Hardware/VM detection (`detect-hw.sh`), NVIDIA/AMD/Intel drivers, CPU microcode, desktop vs laptop power (`configure-power.sh`, TLP, dock/suspend hooks), LVFS firmware (`fwupd`) |
| [system-network-and-audio.md](system-network-and-audio.md) | NetworkManager Wi-Fi takeover (`take-over-wifi.sh`, `diagnose-wifi.sh`), PipeWire/PulseAudio, media/brightness keys, clipboard auto-clear (`CopyQ`, `clipboard-autoclear.sh`), display layout, screenshots |
| [troubleshooting.md](troubleshooting.md) | Symptom, cause, and fix tables for Plasma/NVIDIA, `widget-diag`, Wi-Fi, audio, Neovim/tmux/fonts, offline bundles, and `unharden` recovery |

## Deployed System Hooks (`config/system/`)

During `./local_setup.sh deploy` (and `harden`), root-owned drop-ins are installed only when host conditions match.

| Source (`config/system/...`) | Target Path | Gate Condition | Purpose |
|---|---|---|---|
| `usr/lib/systemd/system-sleep/cyberpunk-suspend.sh` | Same path under `/` | Laptop chassis (`8, 9, 10, 14`) | Snapshots displays pre-suspend; restarts `plasma-kscreen.service` on resume if outputs vanish |
| `usr/local/bin/cyberpunk-dock-handler.sh` + `etc/udev/rules.d/95-cyberpunk-dock.rules` | Same paths under `/` | Laptop chassis (`8, 9, 10, 14`) | Auto-learns and restores Lenovo TB4 dock monitor layouts via `systemd-run --no-block --collect` |
| `etc/environment.d/95-nvidia-wayland.conf` | Same path under `/` | `GPU_VENDOR=nvidia` | Exports `WLR_NO_HARDWARE_CURSORS=1` and `MOZ_ENABLE_WAYLAND=1` for graphical sessions |
| `etc/systemd/sleep.conf.d/90-dotfiles-desktop-nosleep.conf` + `etc/systemd/logind.conf.d/90-dotfiles-desktop-power.conf` | Same paths under `/` | Desktop (non-laptop, non-chroot) | Disables desktop suspend/hibernation and hardware sleep keys (opt out via `allow-desktop-sleep`) |
| `etc/systemd/resolved.conf.d/cyberpunk-dot.conf` + `etc/NetworkManager/conf.d/cyberpunk-dns.conf` | Same paths under `/` | `harden` / `baseline` | Configures opportunistic DNS-over-TLS (`1.1.1.1`, `1.0.0.1`, `9.9.9.9`) via `systemd-resolved` |
| `etc/apt/apt.conf.d/50unattended-upgrades` + `etc/audit/rules.d/dotfiles.rules` | Same paths under `/` | `harden` / `baseline` | Limits auto-upgrades to `Debian-Security` CVEs; audits `identity`, `sudoers`, `modules`, and `mount` |

## Desktop Integration Utilities

- **File manager (i3)**: `Mod+e` opens Thunar (`Ctrl+T` for tabs, `gio trash <file>` for CLI trash). Plasma uses Dolphin.
- **LightDM greeter (i3)**: Rendered from `config/lightdm/lightdm-gtk-greeter.conf.in` by substituting `@HOME@` with `$HOME` at deploy time and writing `/etc/lightdm/lightdm-gtk-greeter.conf`. Edit the template and run `./local_setup.sh deploy` rather than hardcoding paths.
- **Apps prerequisites in `BASE_PACKAGES`**: Stage 1 installs `jq` (required by every install-method adapter in stage 3) and `python3-tomlkit` (required for comment-preserving `apps.toml` updates in `freeze`, `unfreeze`, and `refresh-pins.sh`).
- **Hardening extras**: `./local_setup.sh harden` configures three system services (all reversed by `./local_setup.sh unharden`; see [security-hardening.md](security-hardening.md)):
  - **Security-only `unattended-upgrades`**: Allowlists only `Debian-Security` origins in `/etc/apt/apt.conf.d/50unattended-upgrades` plus `/etc/apt/apt.conf.d/20auto-upgrades`. Check logs with `journalctl -u unattended-upgrades.service -n 100 --no-pager`.
  - **`auditd` rules (`/etc/audit/rules.d/dotfiles.rules`)**: Logs writes to identity files (`identity`), sudoers (`sudoers`), kernel module syscalls (`modules`), and mount syscalls (`mount`), with optional `privesc` commented out. Query with `sudo ausearch -k identity|sudoers|modules|mount --start today` or list rules with `sudo auditctl -l`.
  - **DNS-over-TLS (`systemd-resolved`)**: Drops `cyberpunk-dot.conf` (`DNSOverTLS=opportunistic`, `DNSSEC=allow-downgrade`, Cloudflare + Quad9 with Google fallback; per-host override in `~/.config/dotfiles-local/etc/systemd/resolved.conf.d/cyberpunk-dot.conf`) and symlinks `/etc/resolv.conf` to `/run/systemd/resolve/stub-resolv.conf`. Verify with `resolvectl status` (`+DNSOverTLS` active vs `-DNSOverTLS` downgraded).

## CLI Drift and Health Monitoring

Two cron-friendly tools mirror the live desktop security overlay for SSH and scheduled checks:

| Tool | Flags | Exit Codes | Scope |
|---|---|---|---|
| `./scripts/audit.sh` | `--json`, `--refresh-baseline <name>` | `0` OK/WARN, `1` BAD, `2` usage | Diffs `ports`, `modules`, `critical-files`, `suid` against `~/.config/conky/baseline-*.txt` plus live `pins` |
| `./scripts/dotfiles-doctor.sh` | `--brief`, `--no-color` | `0` OK, `1` WARN, `2` BAD | Full report: `DRIFT`, `SUPPLY CHAIN`, `SYSTEM`, `NETWORK`, and `DEPLOY` sync state |

```cron
# Daily drift log and weekly brief doctor report
0 7 * * *  $HOME/dotfiles/scripts/audit.sh --json >>/var/log/dotfiles-audit.log 2>&1
0 8 * * 1  $HOME/dotfiles/scripts/dotfiles-doctor.sh --brief --no-color
```
