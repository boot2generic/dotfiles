# Live Security Monitoring & Telemetry

This guide covers the 41-check health engine, desktop and terminal monitoring surfaces, telemetry modes, binary provenance verification, network/capture monitors, and reboot auto-baselining.

Parent: [security.md](security.md)

---

## Monitoring Surfaces

Every desktop and server profile shares one telemetry layer under `~/.config/conky/` and the same state files. These surfaces provide fast visibility alongside `auditd` forensic logs.

| Surface | Profile | Access & Key Controls |
|---|---|---|
| `org.dotfiles.securitypanel` | KDE Plasma | Native top-right desktop widget (`ConnectionsSection.qml` expand/collapse toggle). Inspect state with `./local_setup.sh widget-diag`. |
| Conky HUD + Polybar pill | i3 X11 | Top-right Conky overlay, Polybar `security` pill, and `$mod+Shift+s` `sectop` scratchpad. See [conky.md](conky.md). |
| `sectop` (`secpanel`) | SSH / `tmux` / headless | Interactive `btop`-style TUI supporting `--once`, `--json`, `--mode=server`, `[v]` raw-socket toggle, and OSC 52 clipboard copy. |
| CLI audits | All | Run `./scripts/audit.sh` (`--refresh-baseline <name\|all>`) and `./scripts/dotfiles-doctor.sh`. See [system.md](system.md). |

---

## Telemetry Modes (`workstation` vs `server`)

`/etc/dotfiles/telemetry-mode` (fallback `~/.config/dotfiles/telemetry-mode`) controls socket folding. Switch modes with `./local_setup.sh telemetry-mode <workstation|server|status>` or `--telemetry-mode=`.

- **`workstation` mode** (default on `--plasma` / `--i3` with apps): Folds verified desktop app traffic (browsers, Discord, Signal, Telegram, Element, Slack, Thunderbird, `aerc`, Obsidian, VSCodium, Spotify) into `✓ [app ×N · M local]`. Parses `/proc/net/route`, `/proc/net/ipv6_route`, `/etc/resolv.conf`, and `/etc/dotfiles/trusted-lan.conf` to classify gateways, on-link LAN, Proxmox `:8006`, and `virbr*`. Suppresses ephemeral `UNCONN` UDP client ports (`32768..60999`) only for provenance-verified clean binaries.
- **`server` mode** (default on `--headless`, `--dev-server`, `--profile=minimal`, `--no-apps`, `install-shell.sh`, `provision-server.sh`): Shows 100% raw socket-by-socket output with zero app folding and zero UDP suppression. On hardened servers, `DOTFILES_TELEMETRY_MODE` and user files cannot downgrade visibility to `workstation`.

---

## Binary Provenance & Anti-Masquerading

`proc_forensics.py` (`verify_process_identity()`) and `netstat.py` validate every socket-owning and live `/proc` process before trusting or folding its traffic.

A binary passes provenance only if both conditions hold:
1. `/proc/<pid>/exe` resolves to a root-owned immutable binary with a non-user-writable ancestor chain under `/usr`, `/usr/share`, `/opt`, `/nix/store`, `/snap`, `/var/lib/flatpak`, an inode-verified read-only system Flatpak `/app/...` mount, or a device-bound root-owned `.AppImage` FUSE mount (including Type-2 `zstd` `/proc/self/fd/<N>`).
2. Runtime integrity is clean: `TracerPid == 0` and no unverified `LD_PRELOAD`, `LD_AUDIT`, `ELECTRON_RUN_AS_NODE`, `NODE_OPTIONS`, or `--inspect`.

Anomalous sockets never fold and break out at the top of `CONNECTIONS`:

| Tag | Trigger Condition |
|---|---|
| `[FAKE!]` | Desktop app name impersonated by another binary (for example, `zen<-python3.13`). |
| `[SPOOF!]` / `[SPOOF:KTHREAD!]` | `exec -a` or `prctl(PR_SET_NAME)` mismatch on a protected daemon or fake kernel thread (`[kworker/0:1]`). |
| `[MEMFD!]` | Unverified in-memory `/memfd:` payload execution. |
| `[HIJACK!]` | Runtime injection via `LD_PRELOAD`, `LD_AUDIT`, `ELECTRON_RUN_AS_NODE`, or `TracerPid != 0`. |
| `[UNVERIFIED!]` | Socket owned by a binary outside trusted root-owned paths. |
| `[CLEAR!:80]` / `[PORT!:4444]` | Cleartext or unexpected remote port on a profiled desktop app. |
| `[PIVOT!]` / `[SWEEP!]` / `[LAN?]` | Outbound RFC1918 lateral-movement port, sweep (`>=5` LAN hosts in 60 s), or off-subnet private IP. |
| `[TI:C2!]` / `[TI:DROP!]` | Match against local Threat-Intelligence index (see [security-ebpf-and-threat-intel.md](security-ebpf-and-threat-intel.md)). |
| `[BYP]` / `⚡` · `[N/24]` · `⏱` | Mullvad split-tunnel bypass, first-seen public `/24` (`/48`) in 14 days, or periodic C2 beacon. |

---

## 41-Check Health Engine (`health.py`)

`~/.config/conky/health.py` runs 41 checks in `CHECKS`. Drift baselines live in `~/.config/conky/baseline-{critical-files,suid,ports,modules,usb,user-persist,boot}.txt` with `0600` Golden Anchors (`anchor-<name>.txt`).

| Category | Checks & Panel Labels |
|---|---|
| Posture & Core Guards (8) | `hardening` (`/etc/dotfiles-hardened`), `policy seal` (Ed25519 `policy.sig`), `disk crypto` (LUKS), `LAN egress` (`dotfiles_egress`), `eBPF guard` (`dotfiles-ebpf-guard`), `allowlist log` (HMAC ledger), `app sandbox` (`bwrap`/AppArmor), `lockdown / SB` (kernel lockdown & MOK). |
| System & Services (6) | `failed services`, `filesystem` (RO/full), `PSI memory`, `OOM kills`, `high CPU`, `kernel taint`. |
| Logs, Auth & Sentinels (4) | `seclog` (log integrity), `file integrity` (canary sentinels), `failed sudo 24h`, `sudo ok 24h`. |
| Drift & Hardware (11) | `port drift`, `module drift`, `critical files`, `suid drift` (23 h cache), `user persist`, `boot integrity` (`disk-boot-probe`), `pkg integrity` (`dpkg` `.md5sums`, 6 h cache), `USB guard`, `DMA / IOMMU`, `disk SMART`, `supply chain` (`verify-pins.sh`). |
| Live Anomalies (6) | `suspicious paths`, `proc identity` (`proc_forensics`), `parent anomaly` (daemon-to-shell), `pivot / shells` (`fd->socket` & tunnel tools), `runtime guard` (`ld.so.preload`, `AF_PACKET`/`IFF_PROMISC`, `auditd` rules), `hidden PIDs`. |
| Network & Patching (6) | `mullvad`, `fwupd`, `NTP`, `DoT` (`check_dot`), `threat intel`, `reboot required`. |

---

## Inbound, Capture, Listener & Beacon Monitors

- **Inbound defense (`inbound_data.py`):** Calls zero-arg `/usr/local/lib/dotfiles/net-defense-probe` (15-minute `[UFW BLOCK]` port scans, `sshd` probes, forwarding state), checks `ip neigh` for ARP/gateway-MAC flips, counts `/proc/net/tcp*` `TCP_SYN_RECV` half-open probes, flags RFC1918 scanners (`[LAN!]`), and offers a 1-click `sudo ufw insert 1 deny from <ip>` command.
- **Live capture spy (`capture_data.py`):** Polls PipeWire (`pw-dump`) and `/proc/*/fd` (`/dev/video*`, `/dev/snd/pcmC*D*c`) every 2 s with sub-second inotify wakeups on `/dev/video*`. Renders dim when idle, amber for active microphone, and red with app name, PID, and process tree for active camera or Wayland screencast.
- **Listener tagging (`listenports.py`):** Displays each bound binary's `exe` path and flags paths outside `/usr/`, `/snap/`, `/var/lib/flatpak/` or ending in `(deleted)` as red `ROGUE LISTENER`.
- **Beacon & closed-socket trail (`netstat.py`):** Tracks `(ip, port, proc)` reconnect timestamps in `$XDG_RUNTIME_DIR/conky/`. Flags `⏱` when events `>= 4`, mean interval `>= 30 s`, and coefficient of variation `< 0.15` (tunable via `BEACON_MIN_EVENTS`, `BEACON_CV_THRESHOLD`, `BEACON_MIN_MEAN_SECS`, `BEACON_HISTORY_TTL`). Maintains a 14-day `~/.config/conky/known-subnets.json` cache and a 15-second recently-closed socket trail (`×` with `↑`/`↓` bytes).

---

## Provenance-Verified Reboot Auto-Baselining (`auto_baseline.py`)

`dotfiles-auto-baseline.service` runs `auto_baseline.py --boot` once per kernel `boot_id` before `dotfiles-security-panel.service` to reconcile expected OS updates without hiding intrusions.

| Accepted Automatically | Refused (Kept Red in HEALTH + Logged to `seclog`) |
|---|---|
| Files matching `/var/lib/dpkg/info/*.md5sums`. | Unverified `/etc` or system binary changes. |
| `initrd.img` / `grub.cfg` rebuilt inside a `/var/log/dpkg.log*` trigger window. | Rogue SUID/SGID binaries. |
| `/etc` or user files matching the local dotfiles repo or `~/.config/dotfiles-local/`. | Non-anchored wildcard (`0.0.0.0` / `::`) listeners. |
| In-tree or signed NVIDIA kernel modules, and loopback-only (`127.0.0.1`/`::1`) listeners. | Unverified autostart/systemd/shell persistence or unanchored HID (`03`) USB devices. |
