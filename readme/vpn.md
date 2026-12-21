# VPN — Mullvad & WireGuard

This guide covers Mullvad VPN activation, lockdown mode, persistent split tunneling, standalone WireGuard drop-in configs, bar indicators, and troubleshooting.

Parent: [README.md](../README.md)

---

## Installed Components

Mullvad installs from its signed official apt repository (`Signed-By:` fingerprint-pinned) so `apt upgrade` keeps it updated.

| Tool | Role |
|---|---|
| `mullvad-vpn` | Mullvad desktop GUI, system tray icon, and `mullvad-vpn` launcher. |
| `mullvad` (CLI) | Command-line client controlling the Mullvad daemon. |
| `mullvad-daemon` | Systemd service managing relay connections and routing tables. |
| `wireguard-tools` | Userland utilities (`wg`, `wg-quick`, `wg-genkey`, `wg-pubkey`). |
| `wireguard` (kernel) | Built-in Debian kernel module (no DKMS build required). |

---

## First-Time Mullvad Activation & Lockdown

> **Warning:** Your 16-digit Mullvad account number is your sole credential. Store it only in a password manager. `.zshrc` `HISTORY_IGNORE` excludes `mullvad account login *` from `~/.zsh_history`.

1. Log in (or create a new account with `mullvad account create` or at `mullvad.net`):
   ```bash
   mullvad account login <16-digit-account-number>
   mullvad account get
   ```
2. Apply recommended baseline settings (saved in `~/.config/Mullvad VPN/`):
   ```bash
   mullvad lan set allow                        # allow local LAN/printers
   mullvad relay set tunnel-protocol wireguard  # prefer WireGuard over OpenVPN
   mullvad auto-connect set on                  # connect automatically at boot
   mullvad lockdown-mode set on                 # kill switch while disconnected
   ```

### Daily Mullvad CLI Commands

```bash
mullvad status                                    # one-line connection status
mullvad status verbose                            # full relay and route state
mullvad connect | disconnect | reconnect          # toggle tunnel
mullvad relay set location se                     # country
mullvad relay set location se sto                 # city
mullvad relay set location se sto se-sto-wg-001   # specific server
mullvad relay list | less                         # browse relays
mullvad split-tunnel pid add <pid>                # one-shot PID exclusion
```

---

## Persistent Split-Tunneling (`scripts/vpn-exclude.sh`)

For apps that must always bypass the tunnel (default: `claude`), `scripts/vpn-exclude.sh` generates wrappers at `~/.local/bin/vpn-excluded/<name>` executing `/usr/bin/mullvad-exclude <real-binary> "$@"`. `.zshrc` prepends `~/.local/bin/vpn-excluded/` ahead of `~/.local/bin/`.

- **Config precedence:** `~/.config/dotfiles-local/vpn-exclude.list` overrides `config/vpn/exclude.list`. Use one app name per line matching `^[A-Za-z0-9._-]+$` (max 64 chars, no leading dot).
- **No leak when offline:** When Mullvad is disconnected, `mullvad-exclude` passes execution through unchanged.
- **GUI launchers (`.desktop`):** Copy `/usr/share/applications/<app>.desktop` to `~/.local/share/applications/<app>.desktop` and prefix `Exec=` with `mullvad-exclude `.

```bash
./scripts/vpn-exclude.sh list             # show active list and shims
./scripts/vpn-exclude.sh status           # check daemon state and PATH order
./scripts/vpn-exclude.sh add <app>        # seed local list + build shim
./scripts/vpn-exclude.sh remove <app>     # remove app + shim
./scripts/vpn-exclude.sh apply            # regenerate shims after manual edits
```

Verify routing while connected:

```bash
curl -s https://am.i.mullvad.net/connected | head -1
mullvad-exclude curl -s https://am.i.mullvad.net/connected | head -1
which claude                              # -> ~/.local/bin/vpn-excluded/claude
```

---

## Standalone WireGuard Configs & Key Generation

Use any WireGuard `.conf` file (including Mullvad configs generated at `mullvad.net/en/account/wireguard-config/`) directly without running `mullvad-daemon`:

```bash
umask 077 && wg genkey | tee privkey | wg pubkey > pubkey && chmod 600 privkey
sudo install -m 600 ~/Downloads/my-vpn.conf /etc/wireguard/my-vpn.conf
sudo wg-quick up my-vpn                   # or: sudo systemctl enable --now wg-quick@my-vpn.service
sudo wg-quick down my-vpn
sudo wg show my-vpn [endpoints|transfer|latest-handshakes]
```

> **Note:** On hardened hosts, narrow sudoers permits passwordless `systemctl start|stop|restart wg-quick@*` and `wg show`, not arbitrary `wg-quick up /path`. Always place configs in `/etc/wireguard/*.conf` (`0600`).

---

## Status Indicators & Kill-Switch Comparison

- **Polybar Mullvad module (i3):** Shows relay name in cyan (`gb-lon-wg-001`), yellow (`connecting...` / `blocked`), dim (`off`), or `not installed`. Left-click toggles connection; right-click opens a rofi menu (Connect, Disconnect, Reconnect, Pick relay across ~600 servers, Settings, Account/Status, Open GUI).
- **Polybar WireGuard module (i3):** Hidden when down; displays `my-vpn -> 1.2.3.4:51820` when active. Left-click opens a rofi menu for `/etc/wireguard/*.conf` configs, status, or bringing all down. Helpers live in [`config/polybar/scripts/`](../config/polybar/scripts/).
- **Plasma status:** Displays the Mullvad tray icon alongside the `mullvad` row and `[BYP]` split-tunnel bypass tags in `org.dotfiles.securitypanel` (see [security-monitoring.md](security-monitoring.md)).

> **Warning:** Enable only **one** kill-switch layer. Combining daemon lockdown with custom WireGuard `iptables` rules can deadlock reconnect handshakes.

| Kill-Switch Layer | Setting | Behavior When Disconnected |
|---|---|---|
| Mullvad CLI | `mullvad lockdown-mode set on` | Blocks all non-LAN traffic when disconnected. |
| Mullvad GUI | Settings -> Always require VPN | Same enforcement as `lockdown-mode`. |
| WireGuard `.conf` | `PostUp` / `PostDown` `iptables` fwmark `REJECT` rule | Drops non-local output lacking the `wg show wg0 fwmark` mark. |

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Polybar shows `not installed` | Install `mullvad-vpn` via `sudo apt install mullvad-vpn` or `./local_setup.sh setup`. |
| Polybar shows `off` or `Daemon offline` | Start or restart the service: `sudo systemctl restart mullvad-daemon`. |
| `wg-quick` reports `Operation not supported` | Load the kernel module: `sudo modprobe wireguard`. |
| WireGuard module hidden in Polybar | Bring an interface up: `sudo systemctl start wg-quick@<name>`. |
| WireGuard endpoint missing in bar | Narrow sudoers or password prompt blocked `sudo wg show`; verify `sudo -l`. |
| Empty Mullvad relay picker | Refresh the relay list: `mullvad relay update`. |
| Stale Polybar status | Relaunch the bar: `~/.config/polybar/launch.sh`. |
