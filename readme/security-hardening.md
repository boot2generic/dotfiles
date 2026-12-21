# Host Hardening Controls

This guide documents out-of-the-box protections, opt-in controls applied by `harden` and `baseline`, user responsibilities, and post-harden verification steps.

Parent: [security.md](security.md)

---

## Security Postures & Lifecycle

The dotfiles operate in two modes. `setup` runs in install mode to avoid repeated password prompts; switch to hardened mode once installation completes.

| Mode | Sudo Policy | Firewall | DNS | Security Updates |
|---|---|---|---|---|
| Install (`setup`) | `NOPASSWD: ALL` | None | NetworkManager / `dhcpcd` | Disabled |
| Hardened (`harden`) | Narrow `Cmnd_Alias` + PTY | UFW deny + `nftables` egress | `systemd-resolved` opportunistic DoT | `Debian-Security` only |

```bash
./local_setup.sh setup      # provision in install mode
./local_setup.sh harden     # enable all hardening controls
./local_setup.sh baseline   # sweep host and apply only missing controls
```

Before re-running `setup` on a hardened host, revert first and re-harden afterward:

```bash
./local_setup.sh unharden && ./local_setup.sh setup && ./local_setup.sh harden
```

`unharden` requires interactive `/dev/tty` PAM authentication (plus Policy Passphrase when enrolled) and cleanly disables sudoers narrowing, `chattr +i`, `dotfiles_egress`, AppArmor viewer policy, USBGuard, GRUB lockdown, PAM U2F, UFW, `unattended-upgrades`, `auditd` `dotfiles.rules`, and DoT (restoring `/etc/resolv.conf` before stopping `systemd-resolved`).

---

## Out-of-the-Box Protections

These controls apply automatically during `setup` and `deploy`:

- **`vm_automation.py` credentials:** Requires `VM_HOST` in the environment, tries SSH key auth (`BatchMode=yes`) first, reads a `0600` `$XDG_CONFIG_HOME/dotfiles/vm_pass` file over deprecated `$VM_PASS`, uses `sshpass -e` (never `-p`), and forces `child.logfile = None`. Remove password auth after copying keys:
  ```bash
  export VM_HOST=<ip-or-hostname>
  ssh-copy-id "${VM_USER:-<user>}@${VM_HOST}" && shred -u ~/.config/dotfiles/vm_pass 2>/dev/null; unset VM_PASS
  ```
- **Zero `curl | sh` installers:** Clones `oh-my-zsh` shallowly, verifies `starship` tarballs against release `.sha256` sidecars, verifies `JetBrainsMono` `v3.3.0` against `SHA-256.txt`, and asserts that the Mullvad apt keyring contains exactly one primary key matching `MULLVAD_KEY_FINGERPRINT`.
- **Neovim plugin tag pins:** Pins `telescope.nvim` (`0.1.8`), `nvim-treesitter` (`v0.9.3`), `mason.nvim` (`v1.11.0`), `mason-lspconfig.nvim` (`v1.32.0`), and `nvim-lspconfig` (`v1.8.0`) in `~/.config/nvim/init.lua`.
- **File permissions & history scrubbing:** Sets `chmod 700` on `/etc/wireguard/` and `chmod 600` on `*.conf`, enforces `chmod 600` at shell start on `~/.zsh_history`, `~/.fzf_history`, `~/.python_history`, `~/.lesshst`, `~/.sqlite_history`, `~/.mysql_history`, `~/.psql_history`, `~/.gdb_history`, and `~/.lua_history`, filters secrets via `HISTORY_IGNORE` and `HIST_IGNORE_SPACE`, uses `mktemp` (`0600`) with cleanup traps for lockscreen PNGs, and stores Conky state in `$XDG_RUNTIME_DIR/conky/` (`0600`, fallback `~/.cache/conky/`).
- **Additive apt drop-in & clean argv:** `local_setup.sh` writes `/etc/apt/sources.list.d/dotfiles-non-free.sources` without editing `debian.sources` in place (delete it and run `sudo apt update` to roll back; legacy `vm_automation.py --nvidia` creates `0600` `.bak.YYYYMMDD-HHMMSS` backups pruned after 30 days). `_install_sudoers` transfers files via `scp` rather than embedding blobs in `sudo bash -c` argv.

---

## Hardening Controls (`harden` / `baseline`)

| Control | Implementation & Policy | Management Commands |
|---|---|---|
| Narrow PTY `sudo` | Replaces broad `NOPASSWD` with regex-anchored `Cmnd_Alias` rules (`DOTFILES_VPN`, `DOTFILES_APT`, `DOTFILES_SVC`, `DOTFILES_NET`, `DOTFILES_AUD`, `DOTFILES_SECLOG`), validated with `visudo -c -f`. Installs `/etc/sudoers.d/dotfiles-hardening-defaults` (`timestamp_timeout=1`, `tty_tickets`, `use_pty`, `passwd_tries=3`). Removes `wg-quick up/down *` and `apt-get install *` wildcards. | `sudo -l` |
| UFW inbound firewall | Sets `default deny incoming` and `default allow outgoing`. Adds `allow ssh` before enabling only on headless hosts, active `$SSH_CONNECTION`, or `/etc/dotfiles/allow-inbound-ssh`. | `sudo ufw status verbose` |
| `nftables` egress guard | Loads standalone `table inet dotfiles_egress` (`/etc/nftables.d/dotfiles-egress.nft`) blocking unprivileged RFC1918, APIPA, CGNAT, ULA, link-local, and NAT64 SYNs to SSH/SMB/RDP/WinRM/VNC pivot ports (`[DOTFILES PIVOT BLOCK]`). Preserves `80`/`443`/`8006` and `virbr*`. | `./local_setup.sh lan-allow <ip\|cidr>` · `sudo nft list table inet dotfiles_egress` |
| AppArmor & `sbx` sandbox | Installs AppArmor 4.x profile `dotfiles-sandboxed-viewers`, sysctl `/etc/sysctl.d/90-dotfiles-hardening.conf` (`kptr_restrict=2`, `dmesg_restrict=1`, `yama.ptrace_scope=2`, `unprivileged_bpf_disabled=1`), and Bubblewrap `sbx` / `sbx-offline` / `dotfiles-sandbox` (`--cap-drop ALL`, `--new-session`, `--ro-bind $HOME`, masks `~/.ssh`/`~/.gnupg`/keyrings/telemetry, `--profile=doc` defaults to `--unshare-net`, `--allow-audio` opt-in, `--hardened-malloc`). | `sbx --selftest` · `./local_setup.sh hardened-malloc install\|status` |
| USBGuard | Generates `/etc/usbguard/rules.conf` (`0600 +i`) from attached devices (skipped on live USB). Refuses activation if any connected HID keyboard lacks an explicit `allow` rule. | `./local_setup.sh usb-allow <id\|vid:pid>` · `./scripts/usbguard-ctl.sh status` |
| Opportunistic DoT | Installs `systemd-resolved` with `cyberpunk-dot.conf` (`DNSOverTLS=opportunistic`, `DNSSEC=allow-downgrade`, Cloudflare `1.1.1.1`/`1.0.0.1` + Quad9 `9.9.9.9` with `#name` SNI, `FallbackDNS=8.8.8.8 8.8.4.4`) and NM drop-in `cyberpunk-dns.conf`, linking `/etc/resolv.conf` to `/run/systemd/resolve/stub-resolv.conf`. | `resolvectl status` |
| Security updates | Configures `unattended-upgrades` (`20auto-upgrades`, `50unattended-upgrades`) restricted strictly to `Debian-Security` origins; adds `51unattended-upgrades-mail` when `mailx` is installed. | `journalctl -u unattended-upgrades.service` |
| Kernel `auditd` | Loads `/etc/audit/rules.d/dotfiles.rules` via `augenrules --load` covering `identity`, `sudoers`, `modules`, `mount`, `ld_preload`, `proc_inject`, `shm_exec`, `tmp_exec`, `ssh_persist`, `cred_tamper`, `policy_tamper`, `integrity`, and optional commented `privesc`. | `sudo auditctl -l` · `sudo ausearch -k identity --start today` |
| PAM U2F YubiKey | Opt-in FIDO2 `sudo` and `polkit-1` enforcement. Stores keys at `/etc/dotfiles/u2f_keys` (`0644 +i`) with zero-lockout enrollment checks. | `./local_setup.sh yubikey-enroll` · `yubikey-enable` · `yubikey-disable` |
| Secure Boot & Lockdown | Signs DKMS modules with a module-only MOK (`EKU 1.3.6.1.4.1.2312.16.1.2`) and enables `lockdown=integrity`. Automatically stages MOK signing instead of enforcing lockdown when unsigned NVIDIA DKMS modules are loaded. | `./local_setup.sh enroll-mok` · `./scripts/secureboot-mok.sh status` |

> **Note:** Opportunistic DoT allows captive portals and enterprise networks to function, but an active MITM can downgrade TCP/853 to plain DNS. Watch the `DoT` row in HEALTH (`OK active` = encrypted, `WARN fallback (plain)` = use Mullvad VPN, `DIM` = not configured).

---

## User Responsibilities

- **Disk encryption:** Enable LUKS2 at OS installation time (see [security.md](security.md)).
- **Mullvad login & GUI review:** Run `mullvad account login <16-digit-number>` (ignored by `HISTORY_IGNORE`; verify with `tail ~/.zsh_history`) and review telemetry toggles in Mullvad GUI Settings after major upgrades.
- **Browser hardening:** Use `Mod+b` (LibreWolf or Firefox ESR with `policies.json` installing uBlock Origin, KeePassXC-Browser, Privacy Badger, ClearURLs, LocalCDN, Multi-Account Containers) or `Mod+Shift+b` (Mullvad Browser). Install `arkenfox-user.js` for stricter Firefox hardening.
- **SSH keys & commit pins:** Protect SSH keys with a passphrase or hardware key (`ssh-keygen -t ed25519-sk`). Replace tags with `commit = "<sha>"` in `~/.config/nvim/init.lua` if you require commit-level plugin pinning.

---

## Post-Harden Verification Checklist

Run these checks after `./local_setup.sh harden` to confirm every layer is active:

```bash
sudo -l                                              # DOTFILES_* aliases only; no NOPASSWD ALL
sudo ufw status verbose                              # active, default deny incoming
systemctl is-active unattended-upgrades.service      # active (Debian-Security only)
sudo auditctl -l | grep -E '\-k (identity|sudoers|modules|mount|policy_tamper)'
resolvectl status | grep -E 'DNS Servers|Protocols'  # +DNSOverTLS on default link
ls -la /etc/resolv.conf                              # -> /run/systemd/resolve/stub-resolv.conf
gpg --show-keys --with-colons /etc/apt/keyrings/mullvad-keyring.asc \
  | awk -F: '/^pub:/{p=1;next}/^sub:/{p=0}/^fpr:/&&p{print $10;p=0}'
# expected: 1 line = A1198702FC3E0A09A9AE5B75D5A1D4F266DE8DDF
sudo find /etc/wireguard -name '*.conf' -exec stat -c '%a %n' {} \;  # 600
stat -c '%a %n' ~/.zsh_history "${XDG_RUNTIME_DIR:-$HOME/.cache}"/conky/* 2>/dev/null  # 600
sudo nft list table inet dotfiles_egress             # RFC1918 pivot guard loaded
./scripts/usbguard-ctl.sh status && ./scripts/yubikey-pam.sh status
./scripts/secureboot-mok.sh status && ./local_setup.sh policy-verify
sbx --selftest && lsattr /etc/dotfiles/trusted-lan.conf /etc/nftables.d/dotfiles-egress.nft
```
