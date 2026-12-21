# Troubleshooting and Recovery

Parent: [system.md](system.md)

This guide lists common failure symptoms, root causes, and verified recovery commands across Plasma, NVIDIA, security monitoring, networking, audio, shell tools, offline bundles, and hardening.

## Plasma Wayland and NVIDIA

| Symptom | Likely Cause | Fix |
|---|---|---|
| Black screen after NVIDIA install or reboot | `nvidia-drm.fbdev=1` or early-KMS modules missing, or reboot pending | Verify `cat /proc/cmdline` and `lsinitramfs /boot/initrd.img-$(uname -r) \| grep nvidia`; run `./local_setup.sh install --plasma --nvidia` and reboot |
| Black screen after kernel upgrade | NVIDIA DKMS module not rebuilt for new kernel | Run `sudo dkms status`, then `sudo dkms autoinstall` and reboot |
| `nvidia-smi: command not found` | Non-free repo drop-in or driver package missing | Check `/etc/apt/sources.list.d/dotfiles-non-free.sources` and re-run `./local_setup.sh install` |
| Garbled textures after suspend/resume | `NVreg_PreserveVideoMemoryAllocations=1` or NVIDIA suspend units disabled | Check `/etc/modprobe.d/nvidia-power-management.conf`; re-run `./local_setup.sh install --plasma` |
| Steam GLX not using direct rendering | `i386` multiarch or `:i386` NVIDIA libs missing | Confirm `dpkg --print-foreign-architectures` lists `i386`; re-run `./local_setup.sh install` |
| Steam UI flickers on NVIDIA Wayland | `steamwebhelper` (CEF) buffer race under XWayland | Run `~/.config/plasma/configure-steam-wayland.sh` (prepends `-cef-disable-gpu` via `~/.local/bin/steam`) |
| High CPU on YouTube / video playback | VA-API disabled in Firefox | Set `MOZ_DISABLE_RDD_SANDBOX=1` and `media.ffmpeg.vaapi.enabled=true` in `about:config`; check with `vainfo` |
| SDDM does not appear (text console) | Both `lightdm` and `sddm` enabled | Run `sudo systemctl disable lightdm && sudo systemctl enable sddm`, then reboot |
| 240 Hz missing in Display Settings | HDMI bandwidth limit or uncached EDID | Connect via DisplayPort, apply once in System Settings, or run `kscreen-baseline.py --autoconfigure` |
| Plasma hotkeys (`Meta+1..4`, `Meta+Q`, `Meta+.`) stop working | `kglobalaccel` conflict with `plasmashell` or `emojier` | Run `~/.config/plasma/apply-theme.sh` (pushes bindings via `kga_push.py` with `NoAutoloading` flag `4`) |
| Panel does not shrink or autohide | `qdbus6` missing | Run `sudo apt install qdbus-qt6 && ~/.config/plasma/apply-theme.sh` |
| Battery widget empty or lid close ignored | `upower` package missing | Run `sudo apt install upower && systemctl --user restart plasma-powerdevil` |

## Security Panel Widget (`widget-diag`)

Run `./local_setup.sh widget-diag` first to inspect `plasmashell`, `dotfiles-security-panel.service`, and runtime JSON freshness.

| Symptom | Likely Cause | Fix |
|---|---|---|
| Widget empty or stuck on "waiting for data" | Poller service stopped or partial `~/.config/conky/` deploy (`AttributeError`) | Run `systemctl --user status dotfiles-security-panel` and `journalctl --user -u dotfiles-security-panel -n 20`; re-run `./local_setup.sh deploy` |
| Widget data frozen (stale warning after 15 s) | Poller stopped writing `$XDG_RUNTIME_DIR/dotfiles/security-panel.json` | Check `ls -l $XDG_RUNTIME_DIR/dotfiles/`; run `systemctl --user restart dotfiles-security-panel` |
| `security-panel-data-c*.qml: No such file` in `plasmashell` logs | Expected cell-boundary read window | Ignore; the widget falls back to cell `c-1`/`c-2` automatically |

## Wi-Fi, Audio, and Power

| Symptom | Likely Cause | Fix |
|---|---|---|
| Wi-Fi shows `unmanaged` or `unavailable` | `ifupdown`, `iwd`, or standalone `wpa_supplicant` owns the card | Run `~/dotfiles/scripts/take-over-wifi.sh` (revert with `--revert`; inspect safely with `diagnose-wifi.sh`) |
| Wi-Fi breaks again after every reboot | Persistent stanza still active in `/etc/network/interfaces` | Verify via `sudo grep -nE '^\s*(auto\|allow-hotplug\|iface)\s' /etc/network/interfaces`; re-run `take-over-wifi.sh` |
| No audio after switching to Plasma | `pulseaudio.socket` still active alongside PipeWire | Run `systemctl --user mask pulseaudio.socket pulseaudio.service` and log out/in |
| TLP inactive or `power-profiles-daemon` conflict | PPD installed on a laptop | Run `sudo systemctl disable --now power-profiles-daemon && sudo apt purge power-profiles-daemon && sudo systemctl enable --now tlp` |
| Polybar battery wrong `%` or missing | Hardware uses `BAT1` or different AC adapter name | Check `ls /sys/class/power_supply/` and update `[module/battery]` |
| `iw` / `rfkill` / `tlp-stat` not found | `/usr/sbin` missing from `PATH` | Run `reload` (`source ~/.zshrc`) |
| `validate` reports `fwupd` FAIL | Interrupted base install | Run `sudo apt install fwupd && ./local_setup.sh validate` |

## Neovim, `tmux`, Fonts, and X11

| Symptom | Likely Cause | Fix |
|---|---|---|
| Mason `clangd` install fails | `unzip` missing | Run `sudo apt install unzip` |
| Tree-sitter compile fails (`stdio.h`) | `build-essential` (`libc6-dev`) missing | Run `sudo apt install build-essential` |
| `nvim` startup warns `requires nvim-0.11` | Outdated plugin lock without nvim 0.10 pins | Update dotfiles and run `./local_setup.sh terminal` |
| Polybar shows boxes instead of icons | JetBrainsMono Nerd Font not installed | Re-run `./local_setup.sh terminal` |
| Default shell remains `bash` | Login shell not changed or session not restarted | Run `sudo chsh -s "$(command -v zsh)" "$USER"` and log out/in |
| `picom` renders black on Hyper-V | `glx` backend incompatible with synthetic framebuffer | Set `backend = "xrender"` in `~/.config/picom/picom.conf` |
| `xrdp` not running | Intentionally omitted from base packages | Run `sudo apt install xrdp xorgxrdp`, then `./local_setup.sh deploy` |

## Offline Bundles (`install-shell.sh --offline`)

If `dpkg` fails due to dependency drift between build host and target:
1. Inspect broken packages: `sudo dpkg --audit` and `dpkg -l | grep -E '^iU|^iF'`.
2. Inspect raw output: `sudo tail -50 /tmp/install-shell-dpkg.log`.
3. Rebuild `bundle/` on a host matching the target distro, major version, and architecture, copy missing `.deb` files manually, or connect briefly and run `sudo apt-get install -f -y`.

## `unharden` and Root Break-Glass Recovery

`./local_setup.sh unharden` invokes `scripts/policy-auth.sh`, which enforces interactive `/dev/tty` PAM authentication (plus physical YubiKey touch when enabled) and verifies the offline Ed25519 Policy Passphrase even when invoked as `root`.
It also unlocks immutable (`chattr +i`) files under `/etc/dotfiles/`, `/etc/nftables.d/dotfiles-egress.nft`, `/etc/sysctl.d/90-dotfiles-hardening.conf`, and `/etc/usbguard/*.conf`.

> **Warning:** Only perform break-glass recovery from a trusted local root console or live rescue environment if your YubiKey or Policy Passphrase is permanently lost.

1. Boot into local single-user/rescue mode or open a local root console.
2. Remove immutable attributes: `chattr -i /etc/dotfiles/* /etc/nftables.d/dotfiles-egress.nft /etc/sysctl.d/90-dotfiles-hardening.conf /etc/usbguard/*.conf 2>/dev/null || true`.
3. If PAM U2F blocks `sudo`, remove the `pam_u2f.so` line from `/etc/pam.d/sudo`.
4. Reboot, re-enroll a backup key with `./local_setup.sh yubikey-enroll` and `./local_setup.sh policy-key`, and re-apply `./local_setup.sh harden`.
