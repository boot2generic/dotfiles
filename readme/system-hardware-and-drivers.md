# Hardware Detection, Drivers, Power, and Firmware

Parent: [system.md](system.md)

This page describes hardware and virtualization detection, GPU driver installation, CPU microcode, desktop and laptop power policies, dock/suspend hooks, and LVFS firmware updates.

## Hardware and Virtualization Detection (`scripts/lib/detect-hw.sh`)

`local_setup.sh` sources `scripts/lib/detect-hw.sh` before stage 1 (`install`) and bootstraps `lspci` and `dmidecode` if missing.

- **Virtualization (`detect_virt`)**: Maps `systemd-detect-virt` stdout to `VIRT_TYPE=hyperv` (`microsoft`), `physical` (`none`), or `vm` (KVM/QEMU/VMware/VirtualBox/Xen). Cross-checks `/sys/class/dmi/id/{sys_vendor,product_name}` so Hyper-V guests are not misclassified as physical hosts.
- **GPU vendor (`detect_gpu`)**: Inspects PCI vendor IDs from `lspci -nn` in priority order: NVIDIA (`10de`), AMD (`1002`), Intel (`8086`), or `none`.
- **NVIDIA architecture (`classify_nvidia_gen`)**: Reads the 4-hex PCI device ID after `10de:`. IDs `>= 0x1E00` (Turing / RTX 20-series / GTX 16-series and newer) select the open kernel module; older cards (Maxwell, Pascal, Volta) fall back to proprietary `nvidia-driver`.
- **Non-free repositories**: On physical machines with a GPU, the installer writes an additive deb822 drop-in at `/etc/apt/sources.list.d/dotfiles-non-free.sources` without modifying base apt sources in place.

## GPU Driver Stacks and CPU Microcode

| Hardware | Packages and Configuration |
|---|---|
| **NVIDIA (physical)** | `nvidia-open` from NVIDIA's signed Debian 13 repo (620.x+ with Wayland Explicit Sync and Linux 6.12+ DKMS) for Turing+, or `--debian-nvidia` for Debian stock `nvidia-open-kernel-dkms` (550), or legacy `nvidia-driver` for Pascal and older. Includes `nvidia-driver-libs`, `nvidia-settings`, `firmware-misc-nonfree`, `libvulkan1`, `mesa-vulkan-drivers`, `vulkan-tools`, `nvidia-vaapi-driver`, 32-bit `:i386` gaming libs (`dpkg --add-architecture i386`), and `nvidia-drm.modeset=1` in GRUB. |
| **NVIDIA add-ons** | `./local_setup.sh install --cuda` adds `cuda-toolkit` (`nvidia-cuda-toolkit` with `--debian-nvidia`). `--steam` adds `steam-installer` (or use Flatpak Steam). |
| **AMD (physical)** | `firmware-amd-graphics`, Mesa Vulkan/VA-API userland (`mesa-vulkan-drivers`, `libvulkan1`). |
| **Intel (physical)** | `intel-media-va-driver`, `i965-va-driver`, `firmware-misc-nonfree`. |
| **CPU microcode** | Installs `intel-microcode` or `amd64-microcode` on bare-metal hosts. |

> **Note:** Reboot after installing NVIDIA drivers so `nvidia-drm.modeset=1` and initramfs updates take effect. Verify with `nvidia-smi`, `vulkaninfo --summary | grep -i nvidia`, `glxinfo | grep -i 'opengl renderer'`, and `cat /proc/cmdline`. See [plasma-nvidia-and-displays.md](plasma-nvidia-and-displays.md) for Wayland-specific NVIDIA steps.

## Desktop vs. Laptop Power Management

`~/.config/plasma/configure-power.sh` (and `deploy_desktop_power_policy()` in `local_setup.sh`) classifies laptops via `/sys/class/dmi/id/chassis_type` (`8, 9, 10, 11, 14, 31, 32`) or `/proc/acpi/button/lid/*`. It ignores `/sys/class/power_supply/*` alone so wireless mice or USB UPS units do not misclassify desktops.

| Policy | Desktop (non-laptop) | Laptop |
|---|---|---|
| Screen auto-lock | `Autolock=true`, `Timeout=15` min, `LockGrace=0`, `LockOnResume=true` | Ensures `Autolock=true`, `LockGrace=0`, `LockOnResume=true` (seeds `Timeout=10` if unset) |
| Idle display dim / off | Dim at 10 min (`600`s), off at 15 min (`900`s); off 10 s after lock (`TurnOffDisplayIdleTimeoutWhenLockedSec=10`) | Left to user / PowerDevil defaults |
| System suspend | Disabled (`AutoSuspendAction=0`; `/etc/systemd/sleep.conf.d/90-dotfiles-desktop-nosleep.conf` + `/etc/systemd/logind.conf.d/90-dotfiles-desktop-power.conf`) | Preserved (desktop drop-ins removed if present) |
| i3 X11 session | `~/.config/i3/scripts/power-policy.sh` + `xss-lock` (15 min auto-lock, 10 s locked DPMS off) | Standard laptop power |

Per-machine opt-out markers (never committed):
- `touch ~/.config/dotfiles-local/keep-power-settings` — stops `configure-power.sh` from modifying `powerdevilrc` or `kscreenlockerrc`.
- `touch ~/.config/dotfiles-local/allow-desktop-sleep && ./local_setup.sh deploy` — removes the desktop systemd no-sleep drop-ins.

## Laptop Power Stack (TLP, `thermald`, and ThinkPad Hygiene)

On physical laptops, `local_setup.sh` purges conflicting `power-profiles-daemon` and enables `tlp` (CPU/PCIe/USB/Wi-Fi power saving) and `thermald` (Intel thermal throttling), plus `acpi` and `powertop`.

```bash
tlp-stat -s            # TLP mode (AC vs battery)
tlp-stat -b            # battery health and cycle count
sudo tlp ac            # force AC profile (`sudo tlp bat` for battery)
sudo powertop          # inspect active wakeups
```

To cap ThinkPad battery charge in `/etc/tlp.conf`, check `ls /sys/class/power_supply/` first (`BAT0` vs `BAT1`), install `acpi-call-dkms` if needed, set `START_CHARGE_THRESH_BAT0=75` and `STOP_CHARGE_THRESH_BAT0=80`, and run `sudo systemctl restart tlp`.

### Laptop Suspend and Thunderbolt/USB-C Dock Hooks

Deployed automatically on chassis types `8, 9, 10, 14`:

- **Suspend hook (`/usr/lib/systemd/system-sleep/cyberpunk-suspend.sh`)**: Snapshots connected outputs to `/run/cyberpunk-suspend.json` before sleep. On resume, if any output vanished, it runs `systemctl --user restart plasma-kscreen.service`. Inspect logs with `journalctl -t cyberpunk-suspend -b`.
- **Dock udev hook (`/etc/udev/rules.d/95-cyberpunk-dock.rules` -> `/usr/local/bin/cyberpunk-dock-handler.sh`)**: Matches Lenovo ThinkPad TB4 Dock Gen 1 (`17ef:3082`, with commented templates for `3083`, `3070`, `a052`). Runs asynchronously via `systemd-run --no-block --collect`. First plug saves `kscreen-doctor -j` to `~/.config/dotfiles/dock-layouts/<dock-hash>.json` (per-host override in `~/.config/dotfiles-local/dock-layouts/`); subsequent plugs restore it; unplug enables the internal `eDP*`/`LVDS*`/`DSI*` panel. Inspect logs with `journalctl -t cyberpunk-dock -f`.

## LVFS Firmware Updates (`fwupd`)

`fwupd` is included in `BASE_PACKAGES` for ThinkPad and desktop BIOS/EC updates via LVFS. Review pending updates before applying:

```bash
sudo fwupdmgr refresh
sudo fwupdmgr get-updates
sudo fwupdmgr update
```
