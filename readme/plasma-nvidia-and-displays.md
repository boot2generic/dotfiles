# Plasma NVIDIA Wayland Stack and Multi-Monitor Displays

Parent: [plasma.md](plasma.md)

This page documents NVIDIA-specific Wayland kernel and session settings, the Steam CEF flicker fix, multi-monitor baseline automation (`kscreen-baseline.py`), and VM or laptop display notes.

## NVIDIA Wayland Kernel Stack (Install Phase)

On `--desktop=plasma` with a physical NVIDIA GPU, `local_setup.sh install` applies four idempotent steps (each creating a timestamped backup before editing):

| Step | Target | Purpose |
|---|---|---|
| `nvidia-drm.fbdev=1` | `GRUB_CMDLINE_LINUX_DEFAULT` (`add_nvidia_fbdev`) | Prevents tty-to-SDDM-to-Plasma framebuffer flash and black screens |
| Early-KMS modules | `/etc/initramfs-tools/modules` (`add_nvidia_early_kms`) | Loads `nvidia`, `nvidia_modeset`, `nvidia_uvm`, `nvidia_drm` in initramfs (rebuilds with `update-initramfs -u`) to avoid SDDM DRM connector races |
| VRAM preservation | `/etc/modprobe.d/nvidia-power-management.conf` (`add_nvidia_pm_options`) | Sets `NVreg_PreserveVideoMemoryAllocations=1` so Wayland textures survive suspend/resume |
| Suspend units | `systemctl enable nvidia-{suspend,resume,hibernate}` | Performs VRAM save and restore during systemd sleep transitions |

> **Warning:** Reboot after `install` before starting Wayland workloads. `./local_setup.sh validate` reports `[FAIL]` for any step not active on the running kernel.

## NVIDIA Wayland Session Environment (Deploy Phase)

On physical NVIDIA hosts, `deploy` writes two additional user-session settings (no-op on Intel and AMD hosts):

| Setting | Target | Notes |
|---|---|---|
| Wayland session env | `/etc/environment.d/95-nvidia-wayland.conf` | Exports `WLR_NO_HARDWARE_CURSORS=1` and `MOZ_ENABLE_WAYLAND=1` via `pam_systemd`. `__GL_GSYNC_ALLOWED` and `__GL_VRR_ALLOWED` remain commented off by default because mixed G-Sync + FreeSync multi-monitor setups can flicker; uncomment only for single-monitor or uniform-VRR rigs. |
| Explicit Sync | `~/.config/kwinrc` (`[Wayland] EnableExplicitSync=true`) | Enables explicit sync on KWin 6.1.x; harmless no-op on KWin 6.2+ with NVIDIA 555+. |

Log out and log in after `deploy` so `pam_systemd` and KWin reload both settings. Confirm with `printenv MOZ_ENABLE_WAYLAND` (`1`) and `grep EnableExplicitSync ~/.config/kwinrc` (`true`).

## Steam CEF Wayland Fix (`configure-steam-wayland.sh`)

On NVIDIA Wayland sessions, `steamwebhelper` (XWayland Chromium/CEF) can suffer buffer-race flickering while native Vulkan/DXVK games render cleanly.
`config/plasma/configure-steam-wayland.sh` automatically configures two non-destructive shims whenever Steam is installed:

1. `~/.local/bin/steam` (mode `0755`): Detects NVIDIA + Wayland at launch time and prepends `-cef-disable-gpu` (passes through unchanged on X11 or when `DOTFILES_STEAM_CEF_GPU=1` is exported).
2. `~/.local/share/applications/steam.desktop`: Rewrites `Exec=` lines (including Desktop Actions) to invoke `~/.local/bin/steam` so Kickoff, KRunner, panel pins, and `steam://` links inherit the fix.

```bash
~/.config/plasma/configure-steam-wayland.sh --selftest   # verify wrapper logic
~/.config/plasma/configure-steam-wayland.sh --remove     # remove wrapper and desktop override
```

## Multi-Monitor Baseline Management (`kscreen-baseline.py`)

Plasma's `~/.local/share/kscreen/` cache is keyed by EDID hash and can drift after driver upgrades.
`~/.config/plasma/kscreen-baseline.py` snapshots and re-applies per-output resolution, refresh rate, scale, VRR, HDR, WCG, RGB range, and color accuracy from `~/.config/dotfiles/kscreen-baseline.json` (local state, never committed).

- **Default 1.0 scaling**: `apply-theme.sh` enforces `scale.1` (100%) on connected outputs initially so Plasma does not auto-pick awkward scales (such as 105-110%). Override afterward in System Settings or via `DEFAULT_SCALE=...`.
- **Fullscreen tearing**: `config/plasma/kwinrc` enables `[Compositing] AllowTearing=true` for lower frametime variance on 240 Hz displays.

| Command | Action |
|---|---|
| `kscreen-baseline.py --snapshot` | Save live state for all connected outputs plus `/etc/machine-id` |
| `kscreen-baseline.py [apply] [--force]` | Replay saved baseline; preserves newer System Settings edits unless `--force` is passed |
| `kscreen-baseline.py --autoconfigure [--dry-run]` | GPU-aware optimizer: respects DSC 4-head and pixel-rate budgets, prioritizing the primary/hero display (for example, 4K 240 Hz OLED + HDR/WCG + 125% scale) while stepping down side monitors (for example, 1440p at 144 Hz non-DSC SDR, `vrr=never`) |
| `kscreen-baseline.py --autoconfigure --if-unconfigured` | Used at login/deploy: runs only on virgin installs; preserves existing `~/.local/share/kscreen/` layouts (opt out via `touch ~/.config/dotfiles-local/keep-display-settings`) |
| `kscreen-baseline.py --enable-hdr <output>` | Probe HDR capability via `kscreen-doctor -o`, enable HDR, and persist to baseline (`--disable-hdr` reverses) |
| `kscreen-baseline.py --show` / `--reset` / `-v` | Inspect baseline JSON, delete baseline, or enable verbose logging |

> **Note:** VRR uses `output.<NAME>.vrrpolicy.{never|automatic|always}` (Plasma 6.2+ syntax). HDR is strictly opt-in and probed via `kscreen-doctor -o` text output because `-j` omits `hdrEnabled` on incapable panels.

### Output Count Recovery (D8)

After an `nvidia-dkms` rebuild, KWin occasionally enumerates fewer outputs than expected.
At login, `apply-theme.sh` compares connected outputs against `kscreen-baseline.json` when `/etc/machine-id` matches (cross-machine baselines skip recovery).
If outputs are missing, it runs `qdbus6 org.kde.KWin /KWin reconfigure` (re-polling DRM connectors without closing windows) and re-checks after 2 s, logging warnings to `logger -t apply-theme`.

## VM Hypervisor and Laptop Display Notes

- **VirtualBox**: Set Graphics Controller to **VMSVGA** (required for KMS/Wayland; VBoxVGA has no KMS).
- **Hyper-V Gen 2**: Disable *Enhanced Session* for KWin Wayland, or select **Plasma (X11)** at SDDM (`kwin-wayland` and `kwin-x11` are both installed).
- **KVM/QEMU and VMware**: Use `virtio-gpu` (`-vga virtio`) or `vmwgfx`.
- **ThinkPad T14 (Intel iGPU)**: Runs Wayland natively without NVIDIA tweaks; fractional scaling (for example, 150% on 1440p) works in *System Settings -> Display Configuration*.
