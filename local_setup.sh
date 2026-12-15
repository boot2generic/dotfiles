#!/usr/bin/env bash
# local_setup.sh                              ── Install Path A ──
#
# Provisions the *current* machine with the full desktop or server stack —
# runs locally, no SSH, no pexpect.  Three stack paths (plus named --profile=):
#
#   • --desktop=plasma (default: HW) — KDE Plasma 6 on Wayland + KWin + SDDM
#                         + PipeWire + org.dotfiles.securitypanel widget + sectop.
#   • --desktop=i3     (default: VM) — X11 + i3 + polybar (with security pill)
#                         + conky + picom + rofi + dunst + lightdm + sectop scratchpad.
#   • --desktop=headless (servers)   — Zero GUI + CLI security apps + full
#                         hardening + `sectop` btop-style TUI console over SSH/tmux.
#
# Named presets (`--profile=`): nvidia, intel-amd, vm|i3, dev-server, headless, minimal.
#
# All non-WM configs (alacritty, nvim, tmux, conky, wallpaper, zsh
# stack) deploy identically on both paths, but the conky *window*
# only runs on the i3 path: on plasma the deploy retires conky's
# desktop integration and installs the org.dotfiles.securitypanel
# widget instead (same real-time data, Plasma-native placement —
# see retire_conky_plasma / install_security_panel_widget /
# seed_security_panel_placement below).  See readme/plasma.md for
# the Plasma-specific details and NVIDIA-on-Wayland gotchas.
#
# Use case: you're sitting at the box you want to configure (laptop or
# desktop) and you want the FULL desktop install: drivers, fonts,
# display manager, hardening flow, the works.
#
# Compared to:
#   • Path B (vm_automation.py):     remote-via-SSH, full GUI.  Older,
#                                    intentionally not at full parity
#                                    with this script — see README's
#                                    "Feature-parity matrix".
#   • Path C (provision-server.sh):  remote-via-SSH, shell-only.
#   • Path D (install-shell.sh):     local, shell-only.  Subset of
#                                    what this script does.
#
# See README.md "Feature-parity matrix" for the full capability table.
#
# Supported: Debian 12 (bookworm), Debian 13 (trixie), and future Debian
# releases. Other distros are rejected — they tend to be missing packages
# (alacritty, fastfetch, hyperv-daemons) that the dotfiles assume.
#
# Auto-detects (PCI vendor IDs: 10de=NVIDIA, 1002=AMD, 8086=Intel):
#   • CPU vendor    : intel | amd | other            (microcode pkg)
#   • Virtualization : hyperv | vm (kvm/qemu/vmware/vbox/xen) | physical
#   • GPU vendor    : nvidia | amd | intel | none
# and installs the matching driver/agent stack:
#   • nvidia   → kernel module classified by PCI device ID:
#                 ≥ 0x1E00 (Turing+/RTX 20+) → `nvidia-open` from
#                 NVIDIA's signed Debian 13 repository (latest 620.x+
#                 with Wayland explicit sync; falls back to Debian's
#                 `nvidia-open-kernel-dkms` with `--debian-nvidia`);
#                 older silicon → proprietary `nvidia-driver`.
#                 Always also: nvidia-driver-libs(:i386), libvulkan1
#                 (+:i386), mesa-vulkan-drivers (+:i386),
#                 libgl1-mesa-dri:i386, vulkan-tools, mesa-utils,
#                 nvidia-vaapi-driver, firmware-misc-nonfree,
#                 nvidia-settings.  i386 multiarch is enabled
#                 automatically.  GRUB gets nvidia-drm.modeset=1
#                 (with timestamped backup + update-grub +
#                 update-initramfs).  Optional: `--cuda`
#                 (`cuda-toolkit` / `nvidia-cuda-toolkit`) and
#                 `--steam` (`steam-installer`).
#   • amd      → firmware-amd-graphics, libdrm-amdgpu1, mesa-va-drivers,
#                xserver-xorg-video-amdgpu, firmware-misc-nonfree,
#                amd64-microcode
#   • intel    → intel-media-va-driver  (the package was renamed from
#                `-non-free` in trixie; bookworm still has the legacy
#                name, but the script targets trixie+),
#                i965-va-driver, xserver-xorg-video-intel,
#                firmware-misc-nonfree, intel-microcode
#   • hyperv   → hyperv-daemons + Hyper-V Xorg config (10-hyperv.conf)
#   • vm       → qemu-guest-agent / open-vm-tools / virtualbox-guest-utils
#                depending on the detected hypervisor
#
# Non-free apt access (physical + GPU only) is granted via a deb822
# drop-in at /etc/apt/sources.list.d/dotfiles-non-free.sources — the
# base /etc/apt/sources.list / debian.sources is never edited in place.
# Removing the drop-in cleanly disables every component this script
# added.
#
# Does NOT install xrdp.  Install it manually if you want to inspect the
# desktop over RDP — `deploy` will pick up an existing xrdp install.
#
# Usage:
#   ./local_setup.sh                  # full setup, INTERACTIVE by default
#   ./local_setup.sh detect           # print detection summary and exit
#   ./local_setup.sh install          # apt install (base + drivers) only
#   ./local_setup.sh deploy           # deploy ./config → ~/.config
#   ./local_setup.sh terminal         # tmux/nvim/zsh stack only
#   ./local_setup.sh validate         # post-install checks
#   ./local_setup.sh harden           # OPT-IN: narrow sudo (PTY+1m timeout), ufw,
#                                     #          RFC1918 egress pivot guard, AppArmor,
#                                     #          USBGuard, kernel lockdown/MOK, auditd,
#                                     #          unattended-upgrades, DoT, Tier-2 seclog
#   ./local_setup.sh unharden         # revert harden (gated by policy-auth.sh PAM/key)
#   ./local_setup.sh baseline         # sweep existing security features,
#                                     # apply the harden baseline to what's
#                                     # missing (foreign files backed up),
#                                     # write /etc/dotfiles-hardened.
#                                     # Same as setup's final stage — for
#                                     # re-checking an installed system.
#   ./local_setup.sh status           # read-only security/health dashboard:
#                                     #   hardened mode, LUKS, pins, drift, alerts
#   ./local_setup.sh ai-tools         # interactive prompt (or --ai-tools=...) to
#                                     #   install/update Antigravity CLI (agy),
#                                     #   Claude Code (claude), and Herdr (herdr)
#   ./local_setup.sh lan-allow <ip>   # allow trusted LAN IP/CIDR for outbound SSH/SMB
#                                     #   (gated by policy-auth.sh PAM/YubiKey + seal)
#   ./local_setup.sh usb-allow <arg>  # allow USBGuard device-id or vid:pid (e.g. 1050:0407)
#                                     #   (gated by policy-auth.sh PAM/YubiKey + seal)
#   ./local_setup.sh yubikey-enroll   # enroll hardware FIDO2/U2F key → /etc/dotfiles/u2f_keys
#   ./local_setup.sh yubikey-enable   # require physical YubiKey touch for `sudo`
#   ./local_setup.sh yubikey-disable  # remove PAM U2F from /etc/pam.d/sudo (auth-gated)
#   ./local_setup.sh enroll-mok       # stage DKMS MOK cert for UEFI Secure Boot + NVIDIA
#   ./local_setup.sh policy-key       # enroll offline-passphrase Ed25519 Policy Seal key
#   ./local_setup.sh policy-verify    # verify live Ed25519 Policy Seal over 8 policy files
#   ./local_setup.sh policy-disable   # remove Policy Seal keypair (PAM + passphrase gated)
#   ./local_setup.sh allowlist-ack    # acknowledge allowlist ledger alert (PAM + seal gated)
#   ./local_setup.sh sudo-ack         # acknowledge reviewed 24h failed-sudo typos (PAM-gated)
#   ./local_setup.sh forensic-scan    # 12-vector rootkit/implant & alert-triage forensic scan
#   ./local_setup.sh --show-overrides # list per-host overrides currently in
#                                     # effect under ~/.config/dotfiles-local/
#
# Mode flags (only meaningful for `setup`):
#   --interactive | -i                Default — explain + confirm each stage.
#                                     Sudo password is requested ONCE at start.
#   --bypass | --yes | -y             Run end-to-end with no per-stage prompts.
#                                     Sudo password is also asked once at start.
#                                     (When stdin is not a TTY, --bypass is
#                                     forced automatically — keeps SSH + CI
#                                     pipelines unblocked.)
#
# Override flags (any subcommand):
#   --hyperv | --vm | --physical      Force virt type
#   --nvidia | --amd | --intel | --no-gpu
#                                     Force GPU vendor
#   --no-drivers                      Skip GPU driver install entirely
#   --cuda                            (NVIDIA + physical) also install
#                                     nvidia-cuda-toolkit (~3 GB).
#                                     For ML/CUDA development workloads.
#   --steam                           (NVIDIA + physical) also install
#                                     steam-installer (Debian's Steam
#                                     bootstrap).  Skip if you prefer
#                                     Flatpak Steam.
#   --desktop=i3 | --desktop=plasma   Select the desktop stack to
#                                     install + deploy + validate.
#                                     `--i3` and `--plasma` are
#                                     shorthand for the same.  Default
#                                     is auto: plasma on bare metal,
#                                     i3 on VMs/Hyper-V.  Picking `i3`
#                                     on bare metal swaps:
#                                       - apt set: plasma-desktop +
#                                         kwin-wayland + sddm +
#                                         pipewire + xwayland + …
#                                       - lightdm → sddm
#                                       - pulseaudio → pipewire-pulse
#                                       - i3/polybar/picom/rofi/dunst
#                                         configs → plasma equivalents
#                                       - On NVIDIA + physical: extra
#                                         kernel-cmdline + initramfs
#                                         + modprobe.d + systemd
#                                         pieces for Wayland-safe
#                                         suspend/resume.
#   --profile=nvidia | --profile=intel-amd | --profile=vm | --profile=minimal
#                                     Pick a named profile instead of
#                                     composing the flags yourself (a
#                                     numbered menu offers these on an
#                                     interactive `setup`).  Mutually
#                                     exclusive with the desktop/GPU
#                                     flags below.  Profiles:
#                                       - nvidia     = --desktop=plasma
#                                         --nvidia — GPU Wayland
#                                         desktop; securitypanel widget
#                                         replaces conky
#                                       - intel-amd  = --desktop=plasma,
#                                         GPU auto-detected; widget
#                                       - vm|no-gpu  = --desktop=i3
#                                         --no-gpu — X11 box/VM; conky
#                                         dashboard (no widget)
#                                       - minimal    = terminal stack
#                                         only (no desktop at all)
#                                     Rule of thumb: conky launches on
#                                     boot only on the i3/X11 profile;
#                                     plasma profiles deploy the
#                                     securitypanel widget and retire
#                                     conky's desktop integration.
#   --no-nix                          Skip the Nix package manager
#                                     install.  Default is to install
#                                     Nix in multi-user (daemon) mode +
#                                     direnv + nix-direnv for per-
#                                     project flake-based dev shells.
#   --ai-tools=all|antigravity,claude-code,herdr|none
#                                     Opt-in AI coding tools (fetches latest
#                                     upstream releases + checksums into
#                                     ~/.local/bin).  Interactive `setup`
#                                     prompts for these (default: No for
#                                     main desktops; pick all/subset on VMs).
#   --no-ai-tools                     Skip the AI coding tools prompt & install.
#                                     Apt remains the system PM either
#                                     way.
#   --no-apps                         Skip the apps stage entirely.
#                                     Default is to run it: validate
#                                     config/apps/apps.toml and install
#                                     every enabled app whose machines
#                                     list intersects this profile.
#                                     Honors `enabled = false` per-entry
#                                     (e.g., the opt-in `code` entry).
#   --apps-dry-run                    Walk the apps install pipeline
#                                     (validator + profile/tier filters +
#                                     adapter dispatch) but install
#                                     NOTHING.  Useful for a single-
#                                     command end-to-end test that
#                                     touches no system state.  Mixes
#                                     cleanly with --apps=tier1,tier4.
#                                     Implies no sudo prompt for the
#                                     apps stage (other stages still
#                                     sudo as normal).
#   --apps=tier1,tier4                Restrict the apps stage to one or
#                                     more comma-separated tiers (e.g.
#                                     `--apps=tier1` or `--apps=tier1,tier4`).
#                                     Empty (the default) installs every
#                                     app matching the current profile.
#                                     Honored from Phase B onward; in
#                                     Phase A the flag is parsed but the
#                                     install step is a stub.
#   --no-wifi-takeover                After all other phases finish,
#                                     `setup` checks whether wifi is
#                                     `unmanaged` (Debian installer
#                                     parked it under ifupdown +
#                                     wpa_supplicant) AND whether
#                                     credentials are recoverable from
#                                     /etc/network/interfaces.  If both,
#                                     it runs scripts/take-over-wifi.sh
#                                     to hand the device to NM so
#                                     polybar's wlan pill works.
#                                     The takeover pre-imports the SSID
#                                     and PSK into NM BEFORE stopping
#                                     wpa_supplicant, so the network
#                                     reconnects automatically — no
#                                     stranded sessions.  Pass this
#                                     flag to skip that step (e.g. on
#                                     a system where you've already
#                                     done it manually, or where wifi
#                                     creds live somewhere else).
#   --debian-nvidia                   Opt out of NVIDIA's official signed
#                                     Debian 13 repository (latest open
#                                     drivers with Wayland explicit sync)
#                                     and stay on Debian's frozen 550 stack.
#
# Environment variables:
#   DOTFILES_NO_LOCAL=1                Disable the ~/.config/dotfiles-local/
#                                     overlay for one run.  Useful when
#                                     debugging — confirms whether a
#                                     misbehaviour is in the repo configs
#                                     or in your per-host overrides.
#

set -euo pipefail

# ============================================================
# Paths and constants
# ============================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOTFILES_DIR="${SCRIPT_DIR}/config"
SCRIPTS_DIR="${SCRIPT_DIR}/scripts"
# Per-run private log dir.  Was `${TMPDIR:-/tmp}` (world-readable, predictable
# names) — the install drops ~30 logs (apt_install_*.log, nvim_lazy.log,
# nerd-fonts-sha256.txt, etc.) into LOG_DIR, and several contain package /
# mirror metadata you don't necessarily want readable by other local users.
# mktemp -d creates the dir mode 0700 already on Debian; chmod 700 is belt-and-
# braces.  Dir is INTENTIONALLY kept after the run for postmortem (it lives
# under TMPDIR which tmpfiles.d cleans on reboot anyway).
LOG_DIR="$(mktemp -d -t dotfiles-setup.XXXXXX)" \
    || { echo "[!!] mktemp -d failed — cannot continue" >&2; exit 1; }
chmod 700 "$LOG_DIR" 2>/dev/null || true

# Colour helpers (only when stdout is a TTY)
if [[ -t 1 ]]; then
  C_OK=$'\e[32m'; C_WARN=$'\e[33m'; C_ERR=$'\e[31m'
  C_DIM=$'\e[2m'; C_RST=$'\e[0m'
else
  C_OK= ; C_WARN= ; C_ERR= ; C_DIM= ; C_RST=
fi

log()  { echo "${C_DIM}[*]${C_RST} $*"; }
ok()   { echo "${C_OK}[ok]${C_RST} $*"; }
warn() { echo "${C_WARN}[!]${C_RST} $*" >&2; }
err()  { echo "${C_ERR}[!!]${C_RST} $*" >&2; }
die()  { err "$*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# ============================================================
# Sanity checks
# ============================================================
if [[ $EUID -eq 0 ]]; then
  die "Run as a regular user — sudo will be invoked where needed."
fi
# Never trust a caller-spoofed USER env var when writing sudoers/ownership/audit rules.
USER="$(id -un)"
[[ "$USER" =~ ^[a-z_][a-z0-9_-]*$ ]] || die "Invalid username from id -un: $USER"
export USER
command -v apt-get >/dev/null 2>&1 || die "apt-get not found — Debian only."
command -v sudo    >/dev/null 2>&1 || die "sudo not installed."

check_repo_trust_boundary() {
  [[ "${VIRT_TYPE:-}" == "physical" ]] || return 0
  local fstype="" mode=""
  fstype="$(findmnt -no FSTYPE -T "$SCRIPT_DIR" 2>/dev/null || true)"
  mode="$(stat -c '%a' "$SCRIPT_DIR" 2>/dev/null || true)"
  local is_shared=0 is_gw=0
  case "$fstype" in
    virtiofs|9p|fuse*|nfs*|cifs|smb3|vboxsf) is_shared=1 ;;
  esac
  if [[ -n "$mode" ]] && (( (8#${mode} & 0022) != 0 )); then
    is_gw=1
  fi
  if (( is_shared || is_gw )); then
    warn "HOST↔VM TRUST BOUNDARY: running on physical host from ${SCRIPT_DIR} (fs=${fstype:-local}, mode=${mode:-?})."
    warn "  If this directory is shared RW with a guest VM, prefer running host deploy/harden"
    warn "  from a local 0700 clone (e.g. ~/.local/src/dotfiles) after reviewing git diff."
  fi
}

# Distro guard: Debian 12+ only. Reading /etc/os-release is canonical.
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
else
  die "/etc/os-release missing — cannot identify distro."
fi
if [[ "${ID:-}" != "debian" ]]; then
  die "Unsupported distro: ID=${ID:-unknown}. This script supports Debian 12+ only."
fi
DEB_MAJOR="${VERSION_ID%%.*}"
if [[ -z "$DEB_MAJOR" ]] || (( DEB_MAJOR < 12 )); then
  die "Unsupported Debian version: ${VERSION_ID:-unknown}. Need Debian 12 or newer."
fi
log "Debian ${VERSION_ID:-?} (${VERSION_CODENAME:-?}) detected"

ensure_sudo() {
  # Reuse an already-running keepalive loop from an earlier stage.
  if [[ -n "${SUDO_KEEPALIVE_PID:-}" ]] && kill -0 "$SUDO_KEEPALIVE_PID" 2>/dev/null; then
    return 0
  fi
  # Fast path: NOPASSWD already grants access — no TTY, no keepalive needed.
  if sudo -n true 2>/dev/null; then
    return 0
  fi
  # Otherwise prime creds once so subsequent calls don't reprompt mid-run.
  # `sudo -v` needs a TTY when `Defaults use_pty` is set, which is the
  # default on Ubuntu/Debian — so this path only works in interactive runs.
  sudo -v || die "sudo authentication failed (configure NOPASSWD or run interactively)."
  # BOUNDED + PARENT-DEATH keepalive:
  #   • Bounded: SUDO_KEEPALIVE_MINUTES (default 90) caps the worst-case
  #     duration even if every signal-trap fails.
  #   • 25-second cadence: safely refreshes before hardened `timestamp_timeout=1`
  #     (60 s) + `tty_tickets` expires during long apt/app/nvim stages.
  #   • Parent-death: each iteration probes the parent PID with `kill -0`
  #     and exits immediately if the parent has died.
  local minutes="${SUDO_KEEPALIVE_MINUTES:-90}"
  local ticks=$(( minutes * 2 + 2 ))
  local _parent_pid=$$
  ( for _ in $(seq 1 "$ticks"); do
        kill -0 "$_parent_pid" 2>/dev/null || exit 0
        { sudo -n -v </dev/tty >/dev/null 2>&1 || sudo -n true 2>/dev/null; } || exit 0
        sleep 25
    done ) &
  SUDO_KEEPALIVE_PID=$!
  # Trap HUP/INT/TERM in addition to EXIT so common kill paths reap the child
  # immediately and (on hardened hosts) revoke the cached sudo ticket on exit.
  trap '[[ -n "${SUDO_KEEPALIVE_PID:-}" ]] && kill "$SUDO_KEEPALIVE_PID" 2>/dev/null || true; [[ -f /etc/dotfiles-hardened ]] && sudo -k 2>/dev/null || true' EXIT HUP INT TERM
}

drop_sudo_ticket() {
  if [[ -n "${SUDO_KEEPALIVE_PID:-}" ]]; then
    kill "$SUDO_KEEPALIVE_PID" 2>/dev/null || true
    SUDO_KEEPALIVE_PID=""
  fi
  sudo -k 2>/dev/null || true
}

# ============================================================
# Hardware / virtualization detection
# ============================================================
# Sets globals: VIRT_TYPE (hyperv|vm|physical), VM_HYPERVISOR (kvm/qemu/...
# or empty), GPU_VENDOR (nvidia|amd|intel|none).

detect_virt() {
  # Map systemd-detect-virt's output to our three coarse categories:
  #   • hyperv   — Microsoft Hyper-V / Azure (special Xorg config needed)
  #   • vm       — any other virt (kvm/qemu/vmware/vbox/xen/lxc/…)
  #   • physical — bare metal (only category that uses GPU drivers)
  # NOTE: systemd-detect-virt prints the type to stdout in ALL cases —
  # including "none" on bare metal — but EXITS NON-ZERO (1) when it finds
  # no virtualization.  So stdout is authoritative; the exit code is just a
  # found/not-found boolean.  A `|| echo none` fallback here is a trap: it
  # fires on the normal bare-metal exit-1 and appends a SECOND "none",
  # yielding the two-line string "none\nnone" that matches neither `none)`
  # nor `microsoft)` and falls through to `*) vm` — mislabeling physical
  # hardware as a VM.  Capture stdout, swallow the exit code, default to
  # "none" only when the output is genuinely empty (tool missing).
  local virt
  virt="$(systemd-detect-virt 2>/dev/null)" || true
  virt="${virt:-none}"
  VM_HYPERVISOR="$virt"
  case "$virt" in
    microsoft) VIRT_TYPE="hyperv" ;;
    none)      VIRT_TYPE="physical" ;;
    *)         VIRT_TYPE="vm" ;;
  esac

  # Cross-check via DMI: some Hyper-V images don't expose "microsoft" via
  # systemd-detect-virt but DO set the DMI vendor/product fields, so we
  # double-check those before declaring the box "physical".
  local vendor product
  vendor="$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null || echo)"
  product="$(cat /sys/class/dmi/id/product_name 2>/dev/null || echo)"
  if [[ "$VIRT_TYPE" == "physical" ]]; then
    if [[ "${vendor,,}" == *microsoft* || "${product,,}" == *"virtual machine"* ]]; then
      VIRT_TYPE="hyperv"; VM_HYPERVISOR="microsoft"
    fi
  fi
  DMI_VENDOR="$vendor"
  DMI_PRODUCT="$product"
}

ensure_detection_tools() {
  # Hardware detection runs BEFORE the base apt install, so on a pristine
  # Debian box `lspci` and `dmidecode` may not exist yet.  Without them
  # `detect_gpu` would mis-report `GPU_VENDOR=none` on an actual GPU box,
  # silently skipping driver install.  Bootstrap the two tiny detection
  # tools up front if they're missing.
  if ! command -v lspci >/dev/null 2>&1 || ! command -v dmidecode >/dev/null 2>&1; then
    if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
      log "Installing pciutils + dmidecode (needed for hardware detection) …"
      sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        pciutils dmidecode >"${LOG_DIR}/apt_detection_tools.log" 2>&1 || \
        warn "could not install detection tools — GPU detection may misread"
    else
      warn "detection tools missing and no sudo — GPU detection may misread"
    fi
  fi
}

detect_gpu() {
  # Inspect every PCI device whose class is VGA / 3D / Display and pick
  # the first vendor we recognise.  Order matters: we prefer
  # nvidia → amd → intel, since on a hybrid graphics laptop the
  # discrete GPU is usually the one we want drivers for.
  #
  # We match by VENDOR PCI ID (the 4-hex prefix in `[vendor:device]`),
  # NOT by vendor *name*, because the previous text match ('amd|ati')
  # falsely hit every line containing "compatible" — `lspci -nn` always
  # prints "VGA compatible controller", which contains the substring
  # "ati".  The vendor IDs are stable forever.
  #
  # Vendor IDs:  NVIDIA = 10de   AMD/ATI = 1002   Intel = 8086
  local pci
  pci="$(lspci -nn 2>/dev/null | grep -Ei 'vga|3d|display' || true)"
  GPU_RAW="$pci"
  if   echo "$pci" | grep -qE '\[10de:'; then GPU_VENDOR="nvidia"
  elif echo "$pci" | grep -qE '\[1002:'; then GPU_VENDOR="amd"
  elif echo "$pci" | grep -qE '\[8086:'; then GPU_VENDOR="intel"
  else                                        GPU_VENDOR="none"
  fi
}

classify_nvidia_gen() {
  # Map an NVIDIA GPU to "open" (Turing+) vs "proprietary" (Pascal-) by
  # its PCI device ID, which detect_gpu() captured into $GPU_RAW via
  # `lspci -nn`.  Format of a relevant line:
  #
  #   01:00.0 VGA compatible controller [0300]: NVIDIA Corporation
  #     GA102 [GeForce RTX 3090] [10de:2204] (rev a1)
  #
  # We pull the four-hex-digit device id after `10de:` and compare it
  # against 0x1E00.  Turing's first id is 0x1E02 (TU102); everything
  # numerically >= 0x1E00 in NVIDIA's allocation is Turing or newer.
  # Falls back to "proprietary" on any parse failure — strictly safer
  # than installing the open module on a GPU it doesn't support.
  local id_hex id_dec
  # `|| true` swallows grep's exit-1 on no match — set -o pipefail
  # would otherwise abort the whole script when this function is
  # unexpectedly called on a non-NVIDIA GPU_RAW.
  id_hex="$(echo "${GPU_RAW:-}" \
              | grep -oE '\[10de:[0-9a-fA-F]{4}\]' \
              | head -1 \
              | tr -d '[]' \
              | awk -F: '{print tolower($2)}' || true)"
  if [[ -z "$id_hex" ]]; then
    echo "proprietary"
    return
  fi
  id_dec=$(printf '%d' "0x${id_hex}" 2>/dev/null || echo 0)
  if (( id_dec >= 7680 )); then   # 0x1E00
    echo "open"
  else
    echo "proprietary"
  fi
}

detect_cpu() {
  # CPU vendor drives whether we install thermald (Intel-only thermal
  # daemon) — on AMD the dameon is a no-op, so we skip it to keep the
  # apt graph minimal.  /proc/cpuinfo is always present and parsable.
  local vendor
  vendor="$(awk -F: '/^vendor_id/ {gsub(/ /,"",$2); print $2; exit}' \
              /proc/cpuinfo 2>/dev/null)"
  case "${vendor:-}" in
    GenuineIntel) CPU_VENDOR="intel" ;;
    AuthenticAMD) CPU_VENDOR="amd"   ;;
    *)            CPU_VENDOR="other" ;;
  esac
}

print_hardware() {
  echo
  log "Detection summary"
  printf "    %-12s %s\n" "Virt type"   "$VIRT_TYPE"
  printf "    %-12s %s\n" "Hypervisor"  "${VM_HYPERVISOR:-n/a}"
  printf "    %-12s %s\n" "DMI vendor"  "${DMI_VENDOR:-unknown}"
  printf "    %-12s %s\n" "DMI product" "${DMI_PRODUCT:-unknown}"
  printf "    %-12s %s\n" "GPU vendor"  "$GPU_VENDOR"
  printf "    %-12s %s\n" "CPU vendor"  "${CPU_VENDOR:-unknown}"
  printf "    %-12s %s\n" "Desktop"     "${DESKTOP:-plasma}"
  if [[ -n "${GPU_RAW:-}" ]]; then
    while IFS= read -r line; do
      printf "    %-12s %s\n" "  PCI" "${line:0:90}"
    done <<<"$GPU_RAW"
  fi
  echo
}

# ============================================================
# Package lists  (kept in sync with vm_automation.py BASE_PACKAGES)
# ============================================================
BASE_PACKAGES=(
  # Terminal emulator (used as the default terminal under both desktops)
  alacritty
  # Fonts
  fonts-jetbrains-mono fonts-font-awesome
  fonts-material-design-icons-iconfont
  # GTK themes + icons (GTK apps run under either desktop)
  adwaita-icon-theme papirus-icon-theme
  # Web browser fallback — firefox-esr is kept as a guaranteed-present
  # baseline (Debian repo, no external keyring) in case install_librewolf
  # fails.  Primary browsers (LibreWolf + Mullvad Browser) are installed
  # by install_librewolf() and install_mullvad() in install_phase().
  # i3 keybindings: Mod+b → librewolf, Mod+Shift+b → mullvad-browser.
  firefox-esr
  # MPRIS media-key controller — same tool drives the i3 media scripts
  # and Plasma's media-key shortcuts.  Player-agnostic (Spotify, mpv,
  # Firefox, VLC, …).
  playerctl
  # WireGuard VPN — userland (`wg`, `wg-quick`).  Drop a config into
  # /etc/wireguard/<name>.conf and `sudo wg-quick up <name>`.  Kernel
  # module ships in modern Debian kernels, no DKMS needed.
  wireguard wireguard-tools
  # NetworkManager backbone — shared by both desktops.  The X11
  # `nm-applet` (network-manager-gnome) lives in DESKTOP_I3_PACKAGES;
  # Plasma uses `plasma-nm` in DESKTOP_PLASMA_PACKAGES instead.
  network-manager
  # Brightness control — works under both X11 and Wayland.
  brightnessctl
  # Network diagnostics + radio toggle.  `iw` exposes signal/bitrate/SSID
  # for low-level wifi troubleshooting (`iw dev wlan0 link`); `rfkill`
  # backs the XF86WLAN keybind that toggles the wireless radio.
  iw rfkill
  # Battery / power management.  TLP is the canonical ThinkPad win:
  # default profile drops idle power 20-40% with no user config.
  # `acpi` gives a one-line battery summary used by polybar's fallback;
  # `powertop` is on-demand only (run `sudo powertop` to audit drains).
  tlp tlp-rdw acpi powertop btop
  # Terminal stack
  tmux neovim zsh fzf ripgrep fd-find
  # build-essential = gcc + g++ + make + libc6-dev — required to compile
  # telescope-fzf-native and treesitter parsers
  build-essential
  nodejs npm
  # Shell tools
  rsync curl wget git htop fastfetch
  # Pretty CLI — conky-all is intentionally NOT in BASE_PACKAGES: it is
  # i3-only (DESKTOP_I3_PACKAGES).  Plasma uses the native securitypanel
  # widget, while the repo's pure-Python telemetry modules under
  # ~/.config/conky/ still deploy everywhere with zero conky binary needed.
  # eza: modern ls (icons + git status), aliased in .zshrc when present.
  # imagemagick: `convert` generates the blurred lock-screen wallpaper
  # (apply-theme.sh) and the i3 lock overlay.
  bat grc net-tools lm-sensors iproute2 eza imagemagick
  # jq — required by every scripts/install-methods/*.sh adapter to
  # parse the manifest JSON the dispatcher hands them.  Must land
  # before the apps stage runs (stage 3 of 5) — that's why it's in
  # BASE_PACKAGES alongside the other shell tools rather than tucked
  # into a per-adapter check.
  jq
  # Detection helpers
  pciutils dmidecode
  # Firmware updates via LVFS — `fwupdmgr refresh && fwupdmgr get-updates`
  # surfaces vendor BIOS/EC updates on Lenovo / Dell / Framework /
  # Gigabyte / etc.  Installing the package alone has no effect; it's
  # the user's call whether to actually apply pending updates.  Tiny
  # package, harmless in a VM.
  fwupd
  # Storage health monitoring & real-time defense utilities:
  #   smartmontools — `smartctl -a /dev/sdX` reports SMART attributes.
  #   nvme-cli      — `nvme list`, `nvme smart-log /dev/nvmeXn1`.
  #   pipewire-bin  — `pw-dump` for the live CAPTURE mic/cam/screen spy row.
  #   debsums       — deep Debian package binary verification follow-up.
  #   libnotify-bin — `notify-send` for edge-triggered fullscreen OSD alerts.
  smartmontools nvme-cli pipewire-bin debsums libnotify-bin
  # direnv — auto-loads a per-directory environment when you `cd` into
  # a project.  Paired with `nix-direnv` (installed by install_nix
  # later) this turns `flake.nix` files into transparent dev shells.
  direnv
  # Archive tools — Mason needs `unzip` to extract clangd's release zip.
  unzip
  # X11 utilities — useful as diagnostics under Plasma too (xprop /
  # xwininfo work against Xwayland clients).
  x11-utils
  # FUSE 2 runtime for AppImages (e.g. Obsidian) on Debian 13 (trixie).
  libfuse2t64
  python3-tomlkit  # for scripts/refresh-pins.sh format-preserving TOML edits
  # Layered OS/hardware defense-in-depth stack:
  #   bubblewrap + apparmor(-utils) — unprivileged app sandbox & MAC profiles
  #   nftables                      — standalone RFC1918 lateral-pivot guard
  #   usbguard                      — kernel USB authorization (BadUSB defense)
  #   libpam-u2f + pamu2fcfg        — hardware-touch YubiKey sudo enforcement
  #   mokutil + sbsigntool + openssl — Secure Boot MOK signing + kernel lockdown
  bubblewrap apparmor apparmor-utils nftables usbguard
  libpam-u2f pamu2fcfg mokutil sbsigntool openssl
)

# HEADLESS_PACKAGES — installed on --profile=headless / --profile=dev-server
# (--desktop=headless). Full shell + security telemetry + storage/pkg audit
# stack with ZERO X11, Wayland, browser, or GUI desktop bloat.
HEADLESS_PACKAGES=(
  tmux neovim zsh fzf ripgrep fd-find bat grc eza jq
  btop htop fastfetch rsync curl wget git unzip
  iproute2 net-tools lm-sensors pciutils dmidecode
  smartmontools nvme-cli debsums wireguard-tools
  direnv python3-tomlkit
  bubblewrap apparmor apparmor-utils nftables usbguard
  libpam-u2f pamu2fcfg mokutil sbsigntool openssl
)

# DEV_SERVER_PACKAGES — layered on top of HEADLESS_PACKAGES for
# --profile=dev-server (compilers, language runtimes, debugging tools).
DEV_SERVER_PACKAGES=(
  build-essential nodejs npm python3-venv python3-pip
  gdb strace lsof
)

# DESKTOP_I3_PACKAGES — installed only when DESKTOP=i3.
# X11 server + WM + compositor + bar + launcher + notifications + DM +
# lockscreen + file manager + pulseaudio audio stack.  Plasma users
# don't get any of these — KWin/Plasma/sddm/dolphin/kscreenlocker
# from DESKTOP_PLASMA_PACKAGES replace them.
DESKTOP_I3_PACKAGES=(
  # X server + display infrastructure
  xorg xserver-xorg x11-xserver-utils xinit xvfb dbus-x11
  # WM + compositor + bar + launcher + X11 telemetry overlay (all i3/X11-only)
  i3 polybar picom rofi conky-all
  # Notifications
  dunst libnotify-bin
  # Display manager
  lightdm lightdm-gtk-greeter lightdm-gtk-greeter-settings
  # Wallpaper + screenshots
  feh scrot
  # GTK theming UI
  lxappearance
  # File manager + X11 network-applet (tray)
  thunar gvfs network-manager-gnome
  # Audio (PulseAudio + GTK mixer UI)
  pulseaudio pavucontrol
  # X11-only utilities + lockscreen
  numlockx arandr xclip xdotool
  i3lock xss-lock imagemagick python3-pil
  # WM diagnostics
  wmctrl
)

# DESKTOP_PLASMA_PACKAGES — installed only when DESKTOP=plasma.
# Wayland-native KDE Plasma 6 stack with SDDM, PipeWire audio, Qt
# Wayland support, and a small set of native KDE apps that integrate
# via KIO/KWallet.  Plasma's panel + KNotifications + KRunner +
# kscreenlocker replace polybar/dunst/rofi/i3lock — none of those
# X11 packages are installed on this path.
#
# NOT included — KWin tiling scripts (Polonium / Bismuth / Krohnkite).
# Polonium is the actively-maintained i3-style tiling KWin script for
# Plasma 6, but as of Debian Trixie it is NOT packaged in apt
# (`apt-cache search ^polonium` returns nothing; Bismuth was dropped
# during the Plasma 5→6 transition).  We deliberately do NOT pull in
# a tiling layer from a third-party source (KDE Store ZIP, GitHub
# release tarball) because:
#   • There's no signed-package update path — drift between users.
#   • Polonium claims Meta+H/V/F/M/etc., which collides with our
#     Meta+1..4 / Meta+Q / Meta+Return / Meta+. bindings and would
#     either re-fight the kglobalaccel conflict resolver every
#     session or silently demote our keys.
#   • The cyberpunk dotfiles already give an i3-flavoured workflow
#     via four virtual desktops + Meta-prefix hotkeys; floating
#     window placement is the only piece that differs from i3.
# If a future Debian release ships Polonium, add it here and document
# which Meta+ keys it claims by default in readme/plasma.md.
DESKTOP_PLASMA_PACKAGES=(
  # Core Plasma 6 desktop.  Both compositor backends are installed:
  #   • kwin-wayland — the default + headline target (NVIDIA + multi-
  #                    monitor + high-refresh).
  #   • kwin-x11     — fallback when KMS is unreliable.  Specifically:
  #                    - Hyper-V Generation 2 VMs without Enhanced
  #                      Session work-around
  #                    - VirtualBox with default VBoxVGA (no KMS)
  #                    - Older Intel/AMD iGPUs (pre-Skylake/Vega)
  #                    Without kwin-x11 installed, /usr/share/xsessions/
  #                    plasmax11.desktop is listed in SDDM but launching
  #                    it fails (no compositor).  Small download, big UX
  #                    payoff for VM users.
  plasma-desktop plasma-workspace plasma-workspace-data plasma-widgets-addons
  kwin-wayland kwin-x11 kwin-style-breeze
  # Display manager (replaces lightdm)
  sddm sddm-theme-breeze
  # Wayland support — Xwayland for legacy X11 apps (incl. conky), Qt
  # Wayland platform plugin for Qt apps.
  xwayland qt6-wayland
  # PipeWire audio stack — pipewire-pulse provides the pulseaudio
  # client-library shim, so existing pulseaudio clients (pactl, mpv,
  # firefox) keep working.  apt's Conflicts/Replaces resolution will
  # remove pulseaudio when this set lands.
  pipewire pipewire-pulse wireplumber pavucontrol-qt
  # Wayland clipboard CLI (wl-copy / wl-paste) — replaces xclip
  wl-clipboard
  # Screenshot tool (KWin-integrated) — replaces scrot
  kde-spectacle
  # Native KDE apps — light footprint; integrate with KIO/KWallet.
  konsole dolphin kwallet6 polkit-kde-agent-1
  # Lock screen daemon — replaces i3lock.
  kde-config-screenlocker
  # plasma-apply-* live here; used by config/plasma/apply-theme.sh.
  kde-cli-tools
  # kdialog — rendering target for config/plasma/cheatsheet.sh (the
  # Meta+/ "cyberpunk hotkey cheatsheet" popup that lists our shipped
  # global shortcuts).  Not in kde-cli-tools on Debian Trixie (it
  # ships as its own package).  cheatsheet.sh degrades to a terminal
  # printout if kdialog is missing, so install doesn't hard-fail —
  # but the popup UX requires this package.
  kdialog
  # qdbus6 binary — apply-theme.sh uses it to send a plasma-script over
  # the org.kde.plasmashell D-Bus interface to set panel height +
  # autohide.  Without it, the panel-resize step is skipped silently
  # and the user gets the default 44 px taskbar.
  qdbus-qt6
  # python3-dbus — apply-theme.sh batches every kglobalaccel
  # setShortcut call through config/plasma/kga_push.py, which opens
  # ONE D-Bus session connection and drives every setShortcut down it.
  # The previous implementation forked dbus-send 17 times per session
  # start (~170 ms wall clock); the Python helper is ~25-35 ms.  If
  # python3-dbus is missing, apply-theme.sh falls back to the legacy
  # dbus-send loop transparently, so install does not hard-fail — but
  # the fast path requires this package.
  python3-dbus
  # kquitapp6 / kstart6 live in libkf6dbusaddons-bin on Debian Trixie
  # (NOT in kde-cli-tools — the Debian split surprises plasma users
  # coming from Arch).  apply-theme.sh uses them to live-reload
  # kglobalaccel after writing kglobalshortcutsrc, so the new
  # Meta+1..4 / Meta+Return bindings take effect without a logout.
  libkf6dbusaddons-bin
  # kwriteconfig6 — used by deploy_phase to MERGE our shipped
  # kglobalshortcutsrc keys into the user's existing one (rather than
  # overwriting and nuking the dozens of plasma factory bindings the
  # user actively relies on: volume keys, media keys, Sleep, KRunner).
  # It also drives a few other surgical config touches in apply-theme.
  # Already pulled in transitively by powerdevil's dep chain on most
  # systems, but listing it explicitly guards against future split.
  libkf6config-bin
  # UPower — registers the org.freedesktop.UPower D-Bus service that
  # powerdevil queries for battery + lid + adapter state.  Critically,
  # `powerdevil` does NOT Recommends: upower (it Recommends:
  # power-profiles-daemon — which we explicitly DO NOT want, because it
  # conflicts with TLP), so apt's --no-install-recommends doesn't help
  # and the dependency must be listed by name.  Without UPower the
  # symptoms on a T14 (or any laptop) are:
  #   • Battery widget shows "no batteries detected"
  #   • Lid-close action does nothing
  #   • Screen never blanks / suspends on idle
  #   • powerdevil's journal floods with "org.freedesktop.UPower was
  #     not provided by any .service files"
  # No-op on the desktop (3080 Ti box) — UPower happily reports an
  # empty device list when there's no battery, and the AC-adapter info
  # it provides is still useful for sleep events.
  upower
  # Wallpaper fallback — deploy_phase calls generate_wallpaper.py when
  # the network download fails.  python3-pil (Pillow) is needed on both
  # desktop paths; on i3 it's already in DESKTOP_I3_PACKAGES.
  python3-pil
  # Theming — Plasma side + GTK app integration so firefox / thunderbird
  # / GIMP etc. render with the active Plasma color scheme rather than
  # falling back to plain Adwaita.
  breeze breeze-cursor-theme breeze-icon-theme kf6-breeze-icon-theme
  breeze-gtk-theme kde-config-gtk-style
  # System monitor (Plasma-native, replaces polybar CPU/mem modules)
  plasma-systemmonitor
  # Plasma system-tray applets — network + audio.
  plasma-nm plasma-pa
  # CRITICAL Recommends of plasma-desktop that --no-install-recommends
  # in apt_install drops.  Without these, the user gets a broken-feeling
  # Plasma install:
  #   • systemsettings    — the actual System Settings application.
  #                          Without it there is NO GUI for any Plasma
  #                          config.  Mandatory.
  #   • kscreen           — display-config KCM in System Settings.
  #                          Without it the user cannot set monitor
  #                          refresh rate / scale / position / arrangement
  #                          (kscreen-doctor CLI is the only fallback).
  #                          This is the headline 3080 Ti use case —
  #                          mandatory.
  #   • powerdevil        — power management daemon.  Battery widget,
  #                          lid action, suspend-on-idle, screen-blank
  #                          timeout — all gone without it.  Mandatory
  #                          on laptops (T14); useful on desktops.
  #   • kde-config-sddm   — System Settings → SDDM page.  Configure
  #                          autologin / session default / theme via GUI.
  #   • xdg-desktop-portal-kde — portal API so Flatpak + GTK file
  #                          dialogs use the Plasma file picker /
  #                          screenshot picker / file open native UI.
  #   • kinfocenter       — System Settings → About this system.  Quick
  #                          NVIDIA driver version / OpenGL / Vulkan
  #                          info — handy 3080 Ti diagnostics.
  #   • bluedevil         — Bluetooth applet + KCM.  T14 needs it.
  #   • kio-extras        — Dolphin support for sftp:// / smb:// /
  #                          fish:// / mtp:// — remote file access.
  #   • ksshaskpass       — GUI prompt for SSH key passphrase via
  #                          kwallet.  No effect for keys without
  #                          passphrases; nice UX for keys with.
  systemsettings kscreen powerdevil kde-config-sddm
  xdg-desktop-portal-kde kinfocenter bluedevil kio-extras ksshaskpass
)

# Driver / agent packages by detected category
#
# Two Nvidia kernel-module paths:
#   • "open"        — Turing (RTX 20-series, GTX 16-series) and newer.
#                     Uses NVIDIA's open-source kernel module.  Required
#                     for KMS + Wayland on modern setups; preferred on
#                     X11 too.  Package: nvidia-open-kernel-dkms.
#   • "proprietary" — Maxwell, Pascal, Volta and older.  The open
#                     module does not support these GPUs at all.
#                     Package: nvidia-driver (legacy closed module).
# Generation is classified at install time by classify_nvidia_gen()
# from the PCI device ID — no static array of GPU names to maintain.
#
# In addition, on physical NVIDIA boxes we install a gaming + workstation
# userland (NVIDIA_PACKAGES_GAMING) — see comments on that array.
# Latest official NVIDIA Debian 13 repository (Turing+ open kernel module,
# 590+/620+ with Wayland Explicit Sync & native Linux 6.12+ DKMS support):
# `nvidia-open` pulls `nvidia-kernel-open-dkms`, `nvidia-driver` (which
# Provides/Conflicts `nvidia-suspend-common`), `nvidia-driver-cuda` (which
# Provides/Conflicts `nvidia-smi` and pulls `nvidia-persistenced`), and
# `nvidia-settings`.  Passing standalone `nvidia-smi` or `nvidia-suspend-common`
# alongside `nvidia-open` conflicts in APT 3.0, so keep this list minimal.
NVIDIA_PACKAGES_UPSTREAM_OPEN=(
  nvidia-open libnvidia-egl-wayland1
)
# Fallback Debian 13 stock 550 open-kernel stack (`--debian-nvidia`,
# non-trixie releases, or offline installs without the NVIDIA repo index).
NVIDIA_PACKAGES_OPEN=(
  nvidia-open-kernel-dkms nvidia-driver-libs nvidia-settings
  nvidia-smi nvidia-suspend-common libnvidia-egl-wayland1
)
NVIDIA_PACKAGES_PROP=(nvidia-driver nvidia-settings nvidia-suspend-common libnvidia-egl-wayland1)

# Gaming + workstation userland for NVIDIA on physical hardware.
# Requires i386 multiarch (enable_i386_arch); driver_packages_for()
# refuses to add this list otherwise so apt doesn't fail on :i386 deps.
#
# What each piece does:
#   - nvidia-driver-libs:i386      32-bit libGL/libEGL/Vulkan ICD —
#                                  REQUIRED for Steam, Proton, Wine,
#                                  DXVK/VKD3D, and any 32-bit game.
#   - libvulkan1 / libvulkan1:i386 native + 32-bit Vulkan loader.
#   - mesa-vulkan-drivers          software Vulkan (lavapipe) — used as
#   - mesa-vulkan-drivers:i386     a fallback by Vulkan loaders so that
#                                  non-NVIDIA Vulkan-only apps don't
#                                  fail to find ANY ICD.
#   - vulkan-tools                 vulkaninfo / vkcube — diagnostics.
#   - nvidia-vaapi-driver          NVDEC → VA-API shim.  Lets Firefox,
#                                  Chromium, mpv hardware-decode H.264,
#                                  HEVC, AV1 on the GPU instead of CPU.
#                                  Cuts CPU usage on YouTube to 1-2%.
#   - firmware-misc-nonfree        misc firmware (occasional NVIDIA
#                                  microcode requires this).
#   - libgl1-mesa-dri:i386         32-bit Mesa GL — DRI fallback for
#                                  apps that bypass libGLX_nvidia.
#
# We deliberately do NOT install:
#   - nvidia-cuda-toolkit          large; opt in with --cuda.
#   - steam-installer              Debian's Steam launcher; opt in with
#                                  --steam (you may prefer Flatpak).
NVIDIA_PACKAGES_GAMING=(
  nvidia-driver-libs:i386
  nvidia-vulkan-icd nvidia-vulkan-icd:i386
  libnvidia-allocator1:i386
  libvulkan1 libvulkan1:i386
  mesa-vulkan-drivers mesa-vulkan-drivers:i386
  libgl1-mesa-dri:i386
  vulkan-tools
  mesa-utils                # glxinfo / glxgears for OpenGL diagnostics
  nvidia-vaapi-driver
  firmware-misc-nonfree
)
NVIDIA_PACKAGES_UPSTREAM_CUDA=(cuda-toolkit)
NVIDIA_PACKAGES_CUDA=(nvidia-cuda-toolkit)
# steam-installer pulls in 32-bit deps automatically.  gamemode is the
# Feral Interactive daemon that auto-tunes CPU governor + I/O priority
# when a launched process calls into libgamemode (Steam Proton honors it
# via the `gamemoderun %command%` launch wrapper) — meaningful FPS
# uplift on Ryzen + Nvidia gaming setups, no-op when nothing's calling
# in.  Bundling with --steam since both are gaming-tier packages.
NVIDIA_PACKAGES_STEAM=(steam-installer gamemode)
AMD_PACKAGES=(firmware-amd-graphics libdrm-amdgpu1 mesa-va-drivers
              xserver-xorg-video-amdgpu firmware-misc-nonfree)
# Intel (T14 iGPU and similar):
#   • intel-media-va-driver  — VA-API driver for Gen8+ iGPUs (UHD/Iris
#     Xe).  Was named `intel-media-va-driver-non-free` in Debian 12;
#     renamed and moved to `main` in Debian 13.  Required for hardware
#     video decode/encode in mpv, Firefox (with VA-API enabled), etc.
#   • i965-va-driver         — Legacy Gen3-Gen7 iGPUs.  Cheap to add
#                              and harmless on newer hardware.
#   • xserver-xorg-video-intel — Xorg DDX driver.  Optional on modern
#                              kernels (modesetting works), but having
#                              it lets users opt in via Xorg.conf.
#   • firmware-misc-nonfree  — Intel iGPU firmware blobs (needed for
#                              full functionality on many SKUs).
#                              Lives in non-free-firmware.
#   • intel-microcode        — CPU microcode updates (Spectre/Meltdown
#                              mitigations etc.).  Lives in
#                              non-free-firmware.
INTEL_PACKAGES=(intel-media-va-driver i965-va-driver
                xserver-xorg-video-intel firmware-misc-nonfree)
HYPERV_PACKAGES=(hyperv-daemons)
QEMU_PACKAGES=(qemu-guest-agent spice-vdagent xserver-xorg-video-qxl)
VMWARE_PACKAGES=(open-vm-tools open-vm-tools-desktop xserver-xorg-video-vmware)
VBOX_PACKAGES=(virtualbox-guest-utils virtualbox-guest-x11)

# Per-CPU-vendor packages.  Two distinct concerns here:
#
#   1. CPU MICROCODE (security-critical, every physical machine).
#      Installs Spectre/Meltdown mitigations + post-release CPU bug
#      fixes (Zenbleed, Reptar, Downfall, etc.) loaded by the kernel
#      at early boot.  Decoupled from GPU vendor — a Ryzen 3950x +
#      RTX 3080 Ti box still needs amd64-microcode even though
#      GPU_VENDOR=nvidia.  Lives in non-free-firmware.
#
#   2. Thermal/power daemons (Intel-only).  thermald reads MSRs that
#      only exist on Intel CPUs; on AMD it's a no-op so we skip it.
#      Pointless inside a VM (no hardware thermals exposed).
INTEL_CPU_MICROCODE=(intel-microcode)
AMD_CPU_MICROCODE=(amd64-microcode)
INTEL_CPU_PACKAGES=(thermald)

# ============================================================
# Install phase
# ============================================================
apt_update() {
  log "apt update …"
  sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq \
    >"${LOG_DIR}/apt_update.log" 2>&1 \
    || { tail -20 "${LOG_DIR}/apt_update.log"; die "apt update failed"; }
}

apt_install() {
  local label="$1"; shift
  local pkgs=("$@")
  local p
  for p in "${pkgs[@]}"; do
    # Empty-string element = caller bug (e.g. mapfile captured the blank
    # line printf emits for an empty array).  apt 3.0 rejects "" with
    # `E: Unable to locate package` — fail loud here, not inside apt.
    [[ -n "$p" ]] || { err "apt_install '${label}': empty package name in list (caller bug) — refusing to run apt with \"\""; return 1; }
  done
  [[ ${#pkgs[@]} -eq 0 ]] && return 0
  log "Installing ${label} (${#pkgs[@]} packages) …"
  if sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
       --no-install-recommends "${pkgs[@]}" \
       >"${LOG_DIR}/apt_install_${label}.log" 2>&1; then
    ok "${label} installed"
  else
    tail -30 "${LOG_DIR}/apt_install_${label}.log"
    err "${label} install failed — see ${LOG_DIR}/apt_install_${label}.log"
    return 1
  fi
}

enable_i386_arch() {
  # Steam, Proton, Wine, and most older Linux-native games are 32-bit.
  # On Debian, multiarch is opt-in: i386 packages are only resolvable
  # after `dpkg --add-architecture i386` and a subsequent `apt update`.
  # We do this BEFORE apt_update so the index already lists i386
  # candidates by the time the gaming-userland install runs.
  #
  # Idempotent: dpkg --print-foreign-architectures lists what's already
  # active, so we no-op on re-runs.
  if dpkg --print-foreign-architectures 2>/dev/null \
       | grep -qx 'i386'; then
    ok "i386 multiarch already enabled"
    return 0
  fi
  log "Adding i386 multiarch (Steam, 32-bit Vulkan/GL libs) …"
  sudo dpkg --add-architecture i386 \
    && ok "i386 architecture added (apt_update will refresh the index)" \
    || { warn "dpkg --add-architecture i386 failed"; return 1; }
}

reconcile_apt_sources() {
  # Reconcile /etc/apt/sources.list.d/ without editing /etc/apt/sources.list
  # or debian.sources in place:
  #   • ensure-nonfree — adds ONLY missing contrib/non-free/non-free-firmware
  #                      components to dotfiles-non-free.sources (or deletes it
  #                      when base sources already cover them) + deduplicates
  #                      redundant legacy .list / extrepo_*.sources files.
  #   • dedupe-only    — heals any overlapping dotfiles-non-free.sources and
  #                      retires duplicate legacy .list files without adding
  #                      new repositories.
  # Runs an unprivileged --check first (/etc/apt sources are 0644) so an
  # already-clean host needs zero sudo calls.
  local mode="${1:-dedupe-only}"
  local reconciler="${SCRIPTS_DIR}/lib/apt-sources-reconcile.py"
  if [[ ! -f "$reconciler" ]]; then
    warn "apt-sources-reconcile.py missing at ${reconciler}"
    return 1
  fi

  local codename="${VERSION_CODENAME:-}"
  if [[ -z "$codename" ]]; then
    codename="$(. /etc/os-release 2>/dev/null && echo "${VERSION_CODENAME:-}")"
  fi
  if [[ "$mode" == "ensure-nonfree" && -z "$codename" ]]; then
    warn "could not determine Debian codename; refusing to write apt drop-in"
    return 1
  fi

  local check_rc=0
  /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc \
    "$reconciler" --mode="$mode" --codename="$codename" --check >/dev/null 2>&1 \
    || check_rc=$?
  if (( check_rc == 0 )); then
    if [[ "$mode" == "ensure-nonfree" ]]; then
      ok "apt sources verified (non-free reconciled, zero duplicates)"
    else
      ok "apt sources verified (zero duplicate entries)"
    fi
    return 0
  elif (( check_rc != 10 )); then
    warn "apt source reconciliation check failed (rc=${check_rc})"
    return 1
  fi

  log "Reconciling /etc/apt/sources.list.d/ (${mode}) …"
  sudo /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc \
    "$reconciler" --mode="$mode" --codename="$codename"
}

enable_nonfree() {
  # Enable contrib + non-free + non-free-firmware as an additive, zero-overlap
  # deb822-format drop-in at /etc/apt/sources.list.d/dotfiles-non-free.sources.
  # Required for nvidia-driver and some firmware blobs.
  #
  # Why a drop-in instead of editing /etc/apt/sources.list in place:
  #   • Debian 13's installer can produce either legacy `.list` or modern
  #     `.sources` (deb822) base files; computing only the missing per-suite
  #     components avoids `W: Target ... is configured multiple times` across
  #     both http:// and https:// mirrors while never modifying base config.
  #   • If base sources already provide contrib + non-free + non-free-firmware
  #     for every suite, any stale dotfiles-non-free.sources is removed.
  #   • Auto-prune of old *.bak.* (created by the previous in-place edit)
  #     keeps things tidy after upgrade.
  sudo find /etc/apt -maxdepth 2 -name '*.bak.*' -mtime +30 -delete \
    2>/dev/null || true

  reconcile_apt_sources ensure-nonfree
}

# Official NVIDIA Debian 13 (Trixie) repository signing-key fingerprint pin.
# Extracted from:
#   https://developer.download.nvidia.com/compute/cuda/repos/debian13/x86_64/cuda-keyring_1.1-1_all.deb
# Tracked ASCII-armored keyring lives at:
#   config/system/etc/apt/keyrings/nvidia-cuda-keyring.asc
# Override at runtime if NVIDIA rotates the Debian 13 signing key:
#   NVIDIA_CUDA_KEY_FINGERPRINT=<new-fp> ./local_setup.sh install --plasma --nvidia
NVIDIA_CUDA_KEY_FINGERPRINT="${NVIDIA_CUDA_KEY_FINGERPRINT:-02182E60104FCDC26EAE1B8597A5D4CB8793F200}"
DOTFILES_NVIDIA_SOURCE="${DOTFILES_NVIDIA_SOURCE:-official}"

ensure_nvidia_official_repo() {
  # Configure NVIDIA's official signed Debian 13 repository on physical
  # Turing+ (RTX 20/30/40/50) amd64 hosts so `nvidia-open` delivers the
  # latest official Wayland Explicit Sync (555+/620+) drivers instead of
  # Debian 13's frozen 550.163.01 stack.
  #
  # Pre-Turing GPUs (Maxwell/Pascal/Volta) stay on Debian's 550 proprietary
  # stack because NVIDIA 590+/620+ dropped closed-kernel support for them.
  [[ "$VIRT_TYPE" == "physical" && "$GPU_VENDOR" == "nvidia" && "$NO_DRIVERS" != 1 ]] || return 0

  local src_file=/etc/apt/sources.list.d/nvidia-cuda.sources
  local pin_file=/etc/apt/preferences.d/50-dotfiles-nvidia-cuda

  if [[ "${DOTFILES_NVIDIA_SOURCE:-official}" == "debian" ]]; then
    sudo rm -f "$src_file" "$pin_file" 2>/dev/null || true
    log "DOTFILES_NVIDIA_SOURCE=debian (--debian-nvidia) — using Debian archive NVIDIA packages"
    return 0
  fi

  local gen arch codename
  gen="$(classify_nvidia_gen)"
  if [[ "$gen" != "open" ]]; then
    log "Pre-Turing NVIDIA GPU (${gen}) — keeping Debian archive proprietary driver"
    return 0
  fi
  arch="$(dpkg --print-architecture 2>/dev/null || true)"
  codename="${VERSION_CODENAME:-}"
  [[ -z "$codename" ]] && codename="$(. /etc/os-release 2>/dev/null && echo "${VERSION_CODENAME:-}")"
  if [[ "$arch" != "amd64" || "$codename" != "trixie" ]]; then
    log "NVIDIA official debian13/x86_64 repo skipped (arch=${arch:-?}, suite=${codename:-?})"
    return 0
  fi

  # Verify the tracked NVIDIA keyring inside a root-only 0700 /run directory
  # (exact 1 primary key matching $NVIDIA_CUDA_KEY_FINGERPRINT) before installing.
  local keyring_src="${DOTFILES_DIR}/system/etc/apt/keyrings/nvidia-cuda-keyring.asc"
  if [[ ! -f "$keyring_src" ]]; then
    warn "tracked NVIDIA keyring missing at ${keyring_src} — falling back to Debian archive"
    return 1
  fi
  if ! sudo bash -c '
set -euo pipefail
src="$1"; want="$2"
d="$(mktemp -d /run/dotfiles-keyring.XXXXXX)"
trap "rm -rf \"\$d\"" EXIT
chmod 0700 "$d"
cp -- "$src" "$d/keyring.asc"
fps="$(gpg --show-keys --with-colons "$d/keyring.asc" 2>/dev/null | awk -F: "/^pub:/ {p=1; next} /^sub:/ {p=0} /^fpr:/ && p {print \$10; p=0}")"
nkeys="$(printf "%s\n" "$fps" | grep -c .)"
[[ "$nkeys" -eq 1 && "$fps" == "$want" ]]
install -D -m 0644 -o root -g root "$d/keyring.asc" /etc/apt/keyrings/nvidia-cuda-keyring.asc
' _ "$keyring_src" "$NVIDIA_CUDA_KEY_FINGERPRINT"; then
    err "NVIDIA keyring fingerprint check failed (expected ${NVIDIA_CUDA_KEY_FINGERPRINT}) — refusing to add repo"
    return 1
  fi

  # Detect whether NVIDIA's official Debian 13 repo is ALREADY configured as an
  # enabled, valid-keyring deb source in another apt file (e.g.
  # cuda-debian13-x86_64.list from cuda-keyring) so we never create duplicates
  # and are never fooled by a disabled (`Enabled: no`) stanza or debian12 list.
  local existing_other=0
  if /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - "${SCRIPTS_DIR}/lib/apt-sources-reconcile.py" "$src_file" <<'PYEOF'
import importlib.util, sys
from pathlib import Path

reconciler_path, skip_file = Path(sys.argv[1]), Path(sys.argv[2]).resolve()
spec = importlib.util.spec_from_file_location("asr", str(reconciler_path))
asr = importlib.util.module_from_spec(spec)
sys.modules["asr"] = asr
spec.loader.exec_module(asr)

want_norm = "developer.download.nvidia.com/compute/cuda/repos/debian13/x86_64"
candidates = [Path("/etc/apt/sources.list")]
parts_dir = Path("/etc/apt/sources.list.d")
if parts_dir.is_dir():
    candidates.extend(sorted(parts_dir.iterdir()))

for fp in candidates:
    if not fp.is_file() or fp.name.startswith("."):
        continue
    try:
        if fp.resolve() == skip_file:
            continue
    except OSError:
        continue
    if fp.suffix == ".sources":
        entries = asr._parse_sources_file(fp)
    elif fp.suffix == ".list" or fp.name == "sources.list":
        entries = asr._parse_list_file(fp)
    else:
        continue
    for e in entries:
        if e.pkg_type == "deb" and e.keyring_ok and e.norm_uri == want_norm:
            raise SystemExit(0)
raise SystemExit(1)
PYEOF
  then
    existing_other=1
  fi

  if (( existing_other )); then
    sudo rm -f "$src_file" 2>/dev/null || true
    ok "NVIDIA official apt repository already configured (preserving existing source)"
  else
    cat <<'EOF' | sudo install -D -m 0644 -o root -g root /dev/stdin "$src_file"
# Managed by local_setup.sh (ensure_nvidia_official_repo).
# Official NVIDIA Debian 13 repository (latest Wayland explicit-sync open drivers).
Types: deb
URIs: https://developer.download.nvidia.com/compute/cuda/repos/debian13/x86_64/
Suites: /
Signed-By: /etc/apt/keyrings/nvidia-cuda-keyring.asc
EOF
    ok "configured NVIDIA official Debian 13 apt repository (${src_file})"
    reconcile_apt_sources dedupe-only || true
  fi

  # Pin NVIDIA's official repository at 995 so it overrides Debian's frozen
  # 550 stack even on hosts with APT::Default-Release "trixie" (990) alongside
  # backports/testing, while keeping `dkms` on Debian's security-maintained
  # archive (100) and deferring to explicit `nvidia-driver-pinning-*` (1000).
  cat <<'EOF' | sudo install -D -m 0644 -o root -g root /dev/stdin "$pin_file"
# Managed by local_setup.sh (ensure_nvidia_official_repo).
# Keep DKMS tooling on Debian's security-maintained archive while preferring
# NVIDIA's signed Debian 13 driver packages even when APT::Default-Release (990)
# is active, without overriding explicit nvidia-driver-pinning-* pins (1000).
Package: dkms dh-dkms dkms-*
Pin: origin developer.download.nvidia.com
Pin-Priority: 100

Package: *
Pin: origin developer.download.nvidia.com
Pin-Priority: 995
EOF
  ok "configured ${pin_file} (NVIDIA repo priority 995; dkms kept on Debian archive)"
}

driver_packages_for() {
  # Echo the package list for the detected GPU + virt + CPU combo.
  local pkgs=()

  case "$GPU_VENDOR" in
    nvidia)
      # Ensure kernel headers for BOTH the latest kernel (linux-headers-amd64)
      # and the currently running kernel (if still in apt) are installed so
      # DKMS builds NVIDIA modules for every installed kernel before reboot.
      local hdr_meta=""
      case "$(uname -m)" in
        x86_64|amd64)  hdr_meta="linux-headers-amd64" ;;
        aarch64|arm64) hdr_meta="linux-headers-arm64" ;;
      esac
      if [[ -n "$hdr_meta" ]] && apt-cache show "$hdr_meta" >/dev/null 2>&1; then
        pkgs+=("$hdr_meta")
      fi
      local run_hdr="linux-headers-$(uname -r)"
      if ! dpkg -s "$run_hdr" >/dev/null 2>&1 && apt-cache show "$run_hdr" >/dev/null 2>&1; then
        pkgs+=("$run_hdr")
      fi

      # Guard against clobbering a standalone NVIDIA `.run` installer that
      # operates outside dpkg/apt (would trigger nvidia-installer-cleanup).
      if [[ -x /usr/bin/nvidia-uninstall ]] \
         && ! dpkg -l 'nvidia-open' 'nvidia-driver' 'nvidia-kernel-open-dkms' 'nvidia-open-kernel-dkms' 2>/dev/null | grep -q '^ii'; then
        warn "Standalone NVIDIA .run installation detected (/usr/bin/nvidia-uninstall) — skipping apt NVIDIA driver packages"
        break
      fi

      local gen; gen="$(classify_nvidia_gen)"
      # On Turing+ we prefer NVIDIA's official Debian 13 `nvidia-open` stack
      # (590+/620+ with Wayland Explicit Sync and native Linux 6.12+ DKMS)
      # whenever available in the apt index, falling back to Debian's stock
      # `nvidia-open-kernel-dkms` (550.x) when `--debian-nvidia` is set or
      # the official repo isn't indexed, and finally to proprietary `nvidia-driver`.
      local nv_open_cand="" using_upstream_nvidia=0
      nv_open_cand="$(apt-cache policy nvidia-open 2>/dev/null | awk '/Candidate:/ {print $2; exit}' || true)"
      if [[ "$gen" == "open" && "${DOTFILES_NVIDIA_SOURCE:-official}" != "debian" \
            && -n "$nv_open_cand" && "$nv_open_cand" != "(none)" ]]; then
        pkgs+=("${NVIDIA_PACKAGES_UPSTREAM_OPEN[@]}")
        using_upstream_nvidia=1
      elif [[ "$gen" == "open" ]] \
           && apt-cache show nvidia-open-kernel-dkms >/dev/null 2>&1; then
        pkgs+=("${NVIDIA_PACKAGES_OPEN[@]}")
      else
        if [[ "$gen" == "open" ]]; then
          warn "neither nvidia-open nor nvidia-open-kernel-dkms in apt index — falling back to proprietary"
        fi
        pkgs+=("${NVIDIA_PACKAGES_PROP[@]}")
      fi
      # Gaming + workstation userland — only on physical hardware,
      # only when i386 multiarch is actually enabled.  The :i386 deps
      # would otherwise fail with "package not found".  In a VM the
      # whole list is pointless (no GPU passthrough).
      if [[ "$VIRT_TYPE" == "physical" ]] \
         && dpkg --print-foreign-architectures 2>/dev/null \
              | grep -qx 'i386'; then
        pkgs+=("${NVIDIA_PACKAGES_GAMING[@]}")
        if [[ "${WANT_CUDA:-0}" == "1" ]]; then
          local cuda_cand=""
          cuda_cand="$(apt-cache policy cuda-toolkit 2>/dev/null | awk '/Candidate:/ {print $2; exit}' || true)"
          if (( using_upstream_nvidia )) && [[ -n "$cuda_cand" && "$cuda_cand" != "(none)" ]]; then
            pkgs+=("${NVIDIA_PACKAGES_UPSTREAM_CUDA[@]}")
          elif apt-cache show nvidia-cuda-toolkit >/dev/null 2>&1; then
            pkgs+=("${NVIDIA_PACKAGES_CUDA[@]}")
          fi
        fi
        if [[ "${WANT_STEAM:-0}" == "1" ]] \
           && apt-cache show steam-installer >/dev/null 2>&1; then
          pkgs+=("${NVIDIA_PACKAGES_STEAM[@]}")
        fi
      fi
      ;;
    amd)    pkgs+=("${AMD_PACKAGES[@]}") ;;
    intel)  pkgs+=("${INTEL_PACKAGES[@]}") ;;
  esac

  case "$VIRT_TYPE" in
    hyperv) pkgs+=("${HYPERV_PACKAGES[@]}") ;;
    vm)
      case "$VM_HYPERVISOR" in
        kvm|qemu)        pkgs+=("${QEMU_PACKAGES[@]}") ;;
        vmware)          pkgs+=("${VMWARE_PACKAGES[@]}") ;;
        oracle|virtualbox) pkgs+=("${VBOX_PACKAGES[@]}") ;;
      esac
      ;;
  esac

  # CPU microcode — install on every physical machine, keyed only on
  # CPU vendor.  This decouples it from GPU detection so e.g. a Ryzen
  # box with an Nvidia GPU still gets amd64-microcode.  Both packages
  # live in non-free-firmware, which enable_nonfree() turned on.
  if [[ "$VIRT_TYPE" == "physical" ]]; then
    case "$CPU_VENDOR" in
      intel) pkgs+=("${INTEL_CPU_MICROCODE[@]}") ;;
      amd)   pkgs+=("${AMD_CPU_MICROCODE[@]}") ;;
    esac
  fi

  # thermald only on physical Intel boxes — pointless inside a VM where
  # MSRs aren't exposed, and irrelevant on AMD where it doesn't run.
  if [[ "$VIRT_TYPE" == "physical" && "$CPU_VENDOR" == "intel" ]]; then
    pkgs+=("${INTEL_CPU_PACKAGES[@]}")
  fi

  # Empty list → emit NOTHING.  `printf '%s\n' "${pkgs[@]}"` on an empty
  # array prints ONE blank line; the mapfile at the call site turns that
  # into drivers=("") — a single empty-string element that defeats
  # apt_install's count guard and makes apt die with `E: Unable to
  # locate package`.  Reachable on xen/lxc/container guests (virt
  # fall-through with no GPU match) and on physical boxes whose GPU
  # vendor + CPU combo adds no packages.
  if [[ ${#pkgs[@]} -eq 0 ]]; then
    return 0
  fi
  printf '%s\n' "${pkgs[@]}"
}

# ============================================================
# Mullvad apt-repo signing-key fingerprint pin
# ============================================================
# Source of truth for the current fingerprint:
#     https://mullvad.net/en/help/install-mullvad-app-linux
# Mullvad rotates this key only on a multi-year cadence — but when
# they do, the install path here will fail loudly until the constant
# below is updated to match the new published value.  That is the
# correct security posture: pinning means we never silently accept a
# replacement key, even one signed with the same email.
#
# If you see "Mullvad keyring failed pinning check" during install:
#   1. Open the URL above in a browser on a trusted machine.
#   2. Compare the published fingerprint with the one printed by the
#      script (it shows BOTH the expected and the seen values).
#   3. If the published value has changed, update this constant and
#      commit.  If it has NOT changed, treat the mismatch as suspicious
#      (CDN tampering, captive-portal interception) and retry on a
#      different network before bypassing.
#
# Override at runtime — useful while testing a rotation before
# committing the change to git:
#     MULLVAD_KEY_FINGERPRINT=<new-fp> ./local_setup.sh install
MULLVAD_KEY_FINGERPRINT="${MULLVAD_KEY_FINGERPRINT:-A1198702FC3E0A09A9AE5B75D5A1D4F266DE8DDF}"
MULLVAD_KEY_URL_DOC="https://mullvad.net/en/help/install-mullvad-app-linux"

install_mullvad() {
  # Install Mullvad VPN from the official apt repo so `apt upgrade` keeps
  # it current.  Idempotent — re-running is a no-op once installed.
  #
  # Security:
  # - Keyring is downloaded over HTTPS, then we verify its GPG fingerprint
  #   matches MULLVAD_KEY_FINGERPRINT before adding the apt source.
  #   Mismatch = abort with NO state written (no half-configured repo).
  # - signed-by= scoping in the .list file means apt only trusts this key
  #   for the Mullvad repo, never globally.
  #
  # Failures are best-effort (Mullvad is optional UX) — the wider
  # install_phase swallows the return code.
  local _need=()
  dpkg -l mullvad-vpn     2>/dev/null | grep -q '^ii' || _need+=(mullvad-vpn)
  dpkg -l mullvad-browser 2>/dev/null | grep -q '^ii' || _need+=(mullvad-browser)
  if [[ ${#_need[@]} -eq 0 ]]; then
    if [[ -f /etc/apt/sources.list.d/mullvad.list && -f /etc/apt/sources.list.d/mullvad.sources ]]; then
      reconcile_apt_sources dedupe-only || true
    fi
    ok "mullvad-vpn + mullvad-browser already installed"
    return 0
  fi
  log "Installing ${_need[*]} (Mullvad apt repo) …"
  local tmp_key
  tmp_key="$(mktemp -t mullvad-keyring.XXXXXX.asc)"
  # shellcheck disable=SC2064
  trap "rm -f '$tmp_key'; trap - RETURN" RETURN
  if ! curl --proto '=https' --tlsv1.2 -fsSL https://repository.mullvad.net/deb/mullvad-keyring.asc \
       -o "$tmp_key"; then
    warn "could not fetch Mullvad keyring — skipping"
    return 1
  fi

  # Verify fingerprint BEFORE touching /etc/apt/keyrings/ (never write an
  # unverified key live into /etc/apt/keyrings/).  Require EXACTLY ONE PRIMARY
  # key matching our pin, then re-verify inside a root-only 0700 /run dir to
  # close same-UID /tmp TOCTOU before atomically installing.
  local fps nkeys
  fps="$(gpg --show-keys --with-colons "$tmp_key" \
          2>/dev/null \
        | awk -F: '
              /^pub:/ {p=1; next}
              /^sub:/ {p=0}
              /^fpr:/ && p {print $10; p=0}
          ')"
  nkeys="$(printf '%s\n' "$fps" | grep -c .)"
  if [[ "$nkeys" -ne 1 ]] || [[ "$fps" != "$MULLVAD_KEY_FINGERPRINT" ]]; then
    err "Mullvad keyring failed pinning check — refusing to install."
    err "  expected exactly 1 primary key:"
    err "      $MULLVAD_KEY_FINGERPRINT"
    err "  found $nkeys primary key(s):"
    while IFS= read -r fp; do err "      ${fp:-<empty>}"; done <<<"$fps"
    err ""
    err "What to do next:"
    err "  1. Compare the expected fingerprint with the value Mullvad"
    err "     publishes at:"
    err "        ${MULLVAD_KEY_URL_DOC}"
    err "  2. If Mullvad has rotated the key, update the pinned"
    err "     MULLVAD_KEY_FINGERPRINT in local_setup.sh (or set the"
    err "     env var MULLVAD_KEY_FINGERPRINT=<new-fp>) and re-run."
    err "  3. If Mullvad has NOT rotated, treat the mismatch as a"
    err "     compromise indicator: do not install, retry from a"
    err "     different network, and consider reporting to Mullvad."
    return 1
  fi
  if ! sudo bash -c '
set -euo pipefail
src="$1"; want="$2"
d="$(mktemp -d /run/dotfiles-keyring.XXXXXX)"
trap "rm -rf \"\$d\"" EXIT
chmod 0700 "$d"
cp -- "$src" "$d/keyring"
fps="$(gpg --show-keys --with-colons "$d/keyring" 2>/dev/null | awk -F: "/^pub:/ {p=1; next} /^sub:/ {p=0} /^fpr:/ && p {print \$10; p=0}")"
nkeys="$(printf "%s\n" "$fps" | grep -c .)"
[[ "$nkeys" -eq 1 && "$fps" == "$want" ]]
install -D -m 0644 -o root -g root "$d/keyring" /etc/apt/keyrings/mullvad-keyring.asc
' _ "$tmp_key" "$MULLVAD_KEY_FINGERPRINT"; then
    err "Mullvad keyring root staging/fingerprint check failed — refusing to install."
    return 1
  fi
  ok "Mullvad keyring verified (1 key, fingerprint $MULLVAD_KEY_FINGERPRINT)"

  local arch codename
  arch="$(dpkg --print-architecture)"
  codename="$(. /etc/os-release && echo "$VERSION_CODENAME")"
  # Use deb822 .sources and drop any legacy .list so apt never sees
  # duplicate Mullvad repo entries.
  sudo rm -f /etc/apt/sources.list.d/mullvad.list
  cat <<EOF | sudo tee /etc/apt/sources.list.d/mullvad.sources > /dev/null
Types: deb
URIs: https://repository.mullvad.net/deb/stable
Suites: ${codename}
Components: main
Architectures: ${arch}
Signed-By: /etc/apt/keyrings/mullvad-keyring.asc
EOF
  sudo chmod 0644 /etc/apt/sources.list.d/mullvad.sources
  reconcile_apt_sources dedupe-only || true
  sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq \
       >"${LOG_DIR}/apt_mullvad_update.log" 2>&1 \
    || { warn "apt update failed after adding Mullvad repo"; return 1; }
  if sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${_need[@]}" \
       >"${LOG_DIR}/apt_mullvad.log" 2>&1; then
    ok "Mullvad packages installed: ${_need[*]}"
    [[ " ${_need[*]} " == *" mullvad-vpn "* ]] && \
      log "Run \`mullvad account login <number>\` to activate the VPN"
  else
    tail -10 "${LOG_DIR}/apt_mullvad.log" || true
    warn "Mullvad install failed — see ${LOG_DIR}/apt_mullvad.log"
    return 1
  fi
}

# LibreWolf signing-key fingerprint.  Verify at:
#   https://librewolf.net/installation/debian/
# To find the fingerprint of the key you downloaded:
#   gpg --show-keys --with-colons /etc/apt/keyrings/librewolf.gpg \
#     | awk -F: '/^pub:/{p=1;next} /^sub:/{p=0} /^fpr:/ && p {print $10; p=0}'
# Update this constant when LibreWolf rotates their key.
# Override at runtime:
#   LIBREWOLF_KEY_FINGERPRINT=<new-fp> ./local_setup.sh install
LIBREWOLF_KEY_FINGERPRINT="${LIBREWOLF_KEY_FINGERPRINT:-662E3CDD6FE329002D0CA5BB40339DD82B12EF16}"
LIBREWOLF_KEY_URL_DOC="https://librewolf.net/installation/debian/"

install_papirus_folders() {
  # Install papirus-folders — bash script that recolors Papirus icon
  # theme folder icons (used by apply-theme.sh to set cyan folders).
  #
  # Strategy: try apt first (available in Debian Trixie+); fall back to
  # a pinned GitHub release tarball on Bookworm.  The fallback installs
  # only to ~/.local/share/icons so no sudo is needed for that path.
  if have papirus-folders; then
    ok "papirus-folders already installed"
    return 0
  fi
  log "Installing papirus-folders …"
  # Try apt (Trixie / unstable have the package directly)
  if sudo DEBIAN_FRONTEND=noninteractive apt-get install -y papirus-folders \
       >"${LOG_DIR}/apt_papirus_folders.log" 2>&1; then
    ok "papirus-folders installed (apt)"
    return 0
  fi
  # Fallback: download the standalone script from GitHub and install it
  # to /usr/local/bin.  Pinned to a specific release tag + SHA-256 to
  # avoid tracking an ever-moving HEAD or accepting a tag-rewrite.  If
  # Papirus releases a later tag, update url + sha256 + version in the
  # same commit (run `sha256sum papirus-folders` from a verified clone).
  local url="https://raw.githubusercontent.com/PapirusDevelopmentTeam/papirus-folders/v1.14.0/papirus-folders"
  local sha256="b30a6848a00690302accffc050549218b0b114d3178b28bd3a16891817821b06"
  local tmp
  tmp="$(mktemp -t papirus-folders.XXXXXX.sh)"   # mktemp -t = no predictable name
  # shellcheck disable=SC2064  # intentional early-binding of $tmp
  trap "rm -f '$tmp'; trap - RETURN" RETURN
  if ! curl --proto '=https' --tlsv1.2 -fsSL "$url" -o "$tmp"; then
    warn "could not fetch papirus-folders from GitHub — skipping"
    return 1
  fi
  # Integrity check — pinned SHA-256 is a HARD REQUIREMENT.  A drift
  # here is a supply-chain alarm (tag rewrite or repo compromise);
  # refuse to install rather than warn-and-proceed.
  if ! echo "${sha256}  ${tmp}" | sha256sum --check --quiet 2>/dev/null; then
    err "papirus-folders checksum mismatch — refusing to install."
    err "  url:      $url"
    err "  expected: $sha256"
    err "  got:      $(sha256sum "$tmp" | cut -d' ' -f1)"
    err "  if upstream legitimately re-cut the tag, bump url + sha256"
    err "  in the same commit; do NOT just bump sha256."
    return 1
  fi
  # Stage into a root-only 0700 /run directory and re-verify the pinned SHA-256
  # as root before installing into /usr/local/bin (closes same-UID /tmp TOCTOU).
  if ! sudo bash -c '
set -euo pipefail
src="$1"
want_sha="$2"
d="$(mktemp -d /run/dotfiles-papirus.XXXXXX)"
trap "rm -rf \"\$d\"" EXIT
chmod 0700 "$d"
cp -- "$src" "$d/papirus-folders"
printf "%s  %s\n" "$want_sha" "$d/papirus-folders" | sha256sum --check --quiet >/dev/null
install -m 0755 -o root -g root "$d/papirus-folders" /usr/local/bin/papirus-folders
' _ "$tmp" "$sha256"; then
    err "papirus-folders root staging/checksum verification failed — refusing to install."
    return 1
  fi
  if have papirus-folders; then
    ok "papirus-folders installed (/usr/local/bin)"
  else
    warn "papirus-folders install failed"
    return 1
  fi
}

install_librewolf() {
  # Install LibreWolf (hardened Firefox fork) from the official apt repo.
  # Idempotent — re-running is a no-op once installed.
  #
  # Security model mirrors install_mullvad():
  # - GPG key downloaded over HTTPS, fingerprint pinned before repo is added.
  # - signed-by= scoping limits apt trust to this repo only.
  # - Mismatch aborts with NO state written.
  if dpkg -l librewolf 2>/dev/null | grep -q '^ii'; then
    if [[ -f /etc/apt/sources.list.d/librewolf.list ]]; then
      reconcile_apt_sources dedupe-only || true
    fi
    ok "librewolf already installed"
    return 0
  fi
  log "Installing LibreWolf (apt repo) …"
  local tmp_key
  tmp_key="$(mktemp -t librewolf-keyring.XXXXXX.gpg)"
  # shellcheck disable=SC2064
  trap "rm -f '$tmp_key'; trap - RETURN" RETURN
  if ! curl --proto '=https' --tlsv1.2 -fsSL https://repo.librewolf.net/keyring.gpg \
       -o "$tmp_key"; then
    warn "could not fetch LibreWolf keyring — skipping"
    return 1
  fi

  local fps nkeys
  fps="$(gpg --show-keys --with-colons "$tmp_key" \
          2>/dev/null \
        | awk -F: '
              /^pub:/ {p=1; next}
              /^sub:/ {p=0}
              /^fpr:/ && p {print $10; p=0}
          ')"
  nkeys="$(printf '%s\n' "$fps" | grep -c .)"
  if [[ "$nkeys" -ne 1 ]] || [[ "$fps" != "$LIBREWOLF_KEY_FINGERPRINT" ]]; then
    err "LibreWolf keyring failed pinning check — refusing to install."
    err "  expected exactly 1 primary key:"
    err "      $LIBREWOLF_KEY_FINGERPRINT"
    err "  found $nkeys primary key(s):"
    while IFS= read -r fp; do err "      ${fp:-<empty>}"; done <<<"$fps"
    err ""
    err "What to do next:"
    err "  1. Compare the expected fingerprint with the value LibreWolf"
    err "     publishes at:"
    err "        ${LIBREWOLF_KEY_URL_DOC}"
    err "  2. If LibreWolf has rotated the key, update LIBREWOLF_KEY_FINGERPRINT"
    err "     in local_setup.sh (or set the env var) and re-run."
    err "  3. If LibreWolf has NOT rotated, treat the mismatch as suspicious"
    err "     and retry from a different network before bypassing."
    return 1
  fi
  if ! sudo bash -c '
set -euo pipefail
src="$1"; want="$2"
d="$(mktemp -d /run/dotfiles-keyring.XXXXXX)"
trap "rm -rf \"\$d\"" EXIT
chmod 0700 "$d"
cp -- "$src" "$d/keyring"
fps="$(gpg --show-keys --with-colons "$d/keyring" 2>/dev/null | awk -F: "/^pub:/ {p=1; next} /^sub:/ {p=0} /^fpr:/ && p {print \$10; p=0}")"
nkeys="$(printf "%s\n" "$fps" | grep -c .)"
[[ "$nkeys" -eq 1 && "$fps" == "$want" ]]
install -D -m 0644 -o root -g root "$d/keyring" /etc/apt/keyrings/librewolf.gpg
' _ "$tmp_key" "$LIBREWOLF_KEY_FINGERPRINT"; then
    err "LibreWolf keyring root staging/fingerprint check failed — refusing to install."
    return 1
  fi
  ok "LibreWolf keyring verified (1 key, fingerprint $LIBREWOLF_KEY_FINGERPRINT)"

  local arch
  arch="$(dpkg --print-architecture)"
  # Use deb822 .sources and drop any legacy .list so apt never sees
  # duplicate LibreWolf repo entries (including alongside extrepo_librewolf.sources).
  sudo rm -f /etc/apt/sources.list.d/librewolf.list
  cat <<EOF | sudo tee /etc/apt/sources.list.d/librewolf.sources > /dev/null
Types: deb
URIs: https://repo.librewolf.net
Suites: librewolf
Components: main
Architectures: ${arch}
Signed-By: /etc/apt/keyrings/librewolf.gpg
EOF
  sudo chmod 0644 /etc/apt/sources.list.d/librewolf.sources
  reconcile_apt_sources dedupe-only || true
  sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq \
       >"${LOG_DIR}/apt_librewolf_update.log" 2>&1 \
    || { warn "apt update failed after adding LibreWolf repo"; return 1; }
  if sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends librewolf \
       >"${LOG_DIR}/apt_librewolf.log" 2>&1; then
    ok "LibreWolf installed"
  else
    tail -10 "${LOG_DIR}/apt_librewolf.log" || true
    warn "LibreWolf install failed — see ${LOG_DIR}/apt_librewolf.log"
    return 1
  fi
}

add_nvidia_modeset() {
  # Append `nvidia-drm.modeset=1` to GRUB_CMDLINE_LINUX_DEFAULT in
  # /etc/default/grub, then update-grub + update-initramfs.
  #
  # Why this matters:
  #   • Required for Wayland on NVIDIA (DRM kernel mode setting).
  #   • Strongly recommended on X11 too — fixes most tearing, eliminates
  #     the "blank screen on resume from suspend" class of bugs, and
  #     enables HW cursor planes.
  #   • Without it, the X server falls back to UMS (User Mode Setting),
  #     which is functional but visibly worse on physical hardware.
  #
  # Idempotent: skips work if the option is already present anywhere in
  # the file (someone may have added it manually with a custom layout).
  # Backup the original /etc/default/grub before editing so a botched
  # update-grub on an exotic kernel doesn't leave the user without a
  # known-good config to restore from.
  local grub=/etc/default/grub
  if [[ ! -f "$grub" ]]; then
    warn "$grub not found — skipping nvidia-drm.modeset=1"
    return 0
  fi
  # Also write /etc/modprobe.d/nvidia-modeset.conf covering all Debian
  # NVIDIA DRM module aliases so modeset=1 + fbdev=1 apply reliably even
  # when GRUB cmdline wasn't regenerated or uses aliased module names.
  local mconf=/etc/modprobe.d/nvidia-modeset.conf
  if ! sudo test -f "$mconf" \
     || ! sudo grep -q 'nvidia-current-open-drm.*fbdev=1' "$mconf" 2>/dev/null; then
    cat <<'EOF' | sudo install -m 0644 /dev/stdin "$mconf"
options nvidia_drm modeset=1 fbdev=1
options nvidia-current-drm modeset=1 fbdev=1
options nvidia-current-open-drm modeset=1 fbdev=1
EOF
    ok "wrote $mconf (modeset=1 fbdev=1 across nvidia DRM module aliases)"
  fi
  if sudo grep -q 'nvidia-drm\.modeset=1' "$grub"; then
    ok "nvidia-drm.modeset=1 already present in $grub"
    return 0
  fi
  local ts; ts="$(date +%Y%m%d-%H%M%S)"
  sudo install -m 0644 "$grub" "${grub}.bak.${ts}"
  log "Adding nvidia-drm.modeset=1 to $grub (backup: ${grub}.bak.${ts})"
  # Append inside the existing GRUB_CMDLINE_LINUX_DEFAULT="..." quotes.
  # If it's empty (=""), this still produces ' nvidia-drm.modeset=1' —
  # the leading space is harmless to the kernel cmdline parser.
  sudo sed -i -E \
    's/^(GRUB_CMDLINE_LINUX_DEFAULT=")([^"]*)"/\1\2 nvidia-drm.modeset=1"/' \
    "$grub"
  if ! sudo grep -q 'nvidia-drm\.modeset=1' "$grub"; then
    warn "sed did not modify GRUB_CMDLINE_LINUX_DEFAULT in $grub — manual edit required"
    return 1
  fi
  sudo update-grub >"${LOG_DIR}/update-grub.log" 2>&1 \
    || warn "update-grub failed — see ${LOG_DIR}/update-grub.log"
  sudo update-initramfs -u >"${LOG_DIR}/update-initramfs.log" 2>&1 \
    || warn "update-initramfs failed — see ${LOG_DIR}/update-initramfs.log"
  ok "nvidia-drm.modeset=1 added; reboot required to take effect"
}

add_nvidia_fbdev() {
  # Append `nvidia-drm.fbdev=1` to GRUB_CMDLINE_LINUX_DEFAULT.  Required
  # for clean fbcon under nvidia-drm on Wayland: without it, the kernel
  # framebuffer console doesn't switch through nvidia-drm cleanly,
  # producing a visible flash + corruption on the tty→sddm→plasma
  # handoff and (on some monitors) a black screen until VT switch.
  # Companion to nvidia-drm.modeset=1.  Idempotent.  Plasma-only gate.
  local grub=/etc/default/grub
  if [[ ! -f "$grub" ]]; then
    warn "$grub not found — skipping nvidia-drm.fbdev=1"
    return 0
  fi
  if sudo grep -q 'nvidia-drm\.fbdev=1' "$grub"; then
    ok "nvidia-drm.fbdev=1 already present in $grub"
    return 0
  fi
  local ts; ts="$(date +%Y%m%d-%H%M%S)"
  sudo install -m 0644 "$grub" "${grub}.bak.${ts}"
  log "Adding nvidia-drm.fbdev=1 to $grub (backup: ${grub}.bak.${ts})"
  sudo sed -i -E \
    's/^(GRUB_CMDLINE_LINUX_DEFAULT=")([^"]*)"/\1\2 nvidia-drm.fbdev=1"/' \
    "$grub"
  if ! sudo grep -q 'nvidia-drm\.fbdev=1' "$grub"; then
    warn "sed did not add nvidia-drm.fbdev=1 — manual edit required"
    return 1
  fi
  sudo update-grub >"${LOG_DIR}/update-grub-fbdev.log" 2>&1 \
    || warn "update-grub failed — see ${LOG_DIR}/update-grub-fbdev.log"
  ok "nvidia-drm.fbdev=1 added; reboot required to take effect"
}

add_nvidia_early_kms() {
  # Add nvidia / nvidia_modeset / nvidia_uvm / nvidia_drm to
  # /etc/initramfs-tools/modules so they load in the initial ramdisk.
  # On Wayland with KMS this eliminates the early-boot flash and fixes
  # a class of sddm races where the greeter starts before nvidia-drm
  # has exposed its DRM connector.  Idempotent.  Plasma-only gate.
  local mods=/etc/initramfs-tools/modules
  if [[ ! -f "$mods" ]]; then
    warn "$mods not found — skipping early-KMS"
    return 0
  fi
  # Debian 13's initramfs-tools delegates module copying to dracut-install -o -m,
  # which matches real `.ko` filenames.  Prefer NVIDIA's official upstream
  # `nvidia-kernel-open-dkms` (`nvidia`, `nvidia_modeset`, `nvidia_uvm`,
  # `nvidia_drm`) when installed — pruning stale `nvidia-current*` lines left
  # over from Debian's 550 stack — otherwise match /etc/modprobe.d/nvidia.conf.
  local want=() prune_re=""
  if dpkg -s nvidia-kernel-open-dkms 2>/dev/null | grep -q '^Status: install ok installed'; then
    want=(nvidia nvidia_modeset nvidia_uvm nvidia_drm)
    prune_re='^[[:space:]]*nvidia-current(-open)?(-modeset|-uvm|-drm)?([[:space:]]|$)'
  elif [[ -r /etc/modprobe.d/nvidia.conf ]] \
     && grep -q 'nvidia-current-open' /etc/modprobe.d/nvidia.conf 2>/dev/null; then
    want=(nvidia-current-open nvidia-current-open-modeset nvidia-current-open-uvm nvidia-current-open-drm)
  elif [[ -r /etc/modprobe.d/nvidia.conf ]] \
       && grep -q 'nvidia-current' /etc/modprobe.d/nvidia.conf 2>/dev/null; then
    want=(nvidia-current nvidia-current-modeset nvidia-current-uvm nvidia-current-drm)
  else
    want=(
      nvidia-current-open nvidia-current-open-modeset nvidia-current-open-uvm nvidia-current-open-drm
      nvidia-current nvidia-current-modeset nvidia-current-uvm nvidia-current-drm
      nvidia nvidia_modeset nvidia_uvm nvidia_drm
    )
  fi
  local need_prune=0
  if [[ -n "$prune_re" ]] && sudo grep -qE "$prune_re" "$mods" 2>/dev/null; then
    need_prune=1
  fi
  local missing=() m
  for m in "${want[@]}"; do
    if ! sudo grep -qE "^[[:space:]]*${m}([[:space:]]|$)" "$mods"; then
      missing+=("$m")
    fi
  done
  if [[ ${#missing[@]} -eq 0 && "$need_prune" -eq 0 ]]; then
    ok "nvidia early-KMS modules already in $mods"
    return 0
  fi
  local ts; ts="$(date +%Y%m%d-%H%M%S)"
  sudo install -m 0644 "$mods" "${mods}.bak.${ts}"
  if (( need_prune )); then
    log "Pruning stale Debian 550 nvidia-current* entries from $mods (backup: ${mods}.bak.${ts})"
    sudo sed -i -E "/${prune_re}/d" "$mods"
  fi
  if [[ ${#missing[@]} -gt 0 ]]; then
    log "Adding ${missing[*]} to $mods (backup: ${mods}.bak.${ts})"
    # Single trailing block so it's easy to identify and remove.  Each
    # module on its own line is the documented format.
    {
      printf '\n# cyberpunk dotfiles — nvidia Wayland early KMS\n'
      printf '%s\n' "${missing[@]}"
    } | sudo tee -a "$mods" >/dev/null
  fi
  sudo update-initramfs -u >"${LOG_DIR}/update-initramfs-kms.log" 2>&1 \
    || warn "update-initramfs failed — see ${LOG_DIR}/update-initramfs-kms.log"
  ok "nvidia early-KMS modules updated; reboot required"
}

add_nvidia_pm_options() {
  # Drop a modprobe.d file telling the nvidia kernel module to preserve
  # video memory across suspend/resume, backed by /var/tmp instead of
  # /tmp (tmpfs) so high-VRAM cards (e.g. 12 GB RTX 3080 Ti) never OOM
  # tmpfs during suspend.  Cover all Debian module names (`nvidia`,
  # `nvidia-current`, `nvidia-current-open`).
  local conf=/etc/modprobe.d/nvidia-power-management.conf
  if sudo test -f "$conf" \
     && sudo grep -q 'NVreg_PreserveVideoMemoryAllocations=1' "$conf" \
     && sudo grep -q 'NVreg_TemporaryFilePath=/var/tmp' "$conf" \
     && sudo grep -q 'nvidia-current-open' "$conf"; then
    ok "nvidia PreserveVideoMemoryAllocations + /var/tmp already set in $conf"
  else
    log "Writing $conf"
    cat <<'EOF' | sudo install -m 0644 /dev/stdin "$conf"
options nvidia NVreg_PreserveVideoMemoryAllocations=1 NVreg_TemporaryFilePath=/var/tmp
options nvidia-current NVreg_PreserveVideoMemoryAllocations=1 NVreg_TemporaryFilePath=/var/tmp
options nvidia-current-open NVreg_PreserveVideoMemoryAllocations=1 NVreg_TemporaryFilePath=/var/tmp
EOF
    ok "wrote $conf — reboot required to take effect"
    sudo update-initramfs -u >"${LOG_DIR}/update-initramfs-pm.log" 2>&1 \
      || warn "update-initramfs failed — see ${LOG_DIR}/update-initramfs-pm.log"
  fi
  # Debian 13 (systemd 257) freezes user sessions by default during sleep,
  # which deadlocks NVIDIA's PreserveVideoMemoryAllocations VRAM dump on
  # Wayland.  Disable session freezing on the sleep units.
  local su
  for su in systemd-suspend.service systemd-hibernate.service \
            systemd-suspend-then-hibernate.service systemd-hybrid-sleep.service; do
    local drop="/etc/systemd/system/${su}.d/nvidia-no-freeze.conf"
    if ! sudo test -f "$drop" 2>/dev/null; then
      sudo install -d -m 0755 "$(dirname "$drop")"
      printf '[Service]\nEnvironment=SYSTEMD_SLEEP_FREEZE_USER_SESSIONS=false\n' \
        | sudo install -m 0644 /dev/stdin "$drop"
    fi
  done
  sudo systemctl daemon-reload >/dev/null 2>&1 || true
  ok "systemd sleep units configured (SYSTEMD_SLEEP_FREEZE_USER_SESSIONS=false)"
  # Enable the three nvidia suspend/resume/hibernate units that pair
  # with the PreserveVideoMemoryAllocations option.  Each is independent
  # and silently absent on older driver packages; tolerate missing units.
  local unit
  for unit in nvidia-suspend.service nvidia-resume.service nvidia-hibernate.service; do
    if systemctl list-unit-files "$unit" 2>/dev/null | grep -q "^${unit}"; then
      sudo systemctl enable "$unit" >/dev/null 2>&1 \
        && ok "$unit enabled" \
        || warn "$unit failed to enable"
    fi
  done
}

# --- NVIDIA Wayland session environment ------------------------------
# Drop /etc/environment.d/95-nvidia-wayland.conf onto NVIDIA boxes so
# every graphical-session.target child inherits the VRR / cursor /
# Firefox-Wayland tunables.  Read by pam_systemd at user-session start
# (see environment.d(5)) — NOT by /etc/environment (which only login(1)
# / sshd shells see).  Idempotent: `install -D` overwrites in place.
#
# Gated on GPU_VENDOR=nvidia.  On the Intel-only T14 this is a no-op
# that logs and returns 0; the file never lands in /etc/environment.d/.
#
# Source-of-truth lives in config/system/etc/environment.d/95-nvidia-
# wayland.conf — that file has the per-variable comment header.  Edit
# the source, re-run `./local_setup.sh deploy`; the deployed copy is
# overwritten.
deploy_nvidia_wayland_env() {
  if [[ "$GPU_VENDOR" != "nvidia" ]]; then
    log "GPU_VENDOR=$GPU_VENDOR — skipping NVIDIA Wayland env drop-in"
    return 0
  fi
  local src="${DOTFILES_DIR}/system/etc/environment.d/95-nvidia-wayland.conf"
  if [[ ! -f "$src" ]]; then
    warn "$src missing — skipping nvidia-wayland env"
    return 1
  fi
  # Guarded (not bare): this function runs under `|| warn`, which
  # suppresses set -e — an unguarded install failure would fall through
  # and print ok for a file that was never installed.
  if sudo install -D -m 0644 -o root -g root "$src" \
       /etc/environment.d/95-nvidia-wayland.conf; then
    ok "/etc/environment.d/95-nvidia-wayland.conf (VRR/G-Sync, cursor, Firefox Wayland)"
    log "  Log out + back in for new env vars to apply (pam_systemd reads at session start)"
  else
    warn "could not install 95-nvidia-wayland.conf — set the VRR/cursor/Firefox-Wayland env vars manually (source: ${src})"
    return 1
  fi
}

# --- Plasma 6 explicit-sync (NVIDIA 555+) ----------------------------
# Turn on the Wayland explicit-sync protocol in kwinrc.  Without it,
# every GL frame on NVIDIA does an implicit fence wait that serialises
# the whole compositor on the slowest client — visibly stutters on
# multi-window scenes on the desktop's 3-monitor 1440p/240Hz setup.
#
# Version landscape (as of Debian Trixie + recent NVIDIA):
#   • Plasma / KWin  6.1.x      — supports the protocol, ships it OFF;
#                                 needs [Wayland] EnableExplicitSync=true
#                                 in kwinrc to opt in.
#   • Plasma / KWin  6.2+       — ships it ON BY DEFAULT when both
#                                 sides support it (NVIDIA driver 555+).
#                                 Setting the key is harmless — KWin
#                                 reads it but the default is already
#                                 the same value, so the key is a no-op.
#   • NVIDIA driver  < 555      — protocol unsupported by the driver;
#                                 KWin silently falls back to implicit
#                                 sync regardless of this key.  Setting
#                                 it is still harmless.
#
# Strategy: ALWAYS write the key when on the plasma + nvidia path.
# Idempotency + a single code path wins over fragile version-detection
# in bash.  The key lives in [Wayland] (NOT [Compositing] — KWin 6.x
# moved Wayland-protocol toggles into the [Wayland] group; see
# kwinwaylandconfig.kcfg upstream).
#
# REMOVE THIS FUNCTION when:
#   • Debian's plasma-workspace stable is >= 6.3 across all targets
#     (every Plasma 6.3 build of KWin enables explicit-sync uncondition-
#     ally), AND
#   • The minimum NVIDIA driver in apt is >= 580 (no installed user is
#     stuck on a pre-555 driver where the key was needed as a workaround).
# At that point the kwinrc key is pure overhead.
enable_plasma_explicit_sync() {
  if [[ "$DESKTOP" != "plasma" ]]; then
    return 0
  fi
  if [[ "$GPU_VENDOR" != "nvidia" ]]; then
    log "GPU_VENDOR=$GPU_VENDOR — skipping Plasma explicit-sync toggle"
    return 0
  fi
  if ! have kwriteconfig6; then
    warn "kwriteconfig6 missing — cannot set kwinrc EnableExplicitSync."
    warn "Install libkf6config-bin and re-run \`./local_setup.sh deploy\`."
    return 1
  fi
  local f="${HOME}/.config/kwinrc"
  # NVIDIA added Wayland explicit-sync (linux-drm-syncobj-v1) in driver 555.
  # On 550.xx drivers, omit/delete EnableExplicitSync rather than writing true.
  if [[ -r /proc/driver/nvidia/version ]]; then
    local nv_major
    nv_major="$(grep -oE 'Kernel Module[[:space:]]+[0-9]+' /proc/driver/nvidia/version | awk '{print $NF}' | head -n1 || true)"
    if [[ -n "$nv_major" ]] && (( nv_major < 555 )); then
      kwriteconfig6 --file "$f" --group Wayland --key EnableExplicitSync --delete 2>/dev/null || true
      log "NVIDIA driver ${nv_major} (< 555) — skipping EnableExplicitSync"
      return 0
    fi
  fi
  # Guarded (not bare): called under `|| warn`, which suppresses set -e —
  # an unguarded failure would fall through and print ok for a key that
  # was never written.
  if kwriteconfig6 --file "$f" --group Wayland \
    --key EnableExplicitSync true; then
    ok ".config/kwinrc [Wayland] EnableExplicitSync=true (NVIDIA explicit-sync)"
  else
    warn "kwriteconfig6 failed — set it manually: kwriteconfig6 --file ~/.config/kwinrc --group Wayland --key EnableExplicitSync true"
    return 1
  fi
}

install_nvidia_open_dkms_compat() {
  # Deploy DKMS build-dir compatibility shim for Debian 13 Linux 6.12.100+
  # (`6.12.117+deb13`, `6.12.121+deb13`, …) where `pci_resize_resource()` took
  # a 4th `exclude_bars` parameter while `nvidia-open-kernel-dkms` 550.163.01-2
  # calls it with 3 arguments.  Runs BEFORE `apt_install` so any half-configured
  # `nvidia-open-kernel-dkms` package from an earlier failed run heals cleanly.
  local compat_src="${DOTFILES_DIR}/system/usr/local/lib/dotfiles/nvidia-open-dkms-compat.sh"
  local dkms_src="${DOTFILES_DIR}/system/etc/dkms/nvidia-current-open.conf"
  if [[ -f "$compat_src" && -f "$dkms_src" ]]; then
    sudo install -D -m 0755 -o root -g root "$compat_src" \
      /usr/local/lib/dotfiles/nvidia-open-dkms-compat.sh
    sudo install -D -m 0644 -o root -g root "$dkms_src" \
      /etc/dkms/nvidia-current-open.conf
    ok "/etc/dkms/nvidia-current-open.conf (Linux 6.12.100+ pci_resize_resource compat shim)"
  else
    warn "NVIDIA DKMS compat shim sources missing under ${DOTFILES_DIR}/system/"
    return 0
  fi

  local st
  st="$(dpkg-query -W -f='${Status}\n' nvidia-open-kernel-dkms 2>/dev/null || true)"
  if [[ -n "$st" && "$st" != "install ok installed" \
        && "$st" != "unknown ok not-installed" \
        && "$st" != "deinstall ok config-files" ]]; then
    log "Healing half-configured nvidia-open-kernel-dkms (${st}) via dpkg --configure -a …"
    if sudo DEBIAN_FRONTEND=noninteractive dpkg --configure -a \
         >"${LOG_DIR}/dpkg_heal_nvidia.log" 2>&1; then
      ok "nvidia-open-kernel-dkms healed and configured cleanly"
    else
      tail -30 "${LOG_DIR}/dpkg_heal_nvidia.log"
      err "dpkg --configure -a failed — see ${LOG_DIR}/dpkg_heal_nvidia.log"
      return 1
    fi
  fi
}

install_phase() {
  ensure_sudo
  # Install the NVIDIA open DKMS compat shim BEFORE any apt-get call so
  # half-configured nvidia-open-kernel-dkms packages heal immediately.
  if [[ "$GPU_VENDOR" == "nvidia" && "$VIRT_TYPE" == "physical" && "$NO_DRIVERS" != 1 ]]; then
    install_nvidia_open_dkms_compat || die "failed to heal nvidia-open-kernel-dkms"
  fi
  # Enable non-free / non-free-firmware on any physical machine.
  # Multiple consumers depend on it being on:
  #   • NVIDIA      — nvidia-driver, nvidia-open-kernel-dkms (non-free)
  #   • CPU intel   — intel-microcode (non-free-firmware)
  #   • CPU amd     — amd64-microcode (non-free-firmware)
  #   • All vendors — firmware-misc-nonfree (WiFi, BT, audio codecs,
  #                   touchpads, etc.)
  # We turn it on whenever VIRT=physical, regardless of GPU vendor —
  # earlier this was gated to NVIDIA, which silently dropped microcode
  # on AMD-CPU + Nvidia-GPU and Intel-CPU + AMD-GPU boxes.
  # enable_nonfree() is idempotent, VMs skip — guest tools live in main.
  #
  # Hard-fail if enable_nonfree errors: silently continuing to the
  # driver install would later fail with "Unable to locate package",
  # producing a much more confusing error.
  if [[ "$VIRT_TYPE" == "physical" ]]; then
    enable_nonfree || die "enable_nonfree failed — refusing to proceed"
  else
    reconcile_apt_sources dedupe-only || warn "(apt source deduplication had warnings)"
  fi
  if [[ "$GPU_VENDOR" == "nvidia" && "$VIRT_TYPE" == "physical" ]]; then
    # i386 must be enabled BEFORE apt_update so the package index
    # picks up :i386 candidates in this same install run.  NVIDIA-
    # only — Intel/AMD don't need 32-bit driver libs unless the user
    # also wants Steam, which isn't on by default.
    enable_i386_arch
    # Configure NVIDIA's official signed Debian 13 repository BEFORE
    # apt_update so Turing+ GPUs install the latest Wayland explicit-sync
    # `nvidia-open` (620.x+) driver instead of Debian 13's frozen 550 stack.
    ensure_nvidia_official_repo \
      || warn "could not configure official NVIDIA repo — falling back to Debian archive"
  fi
  apt_update
  if [[ "$DESKTOP" == "headless" ]]; then
    apt_install "headless base" "${HEADLESS_PACKAGES[@]}"
    if [[ "${DEV_SERVER:-0}" == 1 ]]; then
      apt_install "dev-server toolchain" "${DEV_SERVER_PACKAGES[@]}"
    fi
    ensure_user_groups
    ok "headless install phase complete (zero X11/Wayland GUI packages installed)"
    return 0
  fi
  apt_install "base" "${BASE_PACKAGES[@]}"

  # Desktop-stack packages — picked by $DESKTOP (default i3).
  #   • i3       → X11 stack (xorg, i3, polybar, picom, lightdm, …)
  #   • plasma   → KDE Plasma 6 Wayland stack (plasma-desktop, kwin-
  #                wayland, sddm, pipewire, xwayland, …)
  #   • headless → handled above (no GUI desktop packages)
  # apt's Conflicts/Replaces handles the pulseaudio→pipewire swap on
  # the plasma path; no manual purge needed.
  case "$DESKTOP" in
    i3)     apt_install "desktop (i3)"     "${DESKTOP_I3_PACKAGES[@]}" ;;
    plasma)
      apt_install "desktop (plasma)" "${DESKTOP_PLASMA_PACKAGES[@]}"
      # Conky is strictly i3-only: Plasma uses the native securitypanel widget
      # (backed by pure-Python telemetry under ~/.config/conky/*.py).  Purge
      # any pre-existing conky package so KDE fallback session restore can
      # never spawn an XWayland conky window on reboot.
      pkill -u "${UID:-$(id -u)}" -x conky 2>/dev/null || true
      if dpkg -l conky-all conky-std conky 2>/dev/null | grep -q '^ii'; then
        log "Purging legacy conky package on Plasma (i3-only; Plasma uses securitypanel widget) …"
        if sudo DEBIAN_FRONTEND=noninteractive apt-get purge -y conky-all conky-std conky \
             >"${LOG_DIR}/apt_purge_conky.log" 2>&1; then
          ok "purged conky package (Plasma uses native securitypanel widget)"
        else
          warn "could not purge conky package — see ${LOG_DIR}/apt_purge_conky.log"
        fi
      fi
      ;;
    *)      die "Unknown DESKTOP=$DESKTOP (expected i3, plasma, or headless)" ;;
  esac

  # Mullvad VPN + Mullvad Browser — best-effort; warnings surface but
  # install_phase continues either way.
  install_mullvad || true
  # LibreWolf — hardened Firefox fork, daily-driver browser.
  install_librewolf || true
  # papirus-folders — cyan folder recoloring for Papirus-Dark icon theme.
  # Plasma-only: i3 path doesn't use Papirus folders.
  if [[ "$DESKTOP" == "plasma" ]]; then
    install_papirus_folders || true
  fi

  if [[ "$NO_DRIVERS" == 1 ]]; then
    log "Skipping driver install (--no-drivers)"
    return 0
  fi

  local drivers=()
  mapfile -t drivers < <(driver_packages_for)
  if [[ ${#drivers[@]} -gt 0 ]]; then
    apt_install "drivers" "${drivers[@]}"
  else
    log "No extra driver packages required for this hardware"
  fi

  # Set nvidia-drm.modeset=1 only when we actually installed an NVIDIA
  # driver on a physical box.  Pointless inside a VM (no real GPU to
  # mode-set) and skipped on --no-drivers / --no-gpu since the kernel
  # module won't be present.
  if [[ "$GPU_VENDOR" == "nvidia" && "$VIRT_TYPE" == "physical" \
        && "$NO_DRIVERS" != 1 ]]; then
    add_nvidia_modeset
    # Extra Wayland-specific NVIDIA tweaks — only meaningful on the
    # plasma path.  On i3 these would all be no-ops or counterproductive
    # (early-KMS is fine but not needed; the suspend services are
    # specifically for Wayland session preservation).
    if [[ "$DESKTOP" == "plasma" ]]; then
      add_nvidia_fbdev
      add_nvidia_early_kms
      add_nvidia_pm_options
    fi
    # Ensure GLX/NVIDIA alternatives point to /usr/lib/nvidia so modprobe
    # blacklists and aliases stay active, then rebuild DKMS + all initrds.
    if [[ -d /usr/lib/nvidia && -e /etc/alternatives/glx ]] \
       && [[ "$(readlink -f /etc/alternatives/glx 2>/dev/null || true)" != *nvidia* ]]; then
      sudo update-alternatives --quiet --set glx /usr/lib/nvidia 2>/dev/null || true
      sudo ldconfig 2>/dev/null || true
      ok "set glx alternative → /usr/lib/nvidia"
    fi
    if command -v dkms >/dev/null 2>&1 || [[ -x /usr/sbin/dkms ]]; then
      log "Running dkms autoinstall across installed kernels …"
      sudo /usr/sbin/dkms autoinstall >"${LOG_DIR}/dkms_autoinstall.log" 2>&1 \
        || warn "dkms autoinstall reported warnings — check \`dkms status\` (${LOG_DIR}/dkms_autoinstall.log)"
    fi
    log "Refreshing initramfs for all installed kernels …"
    sudo update-initramfs -u -k all >"${LOG_DIR}/update-initramfs-all.log" 2>&1 \
      || warn "update-initramfs -u -k all reported warnings — see ${LOG_DIR}/update-initramfs-all.log"
    local newest_initrd
    newest_initrd="$(ls -1 /boot/initrd.img-* 2>/dev/null | sort -V | tail -n1 || true)"
    if [[ -n "$newest_initrd" ]] && command -v lsinitramfs >/dev/null 2>&1; then
      if { sudo lsinitramfs "$newest_initrd" 2>/dev/null || true; } | grep -qE 'nvidia(-current(-open)?)?\.ko'; then
        ok "verified NVIDIA kernel modules embedded in ${newest_initrd}"
      else
        warn "NVIDIA kernel modules NOT found in ${newest_initrd} — DO NOT REBOOT until \`dkms status\` shows installed for the newest kernel!"
      fi
    fi
  fi

  enable_power_services
  ensure_user_groups
  trigger_backlight_udev
  ensure_nm_managed
}

ensure_nm_managed() {
  # Diagnose-only.  We do NOT auto-flip interfaces from `unmanaged` to
  # NM-managed during install_phase: doing so kills any active wifi
  # session that another backend (iwd / wpa_supplicant / ifupdown) was
  # holding, which (a) instantly drops the network the install script
  # itself is using, and (b) leaves NM with no saved profile to
  # reconnect — net result is a brick until the user manually
  # connects via nmcli.  We learned this the loud way once.
  #
  # Instead: print a clear diagnostic line per non-managed interface
  # so the user can decide what to do (and when).  The recovery flow
  # is documented in readme/system.md → "WiFi shows unmanaged".
  if ! command -v nmcli >/dev/null 2>&1; then
    return 0
  fi
  local devs
  devs="$(nmcli -t -f DEVICE,TYPE,STATE device 2>/dev/null \
            | awk -F: '$3 == "unmanaged" {print $1 ":" $2}' || true)"
  if [[ -z "$devs" ]]; then
    ok "NetworkManager: every device is managed"
    return 0
  fi
  warn "NetworkManager has unmanaged interfaces:"
  while IFS=: read -r dev typ; do
    [[ -z "$dev" ]] && continue
    warn "    $dev ($typ)  — currently driven by another backend"
  done <<<"$devs"
  warn "If your wifi/ethernet works as-is, leave it alone.  If you want"
  warn "polybar's wlan pill to render and wifi-menu.sh to drive the"
  warn "device, see readme/system.md → 'WiFi shows unmanaged' for the"
  warn "manual takeover procedure (iwd-aware, won't drop your session)."
}

auto_wifi_takeover() {
  # Run scripts/take-over-wifi.sh non-interactively at the end of
  # `setup`, but ONLY when:
  #   • wifi exists and is currently `unmanaged` (the bug we're fixing)
  #   • SSID + PSK are recoverable from /etc/network/interfaces (so
  #     the takeover script's pre-import step has something to import,
  #     guaranteeing NM autoconnects after the backend swap and the
  #     network is never lost)
  #   • the user didn't pass --no-wifi-takeover
  #   • we're not in a VM (no point — VMs have virtio-net, not wifi)
  # If creds aren't extractable we deliberately do NOTHING and print
  # a clear warning, because forcing a takeover without a saved profile
  # is exactly the failure mode that bricked the user's session once
  # already.  The user can then run the takeover manually after putting
  # creds where the script can find them.
  if [[ "${WANT_WIFI_TAKEOVER:-1}" != 1 ]]; then
    log "Skipping wifi takeover (--no-wifi-takeover)"
    return 0
  fi
  if [[ "$VIRT_TYPE" != "physical" ]]; then
    return 0
  fi
  if ! command -v nmcli >/dev/null 2>&1; then
    return 0
  fi

  local wifi_iface state
  wifi_iface="$(nmcli -t -f DEVICE,TYPE device 2>/dev/null \
                | awk -F: '$2 == "wifi" {print $1; exit}' || true)"
  [[ -z "$wifi_iface" ]] && return 0   # no wifi card — nothing to do

  state="$(nmcli -t -f DEVICE,STATE device 2>/dev/null \
           | awk -F: -v d="$wifi_iface" '$1==d {print $2; exit}' || true)"
  if [[ "$state" != "unmanaged" && "$state" != "unavailable" ]]; then
    # "NM owns the card right now" is NOT the same claim as "NM will
    # still own it after a reboot".  A takeover whose persistent half
    # was skipped leaves an active ifupdown stanza behind, so `ifup -a`
    # reclaims the card on the next boot and the user has to re-run the
    # takeover — every single restart.  The script detects that state
    # and repairs it without touching the live link, so let it run.
    local tw_script="${SCRIPT_DIR}/scripts/take-over-wifi.sh"
    if [[ -x "$tw_script" ]]; then
      log "wifi ($wifi_iface) already NM-managed — checking the takeover survives a reboot"
      "$tw_script" --yes \
        || warn "wifi persistence check failed — see ${tw_script} output above"
    else
      log "wifi ($wifi_iface) is already managed by NM — no takeover needed"
    fi
    return 0
  fi

  # Are credentials recoverable?  We accept TWO sources, in priority
  # order:
  #
  #   (a) /etc/network/interfaces has a wpa-psk/passphrase/password
  #       line — the takeover script's pre-import path picks it up
  #       and creates an NM profile from it.
  #   (b) NM already has at least one saved 802-11-wireless connection
  #       (`/etc/NetworkManager/system-connections/*.nmconnection`).
  #       This catches the realistic post-install state where the user
  #       configured wifi via nmtui or System Settings, AND something
  #       else (a downstream package's postinst, an explicit user
  #       `systemctl start wpa_supplicant`, the netifrc backend) has
  #       since started a standalone wpa_supplicant.service that's now
  #       holding the device, leaving `nmcli device status` reporting
  #       `unavailable`.  In that case takeover is SAFE: stopping
  #       wpa_supplicant.service hands the device back to NM, which
  #       autoconnects via the existing saved profile.  This is the
  #       exact situation that caused the user-visible "plasma network
  #       widget shows nothing" bug on the T14.
  local has_creds=0
  local has_nm_profile=0
  # No `[[ -r … ]]` gate here: Debian ships /etc/network/interfaces as
  # 0600 root whenever it holds a wpa-psk, so the unprivileged
  # readability test is false precisely when the file DOES have creds.
  # Let the `sudo grep` be the judge.
  if sudo test -f /etc/network/interfaces \
     && sudo grep -qE '^[[:space:]]*wpa-(psk|passphrase|password)[[:space:]]+' \
            /etc/network/interfaces; then
    has_creds=1
  fi
  if nmcli -t -f TYPE connection show 2>/dev/null \
     | grep -q '^802-11-wireless$'; then
    has_nm_profile=1
  fi
  if (( has_creds == 0 && has_nm_profile == 0 )); then
    warn "wifi ($wifi_iface) is unmanaged but no creds are recoverable:"
    warn "  • /etc/network/interfaces has no wpa-psk line"
    warn "  • NetworkManager has no saved 802-11-wireless profile"
    warn "Refusing to auto-takeover (would leave you offline)."
    warn "If you want plasma-nm / polybar's wlan pill to work, run:"
    warn "    ${SCRIPT_DIR}/scripts/take-over-wifi.sh"
    warn "after manually putting the SSID + PSK in a place the script"
    warn "can read (or be ready to type them at its prompt)."
    return 0
  fi

  local script="${SCRIPT_DIR}/scripts/take-over-wifi.sh"
  if [[ ! -x "$script" ]]; then
    warn "$script not found / not executable — skipping wifi takeover"
    return 0
  fi

  log "Wifi is unmanaged + creds recoverable → running takeover non-interactively …"
  # `--yes` skips the confirm prompt; the script's pre-import step
  # imports the SSID/PSK from /etc/network/interfaces into NM first,
  # so when wpa_supplicant stops and NM is restarted the network
  # reconnects automatically (autoconnect=yes on the imported profile).
  if "$script" --yes; then
    ok "wifi takeover succeeded — polybar wlan pill should now render"
  else
    warn "wifi takeover failed — see ${script} output above"
    warn "Wifi may have been left in a broken state.  Run the takeover"
    warn "manually after diagnosing: ${SCRIPT_DIR}/scripts/diagnose-wifi.sh"
  fi
}

trigger_backlight_udev() {
  # `brightnessctl`'s Debian package ships
  #   /lib/udev/rules.d/90-brightnessctl.rules
  # which chgrp's /sys/class/backlight/*/brightness to `video` and
  # adds g+w on the `add` event.  In normal operation the package
  # postinst calls `udevadm trigger` so the rule fires immediately;
  # in practice it sometimes doesn't (manual install, --no-triggers
  # apt option, layered images where /sys was already populated, etc.)
  # The symptom is: user is in `video`, brightnessctl runs without
  # error, brightness doesn't change because the sysfs node is still
  # root:root mode 644.  Re-triggering is idempotent and cheap.
  [[ "$VIRT_TYPE" == "physical" ]] || return 0
  command -v udevadm >/dev/null 2>&1 || return 0
  [[ -d /sys/class/backlight ]] && \
    [[ -n "$(ls -A /sys/class/backlight 2>/dev/null)" ]] || return 0
  log "Re-triggering backlight udev rules …"
  sudo udevadm control --reload-rules >/dev/null 2>&1 || true
  sudo udevadm trigger --subsystem-match=backlight >/dev/null 2>&1 || true
  ok "backlight udev rules reloaded"
}

ensure_user_groups() {
  # Some hardware-control utilities require the invoking user to be in
  # specific Unix groups so the kernel's udev rules can hand out write
  # access to /sys and /dev nodes:
  #   • video   — /sys/class/backlight/*/brightness (brightnessctl udev
  #               rule chgrp's these to `video`).  Without it,
  #               `brightnessctl set ±5%` silently no-ops on a laptop —
  #               sysfs returns EACCES, brightnessctl prints to stderr,
  #               but i3 doesn't surface that and the user sees "key
  #               does nothing".  Debian only puts the FIRST install-time
  #               user into `video`; users created with `useradd` later
  #               are not added automatically.
  # Skipped in VMs — no real backlight, no rule needed.
  # Idempotent: usermod -aG is a no-op for an existing membership.
  # Note: group membership only takes effect after the user re-logs in
  # (more precisely, after a fresh login session is started).  We log a
  # reminder when we changed anything.
  [[ "$VIRT_TYPE" == "physical" ]] || return 0
  local grp need_logout=0
  for grp in video; do
    if id -nG "$USER" 2>/dev/null | tr ' ' '\n' | grep -qx "$grp"; then
      ok "$USER is already in group: $grp"
      continue
    fi
    if sudo usermod -aG "$grp" "$USER" 2>/dev/null; then
      ok "added $USER to group: $grp"
      need_logout=1
    else
      warn "failed to add $USER to group: $grp — brightness keys may no-op"
    fi
  done
  if (( need_logout )); then
    warn "group changes require a logout (or reboot) to take effect"
  fi
}

enable_power_services() {
  # TLP — power-saving daemon.  Defaults are sane for laptops and give a
  # 20-40% idle-power win on ThinkPads with no user tuning.  Skipped
  # inside VMs (no battery) and on hyperv (host owns power).
  #
  # CONFLICT: power-profiles-daemon (PPD) and TLP both manage CPU
  # frequency, platform profile, and battery thresholds — they MUST
  # NOT run together.  GNOME 48 (the Debian 13 default desktop) pulls
  # PPD in via task-gnome-desktop, so a fresh T14 install commonly has
  # PPD installed even before we get here.  We purge it before enabling
  # TLP so that whichever was running first doesn't fight us.  If the
  # user prefers PPD's GNOME-integrated UX, they should skip the dotfile
  # install on that machine — these dotfiles are opinionated about TLP.
  if [[ "$VIRT_TYPE" != "physical" ]]; then
    log "Skipping TLP enable — not a physical machine"
  elif is_laptop_chassis || [[ -f "${HOME}/.config/dotfiles-local/allow-desktop-tlp" ]]; then
    if dpkg -l power-profiles-daemon 2>/dev/null | grep -q '^ii'; then
      log "Removing power-profiles-daemon (conflicts with TLP) …"
      sudo systemctl disable --now power-profiles-daemon \
        >/dev/null 2>&1 || true
      sudo DEBIAN_FRONTEND=noninteractive apt-get purge -y \
        power-profiles-daemon >"${LOG_DIR}/apt_ppd_purge.log" 2>&1 \
        || warn "power-profiles-daemon purge failed — see ${LOG_DIR}/apt_ppd_purge.log"
    fi
    if dpkg -l tlp 2>/dev/null | grep -q '^ii'; then
      sudo systemctl enable --now tlp >/dev/null 2>&1 \
        && ok "tlp enabled (laptop power management active)" \
        || warn "tlp enable failed — check \`systemctl status tlp\`"
    fi
  else
    if systemctl is-enabled tlp >/dev/null 2>&1 || systemctl is-active tlp >/dev/null 2>&1; then
      sudo systemctl disable --now tlp >/dev/null 2>&1 || true
      ok "desktop chassis — disabled laptop tlp daemon (prevents USB/PCIe autosuspend)"
    else
      log "desktop chassis — leaving laptop tlp disabled"
    fi
  fi
  # thermald — Intel-only thermal daemon.  Universal ISOs may ship the package
  # on disk even on AMD hosts, so explicitly check CPU_VENDOR=intel and disable
  # it on non-Intel CPUs.
  if [[ "$VIRT_TYPE" == "physical" && "$CPU_VENDOR" == "intel" ]]; then
    if dpkg -l thermald 2>/dev/null | grep -q '^ii'; then
      sudo systemctl enable --now thermald >/dev/null 2>&1 \
        && ok "thermald enabled (Intel thermal protection active)" \
        || warn "thermald enable failed — check \`systemctl status thermald\`"
    fi
  elif systemctl is-enabled thermald >/dev/null 2>&1 || systemctl is-active thermald >/dev/null 2>&1; then
    sudo systemctl disable --now thermald >/dev/null 2>&1 || true
    ok "non-Intel CPU (${CPU_VENDOR}) — disabled Intel-only thermald"
  fi
}

# ============================================================
# Config deployment
# ============================================================
CONFIG_MAP_COMMON=(
  "alacritty:.config/alacritty"
  "gtk-3.0:.config/gtk-3.0"
  "wallpaper:.config/wallpaper"
  "tmux:.config/tmux"
  "nvim:.config/nvim"
  "starship:.config/starship"
  # conky — deployed on BOTH paths, whole directory, no exceptions:
  # on i3 it is the panel itself (launch.sh + conky.conf + helpers);
  # on plasma the helpers are the security-panel widget's data layer
  # — config/plasma/securitypanel/securitypanel_data.py imports its
  # siblings (health/netstat/listenports/network/gpu/clipboard_data)
  # from ~/.config/conky/, so a partial deploy would raise
  # AttributeError on every 5 s tick.  conky.conf's own_window_type
  # stays 'override' on the plasma path (unused; see
  # patch_conky_window_type).
  "conky:.config/conky"
)

# i3 path — X11-only configs that have no Wayland/Plasma equivalent.
# lockscreen is i3lock + ImageMagick neon overlay; under plasma, the
# user gets kscreenlocker driven by config/plasma/kscreenlockerrc.
CONFIG_MAP_I3=(
  "i3:.config/i3"
  "polybar:.config/polybar"
  "picom:.config/picom"
  "rofi:.config/rofi"
  "dunst:.config/dunst"
  "lockscreen:.config/lockscreen"
)

# Plasma path — `config/plasma/*` deploys piece-by-piece to ~/.config
# and ~/.local/share/.  apply-theme.sh runs after to live-apply the
# color scheme and wallpaper (no-op if plasmashell isn't running).
# The autostart entries (deployed separately via deploy_templated_file
# below — they contain @HOME@ that must be substituted at deploy time,
# because the XDG Desktop Entry spec has no %h field code) keep
# apply-theme re-running idempotently on subsequent logins.  (The
# conky.desktop entry is no longer deployed: conky's desktop
# integration is retired on the plasma path — see
# retire_conky_plasma — and the dashboard is the securitypanel
# widget, placed via appletsrc, not XDG autostart.)
#
# IMPORTANT: this array is intentionally EMPTY.  Every plasma file is
# deployed as an individual install -D in the plasma branch of
# deploy_phase, because deploy_one uses `rsync -a --delete` and the
# Plasma-side destinations (~/.local/share/color-schemes/,
# ~/.local/share/konsole/, ~/.config/autostart/) are SHARED dirs that
# other tools (System Settings, Discover, KDE Connect, password
# managers, …) populate.  Using --delete there would silently wipe
# the user's neighboring schemes / profiles / autostart entries on
# every deploy.  Keep this empty unless a future plasma config lives
# in a dotfiles-exclusive subdirectory.
CONFIG_MAP_PLASMA=()

# Headless / dev-server path — shell + security telemetry engine only
# (zero GUI/X11 configs like alacritty, wallpaper, rofi, dunst, polybar).
CONFIG_MAP_HEADLESS=(
  "tmux:.config/tmux"
  "nvim:.config/nvim"
  "starship:.config/starship"
  "conky:.config/conky"
)

# Install the interactive terminal security console (`sectop` / `secpanel`)
# and provenance-verified boot auto-baseliner (`auto_baseline.py` + user
# systemd unit) across ALL install roles (Plasma, i3, headless, dev-server,
# minimal).
install_sectop_and_autobaseline() {
  mkdir -p "${HOME}/.local/bin" "${HOME}/.local/share/dotfiles/securitypanel"
  if [[ -f "${HOME}/.config/conky/sectop.py" ]]; then
    chmod 0755 "${HOME}/.config/conky/sectop.py" 2>/dev/null || true
    ln -sf "../../.config/conky/sectop.py" "${HOME}/.local/bin/sectop"
    ln -sf "../../.config/conky/sectop.py" "${HOME}/.local/bin/secpanel"
    ok ".local/bin/sectop + secpanel (btop-style live security console)"
  fi
  if [[ -f "${SCRIPTS_DIR}/sandbox-run.sh" ]]; then
    install -D -m 0755 "${SCRIPTS_DIR}/sandbox-run.sh" "${HOME}/.local/share/dotfiles/sandbox-run.sh"
    ln -sf "../share/dotfiles/sandbox-run.sh" "${HOME}/.local/bin/dotfiles-sandbox"
    ln -sf "../share/dotfiles/sandbox-run.sh" "${HOME}/.local/bin/sbx"
    ok ".local/bin/dotfiles-sandbox + sbx (Bubblewrap credential/persistence sandbox)"
  fi
  if [[ -f "${SCRIPTS_DIR}/notes-ctl.sh" ]]; then
    install -D -m 0755 "${SCRIPTS_DIR}/notes-ctl.sh" "${HOME}/.local/share/dotfiles/notes-ctl.sh"
    ln -sf "../share/dotfiles/notes-ctl.sh" "${HOME}/.local/bin/notes"
    ln -sf "../share/dotfiles/notes-ctl.sh" "${HOME}/.local/bin/cybernotes"
    if [[ "$HOME" != "/etc/skel" ]]; then
      "${HOME}/.local/bin/notes" --init-only >/dev/null 2>&1 || true
    fi
    ok ".local/bin/notes + cybernotes (0600 Markdown sticky notes CLI)"
  fi
  local ab_src="${DOTFILES_DIR}/plasma/securitypanel/auto_baseline.py"
  local ab_dst="${HOME}/.local/share/dotfiles/securitypanel/auto_baseline.py"
  if [[ -f "$ab_src" ]]; then
    install -D -m 0755 "$ab_src" "$ab_dst"
    ok ".local/share/dotfiles/securitypanel/auto_baseline.py"
  fi
  local ab_unit="dotfiles-auto-baseline.service"
  local ab_unit_src="${DOTFILES_DIR}/plasma/securitypanel/${ab_unit}"
  if [[ -f "$ab_unit_src" ]]; then
    deploy_templated_file "$ab_unit_src" "${HOME}/.config/systemd/user/${ab_unit}" 0644
    local def_wants="${HOME}/.config/systemd/user/default.target.wants"
    mkdir -p "$def_wants"
    ln -sf "../${ab_unit}" "${def_wants}/${ab_unit}"
  fi
}

deploy_one() {
  local src_name="$1" dest_rel="$2"
  local src="${DOTFILES_DIR}/${src_name}"
  local dest="${HOME}/${dest_rel}"
  if [[ ! -e "$src" ]]; then
    echo "    [skip] ${src_name} — not found"
    return 0
  fi
  mkdir -p "$(dirname "$dest")"
  # --delete keeps the deploy in sync (orphan files on the destination
  # get removed when their source disappears, e.g. when conky-listen.conf
  # was retired).  --exclude filters dev cruft that shouldn't deploy:
  # Python bytecode caches, git metadata, macOS metadata.
  rsync -a --delete \
        --exclude='__pycache__' \
        --exclude='*.pyc' \
        --exclude='.git' \
        --exclude='.DS_Store' \
        "${src}/" "${dest}/" 2>/dev/null \
    || cp -rT "$src" "$dest"
  echo "    [ok] ${src_name} → ~/${dest_rel}"
}

# ============================================================
# Per-host override layer (~/.config/dotfiles-local/)
# ============================================================
# Users with per-machine state (e.g. a 28px conky panel on a 1080p
# laptop vs. a 36px panel on a 4K desktop) drop overrides into
# ~/.config/dotfiles-local/<thing>/.  Anything there is rsync'd OVER
# the repo-deployed files at the end of deploy_phase, so the local
# override wins without us having to fork the repo per host.
#
# Convention:
#   ~/.config/dotfiles-local/conky/conky.conf  →  overrides
#   ~/.config/conky/conky.conf                  (repo-deployed)
#
# The override dir is INTENTIONALLY outside the repo (user-managed,
# not git-tracked).  On a clean install nothing exists and apply_local_overrides
# is a no-op except for creating the empty dir + README.
#
# Scope is tight: only files under ~/.config/<...> are layered.  System
# files under /etc/ are NOT overridable via this mechanism — those go
# through the harden/install paths with explicit sudo writes, and a
# user-writable override file would defeat the security intent.
#
# Escape hatch:  DOTFILES_NO_LOCAL=1 ./local_setup.sh  disables the
# overlay step entirely for the current run.

# Path constant.  Single source of truth so --show-overrides + deploy_phase
# can't drift out of sync.
DOTFILES_LOCAL_DIR="${HOME}/.config/dotfiles-local"

# Write the explainer README on first install.  We refuse to overwrite
# an existing README so the user can replace it with their own notes
# (e.g. "machine = T14, panel=28px, see scripts/foo.sh") without us
# clobbering them on every re-run.
_write_local_overrides_readme() {
  local readme="${DOTFILES_LOCAL_DIR}/README"
  [[ -e "$readme" ]] && return 0
  cat > "$readme" <<'EOF'
# ~/.config/dotfiles-local/
#
# Per-host overrides applied AFTER `./local_setup.sh deploy` rsyncs the
# repo-shipped configs.  Use this dir for machine-specific tweaks that
# you don't want to commit to the dotfiles repo.
#
# Layout — mirrors ~/.config/:
#
#   ~/.config/dotfiles-local/conky/conky.conf
#       overrides  ~/.config/conky/conky.conf
#
#   ~/.config/dotfiles-local/polybar/config.ini
#       overrides  ~/.config/polybar/config.ini
#
# Mechanics:
#   • deploy_phase() rsyncs config/<thing>/ → ~/.config/<thing>/ (with
#     --delete: orphaned files in ~/.config/<thing>/ are removed).
#   • Then apply_local_overrides() rsyncs ~/.config/dotfiles-local/<thing>/
#     → ~/.config/<thing>/ (WITHOUT --delete: overrides only add or
#     replace; they don't strip repo files that have no local mate).
#
# To disable for a single run:
#   DOTFILES_NO_LOCAL=1 ./local_setup.sh
#
# To list overrides currently in effect:
#   ./local_setup.sh --show-overrides
#
# What NOT to put here:
#   • Anything under /etc/ — system files use a separate (sudo install)
#     path and intentionally can't be overridden by user-writable files.
#   • Secrets — this dir is mode 0700 by default but it lives under
#     $HOME; treat it like the rest of ~/.config (not a vault).
EOF
  chmod 0644 "$readme" 2>/dev/null || true
}

# Ensure ~/.config/dotfiles-local/ exists.  Called from deploy_phase and
# --show-overrides; idempotent.
ensure_local_overrides_dir() {
  local fresh=0
  [[ -d "$DOTFILES_LOCAL_DIR" ]] || fresh=1
  mkdir -p "$DOTFILES_LOCAL_DIR"
  chmod 0700 "$DOTFILES_LOCAL_DIR" 2>/dev/null || true
  # Only write the README on FIRST creation — see comment above.
  if (( fresh )); then
    _write_local_overrides_readme
    log "Created ${DOTFILES_LOCAL_DIR}/ (per-host override layer; see README)"
  fi
}

# Apply user-managed overrides on top of repo-deployed configs.
# Honoured by deploy_phase().  Skipped entirely under DOTFILES_NO_LOCAL=1.
# Tightly scoped to ~/.config/ — refuses to touch /etc/ or paths outside
# $HOME even if the user creates weird subdirs.
apply_local_overrides() {
  if [[ "${DOTFILES_NO_LOCAL:-0}" == "1" ]]; then
    log "DOTFILES_NO_LOCAL=1 — skipping per-host override layer"
    return 0
  fi
  ensure_local_overrides_dir
  # Nothing to do if user hasn't dropped any overrides.
  shopt -s nullglob
  local sub overrode=0
  for sub in "${DOTFILES_LOCAL_DIR}"/*/; do
    local name dest
    name="$(basename "$sub")"
    # Skip metadata-y names that aren't config subtrees.
    [[ "$name" == "README" || "$name" == ".git" ]] && continue
    dest="${HOME}/.config/${name}"
    # SAFETY: refuse to write outside ~/.config.  If a malicious or
    # mistyped symlink in the override tree resolves elsewhere, bail.
    case "$(readlink -f "$dest" 2>/dev/null || echo "$dest")" in
      "${HOME}/.config/"*) ;;
      *) warn "    [skip] override ${name} — resolves outside ~/.config"; continue ;;
    esac
    mkdir -p "$dest"
    # NOTE: NO --delete here.  Overrides should ADD/REPLACE files, not
    # remove repo-shipped files that the user didn't bother to override.
    rsync -a \
          --exclude='__pycache__' \
          --exclude='*.pyc' \
          --exclude='.git' \
          --exclude='.DS_Store' \
          "$sub" "${dest}/" 2>/dev/null || true
    echo "    [override] ${DOTFILES_LOCAL_DIR}/${name}/  →  ~/.config/${name}/"
    overrode=1
  done
  shopt -u nullglob
  if (( overrode == 0 )); then
    log "  (no per-host overrides under ${DOTFILES_LOCAL_DIR}/)"
  fi
}

# List files currently differing from repo defaults due to local overrides.
# Driven by --show-overrides.  Read-only; safe to run any time.
show_overrides() {
  ensure_local_overrides_dir
  echo "Per-host overrides under ${DOTFILES_LOCAL_DIR}/"
  echo "(comparing against repo source in ${DOTFILES_DIR}/)"
  echo
  shopt -s nullglob
  local sub any=0
  for sub in "${DOTFILES_LOCAL_DIR}"/*/; do
    local name="$(basename "$sub")"
    [[ "$name" == "README" || "$name" == ".git" ]] && continue
    local repo_src="${DOTFILES_DIR}/${name}"
    if [[ ! -d "$repo_src" ]]; then
      echo "  [extra]    ${name}/  (no repo source — overrides add files only)"
      any=1
      continue
    fi
    # Walk the override tree and diff each file against the repo source.
    local f rel
    while IFS= read -r -d '' f; do
      rel="${f#${sub}}"
      if [[ ! -f "${repo_src}/${rel}" ]]; then
        echo "  [add]      ${name}/${rel}  (not present in repo)"
      elif ! cmp -s "$f" "${repo_src}/${rel}"; then
        echo "  [override] ${name}/${rel}"
      else
        echo "  [same]     ${name}/${rel}  (identical to repo — override is a no-op)"
      fi
      any=1
    done < <(find "$sub" -type f -print0 2>/dev/null)
  done
  shopt -u nullglob
  if (( any == 0 )); then
    echo "  (no overrides; ${DOTFILES_LOCAL_DIR}/ is empty)"
  fi
  echo
  echo "Disable for one run:  DOTFILES_NO_LOCAL=1 ./local_setup.sh"
}

patch_picom_backend() {
  # xrender for VMs (no GLX/DRI2 reliably), glx for physical
  local conf="${HOME}/.config/picom/picom.conf"
  [[ -f "$conf" ]] || return 0
  if [[ "$VIRT_TYPE" == "physical" && "$GPU_VENDOR" != "none" ]]; then
    sed -i 's/^backend.*=.*/backend = "glx";/'    "$conf"
    sed -i 's/^use-damage.*=.*/use-damage = true;/' "$conf"
    ok "picom backend → glx"
  else
    sed -i 's/^backend.*=.*/backend = "xrender";/' "$conf"
    sed -i 's/^use-damage.*=.*/use-damage = false;/' "$conf"
    ok "picom backend → xrender"
  fi
}

patch_conky_window_type() {
  # Runtime swap of `own_window_type` in the deployed conky.conf, mirroring
  # the patch_picom_backend pattern.  Why this needs to differ:
  #
  #   • i3   (X11/EWMH)   — 'override' produces an unmanaged window that
  #                         i3 ignores entirely.  Correct under X11.
  #   • plasma (Wayland)  — the conky *window* no longer exists on the
  #                         plasma path: retire_conky_plasma() removes
  #                         the desktop integration (autostart entry,
  #                         kwinrulesrc pin rule, running processes)
  #                         and the org.dotfiles.securitypanel widget
  #                         takes over the same real-time data.  So the
  #                         plasma branch is a deliberate no-op — the
  #                         deployed conky.conf keeps 'override'
  #                         (correct if the user ever launches conky by
  #                         hand, and what a future --desktop=i3 switch
  #                         wants), and nothing is relaunched.
  #
  # Live-DE detection (NOT $DESKTOP):
  #   $DESKTOP carries the value of --desktop= passed to this script,
  #   which can drift from the session the user is actually running.
  #   E.g. they ran setup with --desktop=i3 (the default), then logged
  #   into Plasma — under the old logic, conky would be patched as
  #   'override' (i3-correct) and pop to the front under KWin.
  #
  #   Detect the actual desktop right now via the same three signals
  #   install-apps.sh's resolve_profile() uses: process check first
  #   (most authoritative), then XDG_CURRENT_DESKTOP, then $DESKTOP
  #   as last-resort fallback for non-interactive runs.
  local conf="${HOME}/.config/conky/conky.conf"
  [[ -f "$conf" ]] || return 0

  local live_de=""
  if command -v pgrep >/dev/null 2>&1; then
    if pgrep -x plasmashell >/dev/null 2>&1; then
      live_de="plasma"
    elif pgrep -x i3 >/dev/null 2>&1; then
      live_de="i3"
    fi
  fi
  if [[ -z "$live_de" && -n "${XDG_CURRENT_DESKTOP:-}" ]]; then
    case "${XDG_CURRENT_DESKTOP,,}" in
      *kde*|*plasma*) live_de="plasma" ;;
      *i3*)           live_de="i3" ;;
    esac
  fi
  [[ -z "$live_de" ]] && live_de="$DESKTOP"

  case "$live_de" in
    plasma)
      # No-op — see function header.  The plasma path retires conky's
      # desktop integration (retire_conky_plasma) and the
      # securitypanel widget replaces it, so there is no conky window
      # to patch and nothing to relaunch.  Early return also skips
      # _conky_relaunch below (correct: no conky should be running on
      # this path after retirement).
      ok "conky: plasma path — desktop integration retired, nothing to patch"
      return 0
      ;;
    i3|*)
      sed -i "s/own_window_type[[:space:]]*=[[:space:]]*'[^']*'/own_window_type    = 'override'/" "$conf"
      ok "conky own_window_type → override (live desktop: ${live_de:-unknown, defaulting i3})"
      ;;
  esac

  # Restart any already-running conky so it picks up the new
  # own_window_type AND the KWin rule classifies it on first map.
  # Otherwise the window currently on screen keeps its pre-deploy type
  # and stays at whatever stacking layer it was on — including front.
  _conky_relaunch
}

# Re-launch conky so any already-running instance picks up the patched
# own_window_type.  i3 path only — patch_conky_window_type returns
# early on plasma (retired desktop integration, nothing running).
# Reuses the canonical launch.sh which already does pkill-and-wait.
_conky_relaunch() {
  local launcher="${HOME}/.config/conky/launch.sh"
  [[ -x "$launcher" ]] || return 0
  # Setsid + nohup so the daemonised conky survives this setup process
  # exiting.  DISPLAY check is inside the launcher; if we're in a TTY
  # without an X/Wayland session it exits cleanly.
  if [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
    setsid nohup "$launcher" >/dev/null 2>&1 < /dev/null &
    disown 2>/dev/null || true
    ok "conky relaunched (picks up patched config)"
  else
    log "no display session — skipping conky relaunch (will start on next login)"
  fi
}

# Substitute @HOME@ in a template and root-install the result to $dest.
# Used for kscreenlockerrc + lightdm greeter — both reference $HOME paths
# without embedding the user's actual home in the repo file.  Python
# str.replace beats sed/awk/bash here for the same reason documented at
# the lightdm site: $HOME may contain `&`, `\`, or the sed delimiter.
deploy_templated_file() {
  local src="$1" dest="$2" mode="${3:-0644}"
  [[ -f "$src" ]] || return 0
  if [[ "$dest" == /etc/* ]]; then
    # Stream directly into root `install /dev/stdin` with isolated Python (-I)
    # so root-owned /etc/* configs are never staged through user-owned /tmp.
    /usr/bin/python3 -I -c '
import sys
src, home, repo = sys.argv[1], sys.argv[2], sys.argv[3]
with open(src, "r", encoding="utf-8") as fh:
    data = fh.read()
sys.stdout.write(data.replace("@HOME@", home).replace("@DOTFILES_REPO@", repo))
' "$src" "$HOME" "$SCRIPT_DIR" \
      | sudo install -D -m "$mode" -o root -g root /dev/stdin "$dest" \
      || die "template substitution/install failed for $src -> $dest"
  else
    local tmp; tmp="$(mktemp)" || die "mktemp failed for $src"
    # shellcheck disable=SC2064
    trap "rm -f '$tmp'; trap - RETURN" RETURN
    /usr/bin/python3 -I -c '
import sys
src, home, repo = sys.argv[1], sys.argv[2], sys.argv[3]
with open(src, "r", encoding="utf-8") as fh:
    data = fh.read()
sys.stdout.write(data.replace("@HOME@", home).replace("@DOTFILES_REPO@", repo))
' "$src" "$HOME" "$SCRIPT_DIR" > "$tmp" \
      || die "template substitution failed for $src"
    install -D -m "$mode" "$tmp" "$dest"
  fi
  ok "$dest (templated for \$HOME)"
}

# ============================================================
# Plasma security panel — org.dotfiles.securitypanel widget
# ============================================================
# On the plasma path the top-right dashboard is a native Plasma
# desktop widget, not an XWayland conky window.  The data layer is
# the same refactored helpers deployed to ~/.config/conky/
# (CONFIG_MAP_COMMON) — a poller user service aggregates them every
# 5 s into $XDG_RUNTIME_DIR/dotfiles/security-panel.json plus per-
# cell QML wrapper documents that the widget's Loader re-reads
# (one unique file path per document: the QQmlEngine caches compiled
# wrappers by resolved path).  Full docs: readme/plasma.md →
# "Security panel widget".
SECURITY_PANEL_PLASMID="org.dotfiles.securitypanel"
SECURITY_PANEL_UNIT="dotfiles-security-panel"

sp_user_bus() {
  # Best-effort: make the user systemd/dbus bus reachable from this
  # context.  A graphical terminal already has DBUS_SESSION_BUS_ADDRESS;
  # an ssh/tty context does not — but logind keeps the user manager's
  # socket at /run/user/<uid>/bus, so pointing at it works.
  if [[ -z "${DBUS_SESSION_BUS_ADDRESS:-}" && -S "/run/user/$(id -u)/bus" ]]; then
    export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$(id -u)/bus"
  fi
  [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]]
}

sp_shell_unit() {
  # Name of the user unit running plasmashell, or nothing.  Plasma
  # ships plasma-plasmashell.service as a user unit.  If we can't
  # identify one we refuse to restart the compositor blind (the
  # grid-step measurement falls back to the standard matrix instead).
  if ! sp_user_bus; then return 0; fi
  local u
  u="$(systemctl --user list-unit-files 2>/dev/null | awk '{print $1}' \
       | grep -E '^(plasma-plasmashell|plasmashell)\.service$' | head -1)"
  printf '%s\n' "${u:-}"
}

sp_shell_down() {
  # Stop plasmashell (user unit $1).  appletsrc is owned by the
  # running session — every offline write happens while it is down
  # (mid-session edits race the session writer; on the VM test rig
  # layout reloads crashed the shell).  Returns 1 if the shell is
  # still up after 15 s — caller must NOT write appletsrc then.
  local u="${1:-}"
  if [[ -z "$u" ]]; then return 1; fi
  systemctl --user stop "$u" 2>/dev/null || true
  local _i
  for _i in $(seq 1 30); do
    if ! have pgrep || ! pgrep -x plasmashell >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

sp_shell_up() {
  # Start plasmashell (user unit $1) and wait for it to settle
  # (desktop containment loaded, lock screen gone).  No-op success
  # if no unit is given (session was down — nothing to bring up).
  local u="${1:-}"
  if [[ -z "$u" ]]; then return 0; fi
  systemctl --user reset-failed "$u" 2>/dev/null || true
  systemctl --user start "$u" 2>/dev/null || true
  local _i
  for _i in $(seq 1 60); do
    if have pgrep && pgrep -x plasmashell >/dev/null 2>&1; then break; fi
    sleep 0.5
  done
  if ! have pgrep || ! pgrep -x plasmashell >/dev/null 2>&1; then
    return 1
  fi
  sleep 6
  return 0
}

sp_screenshot() {
  # Full-screen shot to $1.  Wayland → spectacle (`-b -n -f -o`). Never
  # fall back to X11 `import` on a Wayland session (captures black/Xwayland).
  local out="$1"
  if [[ -n "${WAYLAND_DISPLAY:-}" ]]; then
    if have spectacle && spectacle -b -n -f -o "$out" 2>/dev/null; then
      return 0
    fi
    return 1
  fi
  if [[ -n "${DISPLAY:-}" ]] && have import; then
    if import -window root "$out" 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

sp_unlock() {
  # Best-effort ksmserver unlock before shots ONLY if currently active.
  # Never pkill kscreenlocker_greet directly (can break PAM/logind lock state).
  local q active=""
  for q in qdbus6 qdbus-qt6 qdbus; do
    if have "$q"; then
      active="$("$q" org.freedesktop.ScreenSaver /ScreenSaver GetActive 2>/dev/null || true)"
      if [[ "$active" == "true" ]]; then
        "$q" org.kde.ksmserver /ScreenSaver SetActive false 2>/dev/null || true
        sleep 2
      fi
      break
    fi
  done
  return 0
}

install_cybernotes_widget() {
  # Deploy the theme-native org.dotfiles.cybernotes Plasma 6 sticky-note widget
  # (backed by KDE's pure-C++ NoteManager + ~/.local/share/plasma_notes 0700).
  local src="${DOTFILES_DIR}/plasma/plasmoids/org.dotfiles.cybernotes"
  local dest="${HOME}/.local/share/plasma/plasmoids/org.dotfiles.cybernotes"
  [[ -d "$src" ]] || return 0

  # Ensure KDE's plasma-widgets-addons (provides org.kde.plasma.private.notes
  # C++ NoteManager for live 2-way ~/.local/share/plasma_notes sync) is present
  # on existing machines running `./local_setup.sh deploy --plasma`.
  local pkg_installed_now=0
  if [[ "$HOME" != "/etc/skel" ]] && ! dpkg -s plasma-widgets-addons >/dev/null 2>&1; then
    log "Installing plasma-widgets-addons (org.kde.plasma.private.notes backend for Cyber Notes) …"
    if sudo DEBIAN_FRONTEND=noninteractive apt-get install -y plasma-widgets-addons >/dev/null 2>&1 \
       || (sudo apt-get update -qq >/dev/null 2>&1 \
           && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y plasma-widgets-addons >/dev/null 2>&1); then
      ok "plasma-widgets-addons installed (org.kde.plasma.private.notes ready)"
      pkg_installed_now=1
    else
      warn "could not auto-install plasma-widgets-addons — Cyber Notes will use local config fallback until \`sudo apt install -y plasma-widgets-addons\`"
    fi
  fi

  local cn_changed=0
  if [[ ! -d "$dest" ]]; then
    cn_changed=1
  else
    local _r
    while IFS= read -r -d '' _r; do
      if [[ ! -f "${dest}/${_r}" ]] || ! cmp -s "${src}/${_r}" "${dest}/${_r}" 2>/dev/null; then
        cn_changed=1; break
      fi
    done < <(cd "$src" && find . -type f ! -path '*/__pycache__/*' ! -name '*.pyc' -printf '%P\0')
  fi

  rm -rf "$dest"
  if have kpackagetool6; then
    kpackagetool6 -t Plasma/Applet -i "$src" >/dev/null 2>&1 || true
  fi
  local rel failed=0
  while IFS= read -r -d '' rel; do
    install -D -m 0644 "${src}/${rel}" "${dest}/${rel}" || failed=1
  done < <(cd "$src" && find . -type f ! -path '*/__pycache__/*' ! -name '*.pyc' -printf '%P\0')
  if [[ "$failed" -eq 0 ]]; then
    ok "plasmoid org.dotfiles.cybernotes → .local/share/plasma/plasmoids/"
  else
    warn "plasmoid org.dotfiles.cybernotes copied with errors"
  fi

  # Reload plasmashell cleanly if QML changed or backend package was just
  # installed, purging stale QML cache first so prior import errors clear.
  local appletsrc="${HOME}/.config/plasma-org.kde.plasma.desktop-appletsrc"
  if [[ "$cn_changed" -eq 1 || "$pkg_installed_now" -eq 1 ]] \
     && grep -q 'plugin=org.dotfiles.cybernotes' "$appletsrc" 2>/dev/null \
     && have pgrep && pgrep -x plasmashell >/dev/null 2>&1; then
    rm -rf "${HOME}/.cache/plasmashell/qmlcache" 2>/dev/null || true
    local _ps_unit; _ps_unit="$(sp_shell_unit)"
    if [[ -n "$_ps_unit" ]] && systemctl --user restart "$_ps_unit" >/dev/null 2>&1; then
      ok "reloaded ${_ps_unit} (updated Cyber Notes QML active; Edit-Mode geometry preserved)"
    fi
  fi
}

seed_cybernotes_placement() {
  # One-time non-overlapping placement of org.dotfiles.cybernotes just to the
  # left of org.dotfiles.securitypanel.  Guarded by ~/.local/state/dotfiles/
  # cybernotes-seeded so moving, resizing, or removing the widget in Edit Mode
  # is permanently respected on future deploys.
  [[ "$HOME" != "/etc/skel" ]] || return 0
  local appletsrc="${HOME}/.config/plasma-org.kde.plasma.desktop-appletsrc"
  local marker="${HOME}/.local/state/dotfiles/cybernotes-seeded"

  if grep -q 'plugin=org.dotfiles.cybernotes' "$appletsrc" 2>/dev/null; then
    mkdir -p "$(dirname "$marker")"
    touch "$marker"
    ok "cybernotes placement already present — preserving your Edit-Mode position & size"
    return 0
  fi
  if [[ -f "$marker" ]]; then
    return 0
  fi
  if [[ ! -f "$appletsrc" ]]; then
    return 0
  fi

  local unit; unit="$(sp_shell_unit)"
  local shell_up=0
  if have pgrep && pgrep -x plasmashell >/dev/null 2>&1; then
    shell_up=1
  fi
  if [[ "$shell_up" -eq 1 ]]; then
    if [[ -z "$unit" ]] || ! sp_shell_down "$unit"; then
      log "plasmashell up and not stoppable — add Cyber Notes via Edit Mode → Add Widgets"
      return 0
    fi
  fi

  python3 - "$appletsrc" <<'PYCN'
import os, re, sys

path = sys.argv[1]
lines = open(path, encoding="utf-8", errors="ignore").read().splitlines()
if any(l.strip() == "plugin=org.dotfiles.cybernotes" for l in lines):
    sys.exit(0)

# Prefer the containment already holding securitypanel, else primary folder containment
cid = None
sp_id = None
cur_cid = None
in_app_cid = None
in_app_id = None
c_plugin = {}
c_screen = {}
cont_re = re.compile(r"^\[Containments\]\[(\d+)\]$")
app_re = re.compile(r"^\[Containments\]\[(\d+)\]\[Applets\]\[(\d+)\]$")
for l in lines:
    s = l.strip()
    m = cont_re.match(s)
    if m:
        cur_cid = int(m.group(1))
        in_app_cid = in_app_id = None
        continue
    am = app_re.match(s)
    if am:
        cur_cid = None
        in_app_cid = int(am.group(1))
        in_app_id = int(am.group(2))
        continue
    if s.startswith("["):
        cur_cid = in_app_cid = in_app_id = None
        continue
    if in_app_cid is not None and s == "plugin=org.dotfiles.securitypanel":
        cid = in_app_cid
        sp_id = in_app_id
    if cur_cid is not None:
        if s.startswith("plugin="):
            c_plugin[cur_cid] = s.split("=", 1)[1].strip()
        elif s.startswith("lastScreen="):
            try:
                c_screen[cur_cid] = int(s.split("=", 1)[1].strip())
            except ValueError:
                pass

if cid is None:
    folders = [c for c, pl in c_plugin.items()
               if pl in ("org.kde.plasma.folder", "org.kde.desktopcontainment")]
    if folders:
        folders.sort(key=lambda c: (0 if c_screen.get(c, 99) == 0 else 1, c_screen.get(c, 99), c))
        cid = folders[0]
    else:
        cid = 1

allids = [int(m) for m in re.findall(r"^\[Containments\]\[\d+\]\[Applets\]\[(\d+)\]$", "\n".join(lines), re.M)]
nid = (max(allids) + 1) if allids else 1
cont_tag = "[Containments][%d]" % cid

# Place 368x432 sticky note neatly to the left of securitypanel on every ItemGeometries row
W_NOTE, H_NOTE = 368, 432
out = []
in_c = False
placed_rows = 0
for l in lines:
    s = l.strip()
    if s == cont_tag:
        in_c = True
    elif s.startswith("["):
        in_c = False
    if in_c and s.startswith("ItemGeometries"):
        pre, _, body = s.partition("=")
        entries = [e for e in body.split(";") if e]
        x = 32
        if sp_id is not None:
            for e in entries:
                if e.startswith("Applet-%d:" % sp_id):
                    try:
                        sp_x = int(e.split(":", 1)[1].split(",")[0])
                        x = max(16, sp_x - W_NOTE - 16)
                    except (ValueError, IndexError):
                        pass
                    break
        entries.append("Applet-%d:%d,16,%d,%d,0" % (nid, x, W_NOTE, H_NOTE))
        out.append(pre + "=" + ";".join(entries) + ";")
        placed_rows += 1
        continue
    out.append(l)

if placed_rows == 0:
    # No ItemGeometries rows yet under cont_tag: seed a Horizontal fallback
    ins = None
    for k, l in enumerate(out):
        if l.strip() == cont_tag:
            ins = k + 1
            while ins < len(out) and not out[ins].strip().startswith("["):
                ins += 1
            break
    if ins is not None:
        out.insert(ins, "ItemGeometriesHorizontal=Applet-%d:32,16,%d,%d,0;" % (nid, W_NOTE, H_NOTE))

last_c = -1
cur_c = False
for k, l in enumerate(out):
    s = l.strip()
    if s.startswith("["):
        cur_c = s.startswith(cont_tag)
    if cur_c:
        last_c = k

block = [
    "",
    "%s[Applets][%d]" % (cont_tag, nid),
    "immutability=1",
    "plugin=org.dotfiles.cybernotes",
    "",
    "%s[Applets][%d][Configuration][General]" % (cont_tag, nid),
    "bgStyle=glass",
    "fontSize=10",
    "noteId=quicknotes.md",
]
if last_c >= 0:
    out = out[:last_c + 1] + block + out[last_c + 1:]
else:
    out = out + block

tmp = path + ".tmp.%d" % os.getpid()
with open(tmp, "w", encoding="utf-8") as f:
    f.write("\n".join(out) + "\n")
os.replace(tmp, path)
PYCN

  mkdir -p "$(dirname "$marker")"
  touch "$marker"
  if [[ "$shell_up" -eq 1 ]]; then
    sp_shell_up "$unit" || warn "plasmashell did not come back up cleanly"
  fi
  ok "cybernotes sticky-note widget placed beside Security Panel (drag/resize anytime in Edit Mode)"
}

retire_conky_plasma() {
  # Plasma-path conky retirement (user requirement): when (re)installing
  # on the plasma path, if conky is DETECTED at the place the
  # securitypanel widget should occupy, DELETE conky's desktop
  # integration and install the widget instead.  "Deleting conky" is
  # the integration ONLY — the conky-all package stays in
  # BASE_PACKAGES (the python helpers under ~/.config/conky/ are the
  # widget's data layer, and a later --desktop=i3 switch works without
  # package surgery).  Idempotent: a second run detects nothing and
  # is a no-op.
  local detected=()
  # our_conky = evidence THIS repo's conky integration exists (any of
  # detectors 1–3).  Detector 4 alone (a running conky) may be the
  # user's OWN custom conky — the pkill below must not fire on that.
  local our_conky=0
  local conky_running=0

  # 1) XDG autostart entries — classify by CONTENT, not filename (the
  #    user may have renamed ours).  Scan every autostart entry;
  #    OURS = Exec references conky AND our conky.conf
  #    (Exec=…(@HOME@|~)/.config/conky/…, as the old deploy shipped), or
  #    carries the old "cyberpunk dotfiles" Name → remove.  A conky
  #    entry pointing elsewhere (another tool's) is DETECTED (so the
  #    user sees it) but is not ours → warn, leave, and it must NOT set
  #    our_conky (no pkill on it).
  local c
  local -a autostarts=()          # ours → removed below
  local -a foreign_autostarts=()  # foreign conky → warn, leave
  for c in "${HOME}"/.config/autostart/*.desktop; do
    [[ -e "$c" ]] || continue
    if grep -qEi '^[[:space:]]*exec=.*((\.config/|@HOME@/)conky/|conky.*/conky\.conf)' "$c" 2>/dev/null \
       || { grep -qi 'conky' "$c" 2>/dev/null && grep -qi 'cyberpunk dotfiles' "$c" 2>/dev/null; }; then
      detected+=("autostart/$(basename "$c")")
      autostarts+=("$c"); our_conky=1
    elif grep -qi 'conky' "$c" 2>/dev/null; then
      detected+=("autostart/$(basename "$c") (foreign conky)")
      foreign_autostarts+=("$c")
    fi
  done
  # System-wide autostart — the repo never installs here; if one exists
  # it is foreign/pre-existing.  Detect + warn only, never delete a
  # root-owned system file.
  for c in /etc/xdg/autostart/conky*.desktop; do
    [[ -e "$c" ]] || continue
    detected+=("autostart /etc/xdg (system-wide), warn only: $(basename "$c")")
  done
  # 2) KWin pin rule in the live kwinrulesrc (shipped by the old deploy;
  #    the repo file carries ONLY this rule — evidence: full-repo grep
  #    2026-09 — so nothing else depends on the file existing)
  local kwinrulesrc="${HOME}/.config/kwinrulesrc"
  if [[ -f "$kwinrulesrc" ]] \
     && grep -q 'conky-desktop-pin' "$kwinrulesrc" 2>/dev/null; then
    detected+=("kwinrulesrc conky-desktop-pin rule")
    our_conky=1
  fi
  # 3) conky.conf still carrying the old plasma patch
  #    (own_window_type='normal' was the plasma marker this script's
  #    previous version wrote)
  local conf="${HOME}/.config/conky/conky.conf"
  if [[ -f "$conf" ]] \
     && grep -q "own_window_type[[:space:]]*=[[:space:]]*'normal'" "$conf" 2>/dev/null; then
    detected+=("conky.conf own_window_type='normal' (pre-patch residue)")
    our_conky=1
  fi
  # 4) running conky process(es) — on Plasma, ANY running conky window
  # (including `/usr/bin/conky --daemonize --pause=1` respawned by KDE
  # fallback session restore from /usr/share/applications/conky.desktop)
  # must be stopped unconditionally.
  if have pgrep && pgrep -u "${UID:-$(id -u)}" -x conky >/dev/null 2>&1; then
    conky_running=1
    detected+=("running conky process(es)")
    our_conky=1
  fi
  # 5) KDE session-restore files (X11 ksmserverrc + Plasma 6 Wayland
  # plasmasessionrestore + ~/.config/session/*conky*) carrying saved conky
  local ksmrc="${HOME}/.config/ksmserverrc"
  local psr_state="${HOME}/.local/state/plasmasessionrestore"
  if [[ -f "$ksmrc" ]] && grep -qi 'conky' "$ksmrc" 2>/dev/null \
     && ! grep -qiE '^excludeApps=.*conky' "$ksmrc" 2>/dev/null; then
    detected+=("ksmserverrc saved conky session")
    our_conky=1
  elif [[ -f "$ksmrc" ]] && grep -qiE '^(command|program|restartCommand)[0-9]+=.*conky' "$ksmrc" 2>/dev/null; then
    detected+=("ksmserverrc saved conky session")
    our_conky=1
  fi
  if [[ -f "$psr_state" ]] && grep -qi 'conky' "$psr_state" 2>/dev/null; then
    detected+=("plasmasessionrestore saved conky entry")
    our_conky=1
  fi
  if compgen -G "${HOME}/.config/session/*conky*" >/dev/null 2>&1; then
    detected+=("session/*conky* residue")
    our_conky=1
  fi
  # 6) Mask /usr/share/applications/conky.desktop for KDE if conky.desktop
  # exists system-wide (prevents KService / plasma-fallback-session-restore
  # from ever launching conky even if conky-all is installed on a multi-WM box).
  local user_conky_app="${HOME}/.local/share/applications/conky.desktop"
  if [[ -f /usr/share/applications/conky.desktop ]] \
     && ! grep -q '^Hidden=true$' "$user_conky_app" 2>/dev/null; then
    detected+=("unmasked system conky.desktop")
    our_conky=1
  fi

  if [[ ${#detected[@]} -eq 0 ]]; then
    ok "conky: no desktop integration detected on plasma path (already retired)"
    return 0
  fi

  log "retiring conky desktop integration on plasma path: ${detected[*]}"

  # (1) XDG autostart entries — remove OURS (they keep conky launching
  # at every boot); leave foreign conky autostarts with a warning.
  local c
  for c in "${autostarts[@]}"; do
    [[ -e "$c" ]] || continue
    rm -f "$c" && ok "removed autostart/$(basename "$c")"
  done
  for c in "${foreign_autostarts[@]}"; do
    warn "foreign conky autostart present, left alone: $c"
  done

  # (2) kwinrulesrc pin — surgical two-pass removal: drop the
  # [conky-desktop-pin] section, remove the name from rules=,
  # decrement count=, preserve every other rule.  The file stays
  # valid KConfig (KWin reads count= + rules=); if the pin was the
  # only rule the file ends up `[General] count=0 rules=` — a valid
  # empty ruleset.
  if [[ -f "$kwinrulesrc" ]] \
     && grep -q 'conky-desktop-pin' "$kwinrulesrc" 2>/dev/null; then
    # Token-aware, not line-aware: KConfig may carry count=/rules=
    # one-per-line (repo state) or combined (count=1 rules=...) —
    # rewrite only the matching tokens, preserve the rest of the
    # line.  count= is decremented only in [General] (where KWin
    # keeps it) and only if the pin was actually listed.
    if python3 - "$kwinrulesrc" <<'PYEOF'
import re, sys
path = sys.argv[1]
NAME = "conky-desktop-pin"
lines = open(path).read().splitlines()
has_block = any(l.strip() == "[" + NAME + "]" for l in lines)
RULES_RE = re.compile(r"\brules=([^\s=]*)")
def rule_names(l):
    m = RULES_RE.search(l)
    if not m:
        return None
    return [r for r in m.group(1).split(";") if r]
has_rule = any(NAME in (rule_names(l) or []) for l in lines)
if not (has_block or has_rule):
    print("absent (race — removed between detect and surgery)")
    sys.exit(0)
section = ""
skip = False
out = []
for l in lines:
    s = l.strip()
    if s.startswith("["):
        section = s.strip("[]")
        skip = (section == NAME)
        if skip:
            continue  # drop the section header entirely
        out.append(l)
        continue
    if skip:
        continue
    names = rule_names(l)
    if has_rule and names is not None and NAME in names:
        names = [n for n in names if n != NAME]
        l = RULES_RE.sub("rules=" + ";".join(names), l, count=1)
    if has_rule and section == "General" and re.search(r"\bcount=\d+", l):
        l = re.sub(r"\bcount=(\d+)",
                   lambda m: "count=" + str(max(0, int(m.group(1)) - 1)),
                   l, count=1)
    out.append(l)
open(path, "w").write("\n".join(out) + "\n")
print("removed block=%s rule=%s" % (has_block, has_rule))
PYEOF
    then
      ok "removed conky-desktop-pin from kwinrulesrc"
    else
      warn "kwinrulesrc surgery failed — inspect ${HOME}/.config/kwinrulesrc"
    fi
  fi

  # (3) restore conky.conf to the repo state ('override') so a manual
  # `conky` launch on this box (or a future --desktop=i3 re-run) gets
  # the correct type.  The repo deploys 'override'; only the old
  # plasma patch could have turned it into 'normal'.
  if [[ -f "$conf" ]] \
     && grep -q "own_window_type[[:space:]]*=[[:space:]]*'normal'" "$conf" 2>/dev/null; then
    sed -i "s/own_window_type[[:space:]]*=[[:space:]]*'normal'/own_window_type    = 'override'/" "$conf"
    ok "conky.conf own_window_type restored to 'override'"
  fi

  # (4) unconditionally stop ANY running conky owned by this user on Plasma
  # (including `/usr/bin/conky --daemonize --pause=1` from KDE session restore).
  if [[ "$conky_running" -eq 1 ]]; then
    pkill -u "${UID:-$(id -u)}" -x conky 2>/dev/null || true
    ok "stopped running conky process(es)"
  fi

  # (5) clean BOTH KDE session-restore files (X11 ksmserverrc AND Plasma 6
  # Wayland ~/.local/state/plasmasessionrestore) + ~/.config/session/*conky*
  # so neither Plasma X11 nor Plasma Wayland ever respawns conky on reboot.
  rm -f "${HOME}/.config/session/"*conky* 2>/dev/null || true
  if [[ -f "$ksmrc" ]] && grep -qiE '^(command|program|restartCommand)[0-9]+=.*conky' "$ksmrc" 2>/dev/null; then
    if python3 - "$ksmrc" <<'PYEOF'
import sys
from pathlib import Path
p = Path(sys.argv[1])
lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
sections, cur_hdr, cur_body = [], None, []
for ln in lines:
    s = ln.strip()
    if s.startswith("[") and s.endswith("]"):
        sections.append((cur_hdr, cur_body))
        cur_hdr, cur_body = s, []
    else:
        cur_body.append(ln)
sections.append((cur_hdr, cur_body))
out_sections, general_found = [], False
for hdr, body in sections:
    if hdr and "session:" in hdr.lower() and any("conky" in b.lower() for b in body):
        continue
    if hdr == "[General]":
        general_found = True
        nb, has_excl = [], False
        for b in body:
            if b.startswith("excludeApps="):
                has_excl = True
                vals = [x.strip() for x in b.split("=", 1)[1].split(",") if x.strip()]
                for tok in ("conky", "/usr/bin/conky"):
                    if tok not in vals:
                        vals.append(tok)
                nb.append("excludeApps=" + ",".join(vals))
            else:
                nb.append(b)
        if not has_excl:
            nb.append("excludeApps=conky,/usr/bin/conky")
        out_sections.append((hdr, nb))
    else:
        out_sections.append((hdr, body))
if not general_found:
    out_sections.insert(0, ("[General]", ["excludeApps=conky,/usr/bin/conky"]))
out_lines = []
for hdr, body in out_sections:
    if hdr is not None:
        out_lines.append(hdr)
    out_lines.extend(body)
p.write_text("\n".join(out_lines).rstrip("\n") + "\n", encoding="utf-8")
PYEOF
    then
      ok "removed saved conky session entries from ksmserverrc"
    else
      warn "could not clean saved conky entries from ksmserverrc"
    fi
  fi
  if [[ -f "$psr_state" ]] && grep -qi 'conky' "$psr_state" 2>/dev/null; then
    if python3 - "$psr_state" <<'PYEOF'
import sys
from pathlib import Path
p = Path(sys.argv[1])
lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
sections, cur_hdr, cur_body = [], None, []
for ln in lines:
    s = ln.strip()
    if s.startswith("[") and s.endswith("]"):
        sections.append((cur_hdr, cur_body))
        cur_hdr, cur_body = s, []
    else:
        cur_body.append(ln)
sections.append((cur_hdr, cur_body))
out_lines = []
for hdr, body in sections:
    if hdr and any("conky" in b.lower() for b in body):
        # Drop any saved app group referencing conky; filter individual keys in shared groups
        if any(k in hdr.lower() for k in ("app", "window", "client")) or any(b.lower().startswith("appid=") and "conky" in b.lower() for b in body):
            continue
        body = [b for b in body if "conky" not in b.lower()]
    if hdr is not None:
        out_lines.append(hdr)
    out_lines.extend(body)
p.write_text("\n".join(out_lines).rstrip("\n") + "\n", encoding="utf-8")
PYEOF
    then
      ok "removed saved conky entries from ~/.local/state/plasmasessionrestore"
    else
      warn "could not clean saved conky entries from ~/.local/state/plasmasessionrestore"
    fi
  fi

  # (6) Mask /usr/share/applications/conky.desktop under KDE so KService /
  # plasma-fallback-session-restore never resolves appId=conky on Plasma.
  if [[ -f /usr/share/applications/conky.desktop ]]; then
    mkdir -p "${HOME}/.local/share/applications"
    cat > "$user_conky_app" <<'EOF'
[Desktop Entry]
Type=Application
Name=conky
Exec=/bin/true
Hidden=true
NoDisplay=true
NotShowIn=KDE;
EOF
    chmod 0644 "$user_conky_app"
    ok "masked conky.desktop for KDE (${user_conky_app})"
  fi

  return 0
}

install_security_panel_widget() {
  # Deploy the securitypanel plasmoid + poller + user service on the
  # plasma path.  Every step is idempotent and non-fatal: a failure
  # here must not abort the rest of the deploy (validate_phase flags
  # whatever is missing).
  local src="${DOTFILES_DIR}/plasma/plasmoids/${SECURITY_PANEL_PLASMID}"
  local sp_src="${DOTFILES_DIR}/plasma/securitypanel"
  local dest="${HOME}/.local/share/plasma/plasmoids/${SECURITY_PANEL_PLASMID}"

  # --- plasmoid package
  if [[ -d "$src" ]]; then
    # ~/.local/share/plasma/plasmoids/ is SHARED with every other
    # installed plasmoid — never rsync --delete at that level.  We
    # own exactly this subdirectory: remove it wholesale, then copy
    # per file — orphan-free AND idempotent (a repo revision that
    # deletes a plasmoid file must not leave the orphan behind; the
    # old additive-only loop never pruned).  kpackagetool6 -i
    # (kde-cli-tools, in DESKTOP_PLASMA_PACKAGES) is the proper
    # registration path — it is additive, so the per-file copy is
    # the source of truth.
    # Compare installed plasmoid tree before replacing so we only restart
    # plasmashell when QML/metadata actually changed (cleanly reloading QML
    # while letting plasmashell flush the user's saved Edit-Mode geometry).
    local plasmoid_changed=0
    if [[ ! -d "${dest}" ]]; then
      plasmoid_changed=1
    else
      local _rel_chk _src_f _dst_f
      while IFS= read -r -d '' _rel_chk; do
        _src_f="${src}/${_rel_chk}"
        _dst_f="${dest}/${_rel_chk}"
        if [[ ! -f "$_dst_f" ]]; then
          plasmoid_changed=1; break
        fi
        if [[ "$_rel_chk" == "contents/ui/dataconstants.qml" ]]; then
          if ! diff -q <(sed "s|@XDG_RUNTIME_DIR@|/run/user/$(id -u)|g" "$_src_f") "$_dst_f" >/dev/null 2>&1; then
            plasmoid_changed=1; break
          fi
        elif ! cmp -s "$_src_f" "$_dst_f" 2>/dev/null; then
          plasmoid_changed=1; break
        fi
      done < <(cd "$src" && find . -type f ! -path '*/__pycache__/*' ! -name '*.pyc' -printf '%P\0')
    fi

    rm -rf "${dest}"
    if have kpackagetool6; then
      kpackagetool6 -t Plasma/Applet -i "$src" >/dev/null 2>&1 \
        || warn "kpackagetool6 install failed — per-file copy still runs"
    fi
    local rel failed=0
    while IFS= read -r -d '' rel; do
      # Guarded: this function is called bare under set -e — an
      # unguarded per-file failure would abort the whole deploy, and
      # a `|| true` variant would fall through to the ok below.
      install -D -m 0644 "${src}/${rel}" "${dest}/${rel}" \
        || { warn "plasmoid copy failed: ${rel}"; failed=1; }
    done < <(cd "$src" && find . -type f \
                  ! -path '*/__pycache__/*' ! -name '*.pyc' -printf '%P\0')
    if [[ "$failed" -eq 0 ]]; then
      ok "plasmoid ${SECURITY_PANEL_PLASMID} → .local/share/plasma/plasmoids/"
    else
      warn "plasmoid ${SECURITY_PANEL_PLASMID} copied with errors — validate will flag the missing files"
    fi
    # The repo ships contents/ui/dataconstants.qml with an
    # @XDG_RUNTIME_DIR@ placeholder (QML cannot read env vars — one
    # load-bearing occurrence in dataDir, one cosmetic in a comment).
    # Rewrite the INSTALLED copy, after the install so re-deploys
    # can't clobber it.  Compute the runtime dir from `id` rather
    # than $XDG_RUNTIME_DIR: a setup run from ssh/tty may not have
    # that variable, and /run/user/<uid> is the logind-guaranteed
    # location.
    local dc="${dest}/contents/ui/dataconstants.qml"
    if [[ -f "$dc" ]] && grep -q '@XDG_RUNTIME_DIR@' "$dc" 2>/dev/null; then
      sed -i "s|@XDG_RUNTIME_DIR@|/run/user/$(id -u)|g" "$dc"
      ok "dataconstants.qml @XDG_RUNTIME_DIR@ → /run/user/$(id -u)"
    fi
  else
    warn "plasmoid source ${src} not found in repo — widget install skipped"
  fi

  # --- poller: the widget's data source.  Aggregates the helpers that
  # CONFIG_MAP_COMMON deployed to ~/.config/conky/ — that whole set
  # MUST be present or every 5 s tick fails.
  if [[ -f "${sp_src}/poller.py" ]]; then
    install -D -m 0755 "${sp_src}/poller.py" \
      "${HOME}/.local/share/dotfiles/securitypanel/poller.py"
    ok ".local/share/dotfiles/securitypanel/poller.py (0755)"
  else
    warn "poller.py missing from ${sp_src} — widget will sit on 'waiting for data'"
  fi
  if [[ -f "${sp_src}/auto_baseline.py" ]]; then
    install -D -m 0755 "${sp_src}/auto_baseline.py" \
      "${HOME}/.local/share/dotfiles/securitypanel/auto_baseline.py"
    ok ".local/share/dotfiles/securitypanel/auto_baseline.py (0755)"
  fi
  # Purge any stale Python bytecode caches so collectors never execute cached .pyc
  rm -rf "${HOME}/.config/conky/__pycache__" "${HOME}/.local/share/dotfiles/securitypanel/__pycache__" 2>/dev/null || true

  # --- remove legacy plasmashell XHR drop-in if present ---
  # DataProvider.qml now uses the 0700 per-cell Loader directly (with bounded
  # .qmlc pruning in poller.py), so we do NOT weaken plasmashell with a global
  # local file:// XMLHttpRequest override.
  local ps_drop="${HOME}/.config/systemd/user/plasma-plasmashell.service.d/securitypanel.conf"
  if [[ -f "$ps_drop" ]]; then
    rm -f "$ps_drop" 2>/dev/null || true
    rmdir "$(dirname "$ps_drop")" 2>/dev/null || true
    sp_changed=1
    ok "removed legacy plasma-plasmashell.service.d/securitypanel.conf (XHR file:// restriction restored)"
  fi
  if [[ -d "${HOME}/.cache/plasmashell/qmlcache" ]]; then
    rm -rf "${HOME}/.cache/plasmashell/qmlcache" 2>/dev/null || true
    ok "purged legacy ~/.cache/plasmashell/qmlcache"
  fi
  mkdir -p -m 0700 "${HOME}/.cache/plasmashell"
  chmod 0700 "${HOME}/.cache/plasmashell" 2>/dev/null || true
  if [[ -f "${HOME}/.config/plasma-org.kde.plasma.desktop-appletsrc" ]]; then
    chmod 0600 "${HOME}/.config/plasma-org.kde.plasma.desktop-appletsrc" 2>/dev/null || true
  fi

  # --- systemd user unit.  Bound to plasma-workspace.target via a
  # relative symlink (`../dotfiles-security-panel.service`) so it works
  # cleanly in /etc/skel as well as real homes, and remove any legacy
  # default.target.wants symlink.
  local unit="${SECURITY_PANEL_UNIT}.service"
  local unit_src="${sp_src}/${unit}"
  local unit_dst="${HOME}/.config/systemd/user/${unit}"
  if [[ -f "$unit_src" ]]; then
    deploy_templated_file "$unit_src" "$unit_dst" 0644
    rm -f "${HOME}/.config/systemd/user/default.target.wants/${unit}" 2>/dev/null || true
    local wants="${HOME}/.config/systemd/user/plasma-workspace.target.wants"
    mkdir -p "$wants"
    ln -sf "../${unit}" "${wants}/${unit}"
    # Provenance-verified boot auto-baseliner oneshot (runs before poller on login)
    local ab_unit="dotfiles-auto-baseline.service"
    if [[ -f "${sp_src}/${ab_unit}" ]]; then
      deploy_templated_file "${sp_src}/${ab_unit}" "${HOME}/.config/systemd/user/${ab_unit}" 0644
      ln -sf "../${ab_unit}" "${wants}/${ab_unit}"
    fi
    if sp_user_bus && systemctl --user daemon-reload >/dev/null 2>&1; then
      if systemctl --user enable "$unit" >/dev/null 2>&1; then
        ok "user service ${SECURITY_PANEL_UNIT} enabled"
      else
        warn "systemctl --user enable failed — wants symlink written anyway"
      fi
      if systemctl --user restart "$unit" >/dev/null 2>&1; then
        sleep 1   # Type=simple — let the first tick settle before judging
        if systemctl --user is-active --quiet "$unit"; then
          ok "poller running — the widget gets data within ~5 s"
        else
          warn "poller did not come up — journalctl --user -u ${SECURITY_PANEL_UNIT}"
        fi
      else
        log "poller start skipped in this context — it will start at next login"
      fi
      # Reload plasmashell cleanly ONLY when plasmoid QML/metadata changed so
      # resized Edit-Mode geometry in appletsrc is preserved and new QML loads live.
      if [[ "${plasmoid_changed:-0}" -eq 1 ]] && have pgrep && pgrep -x plasmashell >/dev/null 2>&1; then
        local _ps_unit; _ps_unit="$(sp_shell_unit)"
        if [[ -n "$_ps_unit" ]] && systemctl --user restart "$_ps_unit" >/dev/null 2>&1; then
          ok "reloaded ${_ps_unit} (updated widget QML active; Edit-Mode geometry preserved)"
        fi
      fi
    else
      log "no user dbus in this context — ${SECURITY_PANEL_UNIT} enabled via wants symlink (starts at login)"
    fi
  else
    warn "unit ${unit_src} not found in repo — poller will not autostart"
  fi

  return 0
}

sp_seed_python() {
  # Single source for the offline appletsrc seeder — piped to python3
  # by sp_seed_offline and written to disk by sp_seed_helper_files
  # (the first-login helper runs the SAME program).
  cat <<'PYEOF'
"""Offline appletsrc seeder for the org.dotfiles.securitypanel
desktop widget.  Generated by local_setup.sh (deploy time or
first-login helper) — do not hand-edit the generator.

Usage: seed_placement <appletsrc> <Sx> <Sy> <liveW> <liveH>
  Sx, Sy : desktop grid step in px per grid unit (measured by
           local_setup.sh when a live session allows it, else 1 1).
  liveW, liveH : px size of the display the seeder runs against
           (0 0 = unknown, e.g. session down — no live row written).

Writes, idempotently:
  1. [Containments][1][Applets][N] block (immutability=1,
     plugin=org.dotfiles.securitypanel) +
     [Configuration][General] mockMode=false — reuses the existing
     applet id when present (re-deploys never create duplicates).
  2. ItemGeometries rows: SET semantics — our Applet-N entry is
     replaced on every matching row and added where missing; other
     applets' entries on those rows are preserved verbatim.

Geometry (pre-normalized fixed points — the shell's restart
normalization round-trips these unchanged, verified in the VM):
  right_units = round_half_up(W / (16*Sx)) * 16
  gh_units    = floor((H - 88) / (16*Sy)) * 16
  w_units     = round_half_up(528 / Sx / 16) * 16
  entry       = (right_units - w_units, 0, w_units, gh_units, 0)
88 px = 28 px top desktop margin + 60 px bottom panel.
WINDOW WIDTH is 528, not the 496 the content wants: the desktop
containment insets the applet CONTENT box by ~28 px (14 px shadow +
14 px frame margin, verified live 2026-09-30 on the X11 test stack —
a 496 window settled to a 468 px availableWidth, position-
independent).  528-28 = 500 px content holds the full 75-slot conky
layout at the 100-DPI 6.59 px advance; on boxes with a smaller (or
zero) inset the content is simply wider and the sections' runtime
slot budgets (SlotMeter.qml) keep the table aligned.  528 = 33*16,
so every entry stays a grid-normalization fixed point.  At
Sx = Sy = 1 this reproduces the VM-verified matrix verbatim:
  1280x720:752,0,528,624,0   1280x800:752,0,528,704,0
  1366x768:832,0,528,672,0   1600x900:1072,0,528,800,0
  1920x1080:1392,0,528,992,0 2560x1440:2032,0,528,1344,0
  3440x1440:2912,0,528,1344,0 3840x2160:3312,0,528,2064,0
"""
import math
import os
import re
import sys

PLUGIN = "org.dotfiles.securitypanel"
COMMON = [(1280, 720), (1280, 800), (1366, 768), (1600, 900),
          (1920, 1080), (1920, 1200), (2048, 1280), (2560, 1440),
          (2560, 1600), (2880, 1800), (3440, 1440), (3840, 2160),
          (1440, 2560), (2160, 3840)]
WIDTH = 528          # applet WINDOW width (px) — see docstring: the
                     # ~28 px containment inset leaves ~500 px of
                     # content, the width the table layout wants
MARGIN = 88          # 28px top + 60px bottom panel (px)
SNAP = 16            # shell normalization quantum (grid units)


def rhu(v):
    # round half-up (the shell's tie-break, per live observation)
    return int(math.floor(v + 0.5))


def entry_units(W, H, Sx, Sy):
    right = rhu(W / (SNAP * Sx)) * SNAP
    gh = ((H - MARGIN) // (SNAP * Sy)) * SNAP
    w = rhu((WIDTH / Sx) / SNAP) * SNAP
    return (max(0, right - w), 0, max(w, SNAP), max(gh, SNAP), 0)


def find_primary_containment(lines):
    """Find the primary desktop containment id (plugin=org.kde.plasma.folder
    with lowest lastScreen >= 0, or existing containment holding our plugin).
    Falls back to 1 when none exists yet."""
    cur_cid = None
    c_plugin = {}
    c_screen = {}
    c_has_us = None
    cont_hdr = re.compile(r"^\[Containments\]\[(\d+)\]$")
    app_hdr = re.compile(r"^\[Containments\]\[(\d+)\]\[Applets\]\[(\d+)\]$")
    in_app_cid = None
    for l in lines:
        s = l.strip()
        m = cont_hdr.match(s)
        if m:
            cur_cid = int(m.group(1))
            in_app_cid = None
            continue
        am = app_hdr.match(s)
        if am:
            cur_cid = None
            in_app_cid = int(am.group(1))
            continue
        if s.startswith("["):
            cur_cid = None
            in_app_cid = None
            continue
        if in_app_cid is not None and s == "plugin=" + PLUGIN:
            c_has_us = in_app_cid
        if cur_cid is not None:
            if s.startswith("plugin="):
                c_plugin[cur_cid] = s.split("=", 1)[1].strip()
            elif s.startswith("lastScreen="):
                try:
                    c_screen[cur_cid] = int(s.split("=", 1)[1].strip())
                except ValueError:
                    pass
    if c_has_us is not None:
        return c_has_us
    folders = [cid for cid, pl in c_plugin.items()
               if pl in ("org.kde.plasma.folder", "org.kde.desktopcontainment")]
    if folders:
        folders.sort(key=lambda cid: (0 if c_screen.get(cid, 99) == 0 else 1,
                                      c_screen.get(cid, 99), cid))
        return folders[0]
    return 1


def main():
    path = sys.argv[1]
    Sx = max(1, int(sys.argv[2]))
    Sy = max(1, int(sys.argv[3]))
    W, H = int(sys.argv[4]), int(sys.argv[5])
    lines = open(path).read().splitlines()

    cid = find_primary_containment(lines)
    cont_tag = "[Containments][%d]" % cid
    applet_hdr = re.compile(r"^\[Containments\]\[%d\]\[Applets\]\[(\d+)\]$" % cid)

    # locate our applet id (reuse — idempotency)
    nid = None
    for idx, l in enumerate(lines):
        if l.strip() == "plugin=" + PLUGIN:
            for j in range(idx, -1, -1):
                m = applet_hdr.match(lines[j].strip())
                if m:
                    nid = int(m.group(1))
                    break
            break
    fresh = False
    if nid is None:
        allids = [int(m) for m in re.findall(
            r"^\[Containments\]\[\d+\]\[Applets\]\[(\d+)\]$",
            "\n".join(lines), re.M)]
        nid = (max(allids) + 1) if allids else 1
        fresh = True

    # row key -> units.  Horizontal / Vertical = the fallback keys Plasma
    # uses when the live resolution has no specific row.
    rows = {
        "Horizontal": entry_units(1920, 1080, Sx, Sy),
        "Vertical":   entry_units(1080, 1920, Sx, Sy),
    }
    for (w, h) in COMMON:
        rows["%dx%d" % (w, h)] = entry_units(w, h, Sx, Sy)
    if W >= 640 and H >= 480:
        rows["%dx%d" % (W, H)] = entry_units(W, H, Sx, Sy)

    out = []
    in_c = False
    seen = set()
    for l in lines:
        s = l.strip()
        if s == cont_tag:
            in_c = True
        elif s.startswith("["):
            in_c = False
        if in_c and s.startswith("ItemGeometries"):
            key = s.split("=", 1)[0]
            if key == "ItemGeometriesHorizontal":
                res = "Horizontal"
            elif key == "ItemGeometriesVertical":
                res = "Vertical"
            else:
                res = key[len("ItemGeometries-"):]
            if res in rows:
                seen.add(res)
                pre, _, body = s.partition("=")
                entries = [e for e in body.split(";") if e]
                # Preserve existing user Edit-Mode resized geometry for this applet!
                if (not fresh) and any(e.startswith("Applet-%d:" % nid) for e in entries):
                    out.append(l)
                    continue
                entries = [e for e in entries
                           if not e.startswith("Applet-%d:" % nid)]
                x, y, ww, hh, r = rows[res]
                entries.append("Applet-%d:%d,%d,%d,%d,%d"
                               % (nid, x, y, ww, hh, r))
                out.append(pre + "=" + ";".join(entries) + ";")
                continue
        out.append(l)

    # missing rows: append at the end of the bare [cid] section
    added = [res for res in rows if res not in seen]
    ins = None
    for k, l in enumerate(out):
        if l.strip() == cont_tag:
            ins = k + 1
            while ins < len(out) and not out[ins].strip().startswith("["):
                ins += 1
            break
    if ins is None:
        out += ["", cont_tag, "formfactor=0", "immutability=1",
                "location=0", "plugin=org.kde.plasma.folder"]
        ins = len(out)
    for res in added:
        x, y, ww, hh, r = rows[res]
        if res == "Horizontal":
            key = "ItemGeometriesHorizontal"
        elif res == "Vertical":
            key = "ItemGeometriesVertical"
        else:
            key = "ItemGeometries-" + res
        out.insert(ins, "%s=Applet-%d:%d,%d,%d,%d,%d;"
                   % (key, nid, x, y, ww, hh, r))
        ins += 1

    # applet block: after the last [Containments][cid]* section
    if fresh:
        last_c = -1
        cur_c = False
        for k, l in enumerate(out):
            s = l.strip()
            if s.startswith("["):
                cur_c = s.startswith(cont_tag)
            if cur_c:
                last_c = k
        block = ["",
                 "%s[Applets][%d]" % (cont_tag, nid),
                 "immutability=1",
                 "plugin=" + PLUGIN,
                 "",
                 "%s[Applets][%d][Configuration][General]" % (cont_tag, nid),
                 "mockMode=false"]
        if last_c >= 0:
            out = out[:last_c + 1] + block + out[last_c + 1:]
        else:
            out = out + block

    # Atomic write (tmp + rename)
    tmp = path + ".tmp.%d" % os.getpid()
    with open(tmp, "w") as f:
        f.write("\n".join(out) + "\n")
    os.replace(tmp, path)
    print("seed-placement: containment %d, applet id %d (%s), %d geometry rows "
          "(Sx=%d Sy=%d)" % (cid, nid, "reused" if not fresh else "allocated",
                             len(rows), Sx, Sy))


main()
PYEOF
}

sp_seed_offline() {
  # sp_seed_offline <appletsrc> <Sx> <Sy> <W> <H>
  # Write the applet block + geometry matrix while the shell is
  # stopped.  Returns 1 if the shell is up AND cannot be stopped
  # (never write appletsrc mid-session — the session owns the file).
  local appletsrc="$1" Sx="$2" Sy="$3" W="$4" H="$5"
  local unit; unit="$(sp_shell_unit)"
  local shell_up=0
  if have pgrep && pgrep -x plasmashell >/dev/null 2>&1; then
    shell_up=1
  fi
  if [[ "$shell_up" -eq 1 ]]; then
    if [[ -z "$unit" ]] || ! sp_shell_down "$unit"; then
      log "plasmashell is up but could not be stopped — not writing appletsrc mid-session"
      return 1
    fi
  fi
  if ! sp_seed_python | python3 - "$appletsrc" "$Sx" "$Sy" "$W" "$H"; then
    if [[ "$shell_up" -eq 1 ]]; then
      sp_shell_up "$unit" || warn "plasmashell did not come back up — log out and in to restore the session"
    fi
    warn "appletsrc seed failed"
    return 1
  fi
  if [[ "$shell_up" -eq 1 ]]; then
    if ! sp_shell_up "$unit"; then
      warn "plasmashell did not come back up — log out and in to restore the session"
      return 1
    fi
  fi
  return 0
}

sp_move_applet() {
  # sp_move_applet <appletsrc> <gx> <gy> — temporary measurement
  # position: set our Applet-N entry to (gx,gy,496,160,0) on EVERY
  # ItemGeometries row (the shell reads the live-resolution row or
  # the Horizontal fallback — whichever, it lands where we point it).
  # 160 units = short measurement slot, deliberately NOT oversized:
  # the shot-diff union must span exactly y 0..240 grid units
  # (P0 y=0..160, P1 y=80..240) for the Sy derivation; a full-height
  # clamp would make the union the grid height instead.  All values
  # are 16-unit multiples, so shell normalization is a no-op
  # (fixed points).  Other applets' entries are preserved.
  python3 - "$1" "$2" "$3" <<'PYEOF'
import os, re, sys
path, gx, gy = sys.argv[1], sys.argv[2], sys.argv[3]
lines = open(path).read().splitlines()
nid = None
for idx, l in enumerate(lines):
    if l.strip() == "plugin=org.dotfiles.securitypanel":
        for j in range(idx, -1, -1):
            m = re.match(r"\[Containments\]\[1\]\[Applets\]\[(\d+)\]",
                         lines[j].strip())
            if m:
                nid = m.group(1)
                break
        break
if nid is None:
    sys.exit("no securitypanel applet in appletsrc — seed first")
# desktop applets are placed by [Containments][1]'s rows only —
# other containments (panels) have their own ItemGeometries rows
# that must be preserved verbatim
out = []
in1 = False
for l in lines:
    s = l.strip()
    if s == "[Containments][1]":
        in1 = True
    elif s.startswith("["):
        in1 = False
    if in1 and s.startswith("ItemGeometries"):
        pre, _, body = s.partition("=")
        entries = [e for e in body.split(";") if e]
        entries = [e for e in entries
                   if not e.startswith("Applet-%s:" % nid)]
        entries.append("Applet-%s:%s,%s,496,160,0" % (nid, gx, gy))
        out.append(pre + "=" + ";".join(entries) + ";")
    else:
        out.append(l)
tmp = path + ".tmp"
with open(tmp, "w") as f:
    f.write("\n".join(out) + "\n")
os.replace(tmp, path)
print("temp geometry: Applet-%s at %s,%s (measurement)" % (nid, gx, gy))
PYEOF
}

sp_seed_helper_files() {
  # One-shot first-login placement helper.  Armed when appletsrc does
  # not exist yet (fresh install, session down) — we must NOT fabricate
  # the file here: a hand-made [1]-only appletsrc would strip the
  # factory panel layout (bottom panel + systray) at first login.
  # Instead: XDG autostart runs seed-placement.sh at the first plasma
  # login, which stops the shell, seeds the standard matrix with the
  # SAME python the deploy path uses, restarts the shell, and removes
  # its own autostart entry.  Self-disarming on any later run where
  # the widget is already placed.
  local d="${HOME}/.local/share/dotfiles/securitypanel"
  mkdir -p "$d"
  sp_seed_python > "${d}/seed-placement.py"
  chmod 0755 "${d}/seed-placement.py"
  cat > "${d}/seed-placement.sh" <<'SPHELPER'
#!/usr/bin/env bash
# One-shot: place org.dotfiles.securitypanel on the desktop at first
# plasma login, then remove this autostart entry.  Never fails a
# login: every step is guarded; worst case the widget is simply not
# placed until the next login.  Generated by local_setup.sh.
state="${HOME}/.local/state"
mkdir -p "$state" 2>/dev/null || true
log() {
  echo "[securitypanel-seed $(date +%s)] $*" >> "${state}/dotfiles-securitypanel-seed.log" 2>/dev/null || true
}
autostart="${HOME}/.config/autostart/dotfiles-securitypanel-placement.desktop"
applet="${HOME}/.config/plasma-org.kde.plasma.desktop-appletsrc"
seedpy="${HOME}/.local/share/dotfiles/securitypanel/seed-placement.py"
disarm() { rm -f "$autostart"; }

# already placed (re-deploy, manual add, …) — nothing to do
if grep -q 'plugin=org.dotfiles.securitypanel' "$applet" 2>/dev/null; then
  log "widget already placed — disarming"
  disarm
  exit 0
fi
if [[ ! -f "$seedpy" ]]; then
  log "seed-placement.py missing — keeping autostart, retry next login"
  exit 0
fi

# wait for plasmashell (autostart fires around session start)
i=0
while [[ "$i" -lt 90 ]]; do
  if pgrep -x plasmashell >/dev/null 2>&1; then break; fi
  sleep 1
  i=$((i + 1))
done
if ! pgrep -x plasmashell >/dev/null 2>&1; then
  log "plasmashell never came up — retrying next login"
  exit 0
fi

# stop the shell — appletsrc is owned by the running session
unit=""
if [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" || -S "/run/user/$(id -u)/bus" ]]; then
  export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$(id -u)/bus}"
  unit="$(systemctl --user list-unit-files 2>/dev/null | awk '{print $1}' \
         | grep -E '^(plasma-plasmashell|plasmashell)\.service$' | head -1)"
fi
if [[ -n "$unit" ]]; then
  systemctl --user stop "$unit" 2>/dev/null || true
  i=0
  while [[ "$i" -lt 30 ]] && pgrep -x plasmashell >/dev/null 2>&1; do
    sleep 0.5
    i=$((i + 1))
  done
fi

# appletsrc is owned by the RUNNING session.  If the shell is still up
# here (its unit name was not recognised above, or the stop failed and
# the wait expired), a write now races KConfig's own saves — and we
# must NOT disarm on a raced attempt, so leave the helper armed: it
# re-fires next login.
if pgrep -x plasmashell >/dev/null 2>&1; then
  log "plasmashell still running (stop failed or unit unknown) — retrying next login"
  exit 0
fi

# the session should have created appletsrc by now; if not, retry later
if [[ ! -f "$applet" ]]; then
  log "appletsrc still absent after session start — retrying next login"
  if [[ -n "$unit" ]]; then
    systemctl --user start "$unit" 2>/dev/null || true
  fi
  exit 0
fi

if python3 "$seedpy" "$applet" 1 1 0 0 >> "${state}/dotfiles-securitypanel-seed.log" 2>&1; then
  log "placement seeded (standard Sx=Sy=1 matrix)"
else
  log "seed failed (see ${state}/dotfiles-securitypanel-seed.log) — retrying next login"
  if [[ -n "$unit" ]]; then
    systemctl --user start "$unit" 2>/dev/null || true
  fi
  exit 0
fi
if [[ -n "$unit" ]]; then
  systemctl --user start "$unit" 2>/dev/null || true
fi
log "done — disarming"
disarm
exit 0
SPHELPER
  chmod 0755 "${d}/seed-placement.sh"
  cat > "${HOME}/.config/autostart/dotfiles-securitypanel-placement.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=dotfiles-securitypanel-placement
Comment=One-shot: place the security panel widget on the desktop (safe to delete after first login)
Exec=${HOME}/.local/share/dotfiles/securitypanel/seed-placement.sh
X-SystemdType=simple
OnlyShowIn=KDE;
X-KDE-autostart-after=panel
Terminal=false
Hidden=false
EOF
  chmod 0644 "${HOME}/.config/autostart/dotfiles-securitypanel-placement.desktop"
  ok "first-login placement helper armed (autostart + ${d}/seed-placement.{py,sh})"
  return 0
}

seed_security_panel_placement() {
  # Desktop placement: securitypanel widget top-right on containment
  # [1] (where conky used to sit) + the multi-resolution
  # ItemGeometries matrix.  appletsrc is owned by the running shell —
  # every offline write happens while plasmashell is stopped
  # (mid-session edits race the session writer; on the VM rig
  # layout reloads crashed the shell).  Three cases:
  #
  #   A. appletsrc absent (fresh install, session down) → arm the
  #      one-shot first-login helper (sp_seed_helper_files) that
  #      seeds the standard matrix at the first plasma login.
  #   B. appletsrc present, session DOWN → offline seed with the
  #      standard matrix (Sx=Sy=1 px/unit — the VM-verified fixed
  #      points; the shell normalizes the active row at the first
  #      restart, so even if the real grid step differs the live
  #      position self-corrects once, and a later in-session deploy
  #      re-measures below).
  #   C. appletsrc present, session UP → attempt the EMPIRICAL
  #      grid-step measurement (A's 1-cell-offset method, ported):
  #      two shots of the desktop with the widget at two 16-unit
  #      grid positions, diff → Sx/Sy, then the matrix computed
  #      from the live resolution.  Any gate/analysis failure →
  #      standard matrix, logged.
  local appletsrc="${HOME}/.config/plasma-org.kde.plasma.desktop-appletsrc"

  if [[ ! -f "$appletsrc" ]]; then
    sp_seed_helper_files
    log "appletsrc not present yet — first-login helper armed (seeds placement at next plasma login)"
    return 0
  fi

  local shell_up=0
  if have pgrep && pgrep -x plasmashell >/dev/null 2>&1; then
    shell_up=1
  fi
  local unit; unit="$(sp_shell_unit)"
  if [[ "$shell_up" -eq 0 || -z "$unit" ]]; then
    # session down (or no manageable user unit) — offline seed, standard matrix
    if sp_seed_offline "$appletsrc" 1 1 0 0; then
      ok "securitypanel placement seeded (offline, standard Sx=Sy=1 matrix)"
    else
      warn "securitypanel placement not seeded (see log) — first-login helper will pick it up"
      sp_seed_helper_files
    fi
    return 0
  fi

  # --- session up: measurement gates (all must pass)
  local gates=""
  if [[ -n "${WAYLAND_DISPLAY:-}" ]] && have spectacle; then
    :
  elif [[ -n "${DISPLAY:-}" ]] && have import; then
    :
  else
    gates+="screenshot tool (spectacle/import) "
  fi
  if ! have magick && ! have convert; then
    gates+="ImageMagick "
  fi
  if ! sp_user_bus; then
    gates+="user dbus "
  fi
  if [[ -n "$gates" ]]; then
    log "grid-step measurement skipped (missing: ${gates%?}) — seeding standard matrix"
    if sp_seed_offline "$appletsrc" 1 1 0 0; then
      ok "securitypanel placement seeded (standard Sx=Sy=1 matrix)"
    else
      warn "securitypanel placement not seeded (session up, no stop path) — first-login helper will pick it up"
      sp_seed_helper_files
    fi
    return 0
  fi

  # Measurement moves the EXISTING widget to two probe positions, so
  # it only applies to re-installs (case C).  A first placement while
  # the session is up seeds the standard matrix instead (the shell's
  # restart normalization self-corrects the live row).
  if ! grep -q "plugin=${SECURITY_PANEL_PLASMID}" "$appletsrc" 2>/dev/null; then
    log "first placement with session up — standard matrix (measurement needs an existing widget)"
    if sp_seed_offline "$appletsrc" 1 1 0 0; then
      ok "securitypanel placement seeded (standard Sx=Sy=1 matrix)"
    else
      warn "securitypanel placement not seeded — first-login helper will pick it up"
      sp_seed_helper_files
    fi
    return 0
  fi

  # Skip the disruptive 3x plasmashell stop/start + spectacle screenshot
  # calibration during live re-deploys when the widget already has saved
  # geometry entries (set DOTFILES_FORCE_WIDGET_RESEED=1 to force calibration).
  if [[ "${DOTFILES_FORCE_WIDGET_RESEED:-0}" != "1" ]] \
     && grep -q 'ItemGeometries-' "$appletsrc" 2>/dev/null; then
    ok "securitypanel placement already present in live session — skipping disruptive plasmashell restart"
    return 0
  fi

  # --- empirical grid-step measurement (A's 1-cell-offset method,
  # ported).  Move the widget to two positions that are normalized
  # fixed points (16-unit snaps add zero drift at both):
  #   P0 = (64, 0),   P1 = (224, 80)   → delta (160, 80) grid units
  # Both written as short 160-unit-tall slots (496×160 — all 16-unit
  # multiples, so normalization is a no-op at either position).  The
  # diff of the two shots is the union of the two slot rectangles:
  #   bbox width  = 656·Sx px   (x spans 64..720 grid units)
  #   bbox height = 240·Sy px   (y spans 0..240 grid units)
  # (P1's bottom, 240 units, stays inside the grid at every
  # supported resolution; if the slot overflows at an exotic step the
  # sanity gates below abort and the standard matrix is seeded.)
  # → Sx = round(bw/656), Sy = round(bh/240), each sanity-gated.
  # Every appletsrc write happens while the shell is stopped; any
  # failure falls back to the standard matrix (sp_seed_offline),
  # which also restores proper geometry if a temp position was left.
  local tmpd shotA shotB
  tmpd="$(mktemp -d 2>/dev/null)" || {
    warn "mktemp failed — seeding standard matrix"
    sp_seed_offline "$appletsrc" 1 1 0 0
    return 0
  }
  # shellcheck disable=SC2064
  trap "rm -rf '$tmpd'; trap - RETURN" RETURN

  local abort_reason=""
  if ! sp_shell_down "$unit"; then
    abort_reason="could not stop plasmashell for shot 1"
  elif ! sp_move_applet "$appletsrc" 64 0; then
    abort_reason="temp geometry P0 not written"
  elif ! sp_shell_up "$unit"; then
    abort_reason="plasmashell did not come up for shot 1"
  else
    sp_unlock
    shotA="${tmpd}/A.png"
    if ! sp_screenshot "$shotA"; then
      abort_reason="screenshot A failed"
    elif ! sp_shell_down "$unit"; then
      abort_reason="could not stop plasmashell for shot 2"
    elif ! sp_move_applet "$appletsrc" 224 80; then
      abort_reason="temp geometry P1 not written"
    elif ! sp_shell_up "$unit"; then
      abort_reason="plasmashell did not come up for shot 2"
    else
      sp_unlock
      shotB="${tmpd}/B.png"
      if ! sp_screenshot "$shotB"; then
        abort_reason="screenshot B failed"
      else
        # diff → bounding box of ALL changed pixels (the union of the
        # two slot rectangles) → Sx/Sy.  -format %@ gives the trim box
        # directly; no connected-components pass (the compare mask
        # carries several colours, so its components are fragments of
        # the union, not the union itself).  Input image FIRST: this
        # ImageMagick 7 rejects -define/-connected-components before
        # the input.
        local ccbin diffmask bbox
        if have magick; then
          ccbin=magick
        else
          ccbin=convert
        fi
        diffmask="${tmpd}/diff.png"
        if [[ "$ccbin" == "magick" ]]; then
          magick compare -fuzz 8% "$shotA" "$shotB" "$diffmask" 2>/dev/null || true
          bbox="$("$ccbin" "$diffmask" -format %@ info: 2>/dev/null || true)"
        else
          compare -fuzz 8% "$shotA" "$shotB" "$diffmask" 2>/dev/null || true
          bbox="$(convert "$diffmask" -format %@ info: 2>/dev/null || true)"
        fi
        local wh
        wh="$(identify -format '%w %h' "$shotA" 2>/dev/null || true)"
        local liveW liveH
        liveW="${wh%% *}"
        liveH="${wh##* }"
        local cells
        cells="$(python3 - "$bbox" "$liveW" "$liveH" "$appletsrc" 2>"${tmpd}/py-err.txt" <<'PYEOF'
import re, sys
bbox, W, H, appletsrc = sys.argv[1:5]
W, H = int(W), int(H)
m = re.match(r"(\d+)x(\d+)\+(\d+)\+(\d+)", bbox or "")
if not m or H < 600:
    sys.exit("no changed region / screen too small")
bw, bh = int(m.group(1)), int(m.group(2))
if bw < 100 or bh < 50:
    sys.exit("changed region too small (bw=%d bh=%d)" % (bw, bh))
# expected union: x 64..720 units (656), y 0..240 units (240)
Sx = max(1, int(round(bw / 656.0)))
Sy = max(1, int(round(bh / 240.0)))
if abs(bw - 656 * Sx) > 24 * Sx or abs(bh - 240 * Sy) > 24 * Sy:
    sys.exit("implausible grid step (bw=%d bh=%d → Sx=%d Sy=%d)" % (bw, bh, Sx, Sy))
if Sx > 8 or Sy > 8:
    sys.exit("implausible grid step Sx=%d Sy=%d" % (Sx, Sy))
# collision guard: another applet overlapping P0/P1 rects on the live
# row would have displaced the widget → the numbers above are bogus
lines = open(appletsrc).read().splitlines()
key = None
for l in lines:
    if l.strip().startswith("ItemGeometries-%dx%d=" % (W, H)):
        key = l.strip()
        break
if key is None:
    for l in lines:
        if l.strip().startswith("ItemGeometriesHorizontal="):
            key = l.strip()
            break
if key is not None:
    ours = "org.dotfiles.securitypanel"
    nid = None
    for idx, l in enumerate(lines):
        if l.strip() == "plugin=" + ours:
            for j in range(idx, -1, -1):
                m2 = re.match(r"\[Containments\]\[1\]\[Applets\]\[(\d+)\]", lines[j].strip())
                if m2:
                    nid = m2.group(1)
                    break
            break
    rects = []
    for e in key.split("=", 1)[1].split(";"):
        e = e.strip()
        if not e or (nid is not None and e.startswith("Applet-%s:" % nid)):
            continue
        m3 = re.match(r"Applet-\d+:(\d+),(\d+),(\d+),(\d+)", e)
        if m3:
            x, y, w, h = (int(m3.group(1)) * Sx, int(m3.group(2)) * Sy,
                          int(m3.group(3)) * Sx, int(m3.group(4)) * Sy)
            rects.append((x, y, w, h))
    for (px, py, pw, ph) in [(64 * Sx, 0, 496 * Sx, 160 * Sy),
                             (224 * Sx, 80 * Sy, 496 * Sx, 160 * Sy)]:
        for (x, y, w, h) in rects:
            if x < px + pw and px < x + w and y < py + ph and py < y + h:
                sys.exit("another applet overlaps the measurement slot")
print("%d %d" % (Sx, Sy))
PYEOF
)" || {
          abort_reason="grid-step analysis failed: $(head -1 "${tmpd}/py-err.txt" 2>/dev/null || echo 'no output')"
          cells=""
        }
      fi
    fi
  fi

  if [[ -n "$abort_reason" ]]; then
    warn "grid-step measurement aborted (${abort_reason}) — restoring standard matrix"
    if sp_seed_offline "$appletsrc" 1 1 0 0; then
      ok "securitypanel placement re-seeded (standard Sx=Sy=1 matrix)"
    else
      warn "standard-matrix restore refused or failed — the temp measurement geometry may remain in appletsrc; re-run the seeder when the session is idle"
    fi
    # The measurement chain stopped the shell BEFORE the abort;
    # sp_seed_offline only restarts what it found UP at its own entry,
    # so a shell that died mid-measurement would never come back — and
    # the ok above would have printed on top of a session with kwin
    # but no plasmashell (no panels, no desktop).  Restore it here.
    if [[ -n "$unit" ]] && ! pgrep -x plasmashell >/dev/null 2>&1; then
      sp_shell_up "$unit" \
        || warn "plasmashell did not come back up — log out and in to restore the session"
    fi
    return 0
  fi

  local Sx Sy
  read -r Sx Sy <<< "$cells"
  # final matrix with the measured step + live resolution
  if sp_seed_offline "$appletsrc" "$Sx" "$Sy" "${liveW:-0}" "${liveH:-0}"; then
    ok "securitypanel placement seeded (measured grid step Sx=${Sx} Sy=${Sy}, live ${liveW}x${liveH})"
  else
    warn "final matrix write failed — leaving standard matrix if present"
  fi
  return 0
}

# ============================================================
# Laptop chassis detection
# ============================================================
# DMI chassis-type encoding (SMBIOS spec §7.4.1):
#   8 = portable   9 = laptop   10 = notebook   11 = hand held
#   14 = sub-notebook   31 = convertible   32 = detachable
# Also checks /proc/acpi/button/lid/* as a fallback for laptops whose
# firmware leaves chassis_type generic (e.g. 2 = Unknown).  Deliberately
# ignores /sys/class/power_supply/* alone so wireless mice/keyboards
# (hidpp_battery_*) and USB UPS units never misclassify a desktop as a
# laptop.  Honors DOTFILES_CHASSIS_OVERRIDE=laptop|desktop for testing.
is_laptop_chassis() {
  case "${DOTFILES_CHASSIS_OVERRIDE:-}" in
    laptop)  return 0 ;;
    desktop) return 1 ;;
  esac
  local chassis
  chassis="$(cat /sys/class/dmi/id/chassis_type 2>/dev/null || echo)"
  [[ "$chassis" =~ ^(8|9|10|11|14|31|32)$ ]] && return 0
  compgen -G "/proc/acpi/button/lid/*" >/dev/null 2>&1
}

# ============================================================
# L2 — Suspend / resume hygiene hook (laptops only)
# ============================================================
# Drops /usr/lib/systemd/system-sleep/cyberpunk-suspend.sh into place;
# systemd-suspend.service auto-invokes anything under that directory
# with $1=pre|post and $2=<sleep-action>, so NO unit / timer is needed.
# The script logs to journal under tag `cyberpunk-suspend` and
# best-effort restarts plasma-kscreen.service on the resume path if any
# DRM outputs vanished across suspend (the dock-didn't-re-enumerate
# failure mode we hit on the T14).  Idempotent — re-running overwrites.
deploy_suspend_hook() {
  if ! is_laptop_chassis; then
    log "non-laptop chassis ($(cat /sys/class/dmi/id/chassis_type 2>/dev/null)); skipping suspend hook"
    return 0
  fi
  local src="${DOTFILES_DIR}/system/usr/lib/systemd/system-sleep/cyberpunk-suspend.sh"
  if [[ ! -f "$src" ]]; then
    warn "${src} missing — skipping suspend hook deploy"
    return 0
  fi
  sudo install -D -m 0755 -o root -g root "$src" \
       /usr/lib/systemd/system-sleep/cyberpunk-suspend.sh
  ok "/usr/lib/systemd/system-sleep/cyberpunk-suspend.sh (journalctl -t cyberpunk-suspend)"
}

# ============================================================
# L6 — Dock auto-layout (laptops only)
# ============================================================
# Drops the udev rule + handler script.  The handler runs as root from
# udev's RUN+=, then `runuser -u <graphical-user>`'s into the user's
# DBUS session to invoke kscreen-doctor.  Layouts are persisted under
# ~/.config/dotfiles/dock-layouts/<dock-hash>.json (per-machine state,
# NOT in the repo); ~/.config/dotfiles-local/dock-layouts/ takes
# precedence if populated, mirroring apply_local_overrides convention.
#
# On first connect with no saved layout, the handler SAVES the current
# layout — so the user docks-once-with-monitors-arranged and every
# subsequent re-dock auto-applies.
#
# Idempotent — install + udevadm reload + trigger every deploy.
deploy_dock_handler() {
  if ! is_laptop_chassis; then
    log "non-laptop chassis; skipping dock auto-layout hook"
    return 0
  fi
  local sh_src="${DOTFILES_DIR}/system/usr/local/bin/cyberpunk-dock-handler.sh"
  local rule_src="${DOTFILES_DIR}/system/etc/udev/rules.d/95-cyberpunk-dock.rules"
  if [[ ! -f "$sh_src" || ! -f "$rule_src" ]]; then
    warn "dock handler sources missing under ${DOTFILES_DIR}/system/ — skipping"
    return 0
  fi
  sudo install -D -m 0755 -o root -g root "$sh_src" \
       /usr/local/bin/cyberpunk-dock-handler.sh
  ok "/usr/local/bin/cyberpunk-dock-handler.sh"
  sudo install -D -m 0644 -o root -g root "$rule_src" \
       /etc/udev/rules.d/95-cyberpunk-dock.rules
  ok "/etc/udev/rules.d/95-cyberpunk-dock.rules"
  # Apply without reboot.  `control --reload-rules` re-reads rule files;
  # `trigger` re-fires `add` for devices already on the bus so a
  # currently-attached dock picks up the new rule immediately.
  # Best-effort — udev failures shouldn't abort the deploy.
  sudo udevadm control --reload-rules 2>/dev/null \
    || warn "udevadm control --reload-rules failed"
  sudo udevadm trigger --subsystem-match=usb --action=add 2>/dev/null \
    || warn "udevadm trigger failed"
  log "  dock layouts → ~/.config/dotfiles/dock-layouts/<hash>.json"
  log "  override via   ~/.config/dotfiles-local/dock-layouts/<hash>.json"
  log "  inspect events:  journalctl -t cyberpunk-dock -f"
}

# ============================================================
# Desktop power policy — never sleep (desktops only)
# ============================================================
# On non-laptop desktops, installs systemd sleep.conf.d + logind.conf.d
# drop-ins so the host never suspends/hibernates (whether unlocked,
# locked, at the SDDM/LightDM greeter, or via accidental sleep key).
# Displays still dim/blank and auto-lock via configure-power.sh (Plasma)
# or power-policy.sh + lock.sh (i3).
#
# Skipped during /etc/skel ISO chroot builds (universal ISO may install
# onto laptops).  On laptops — or if the user creates
# ~/.config/dotfiles-local/allow-desktop-sleep — removes the drop-ins.
# NEVER restarts systemd-logind (which kills graphical sessions); only
# sends SIGHUP to reload logind.conf.d safely.
deploy_desktop_power_policy() {
  if [[ "$HOME" == "/etc/skel" ]]; then
    log "skipping host-level systemd power drop-ins during /etc/skel deploy"
    return 0
  fi

  local sleep_drop="/etc/systemd/sleep.conf.d/90-dotfiles-desktop-nosleep.conf"
  local logind_drop="/etc/systemd/logind.conf.d/90-dotfiles-desktop-power.conf"
  local opt_out="${HOME}/.config/dotfiles-local/allow-desktop-sleep"

  if is_laptop_chassis || [[ -f "$opt_out" ]]; then
    local reason="laptop chassis"
    [[ -f "$opt_out" ]] && reason="allow-desktop-sleep opt-out"
    if [[ -f "$sleep_drop" || -f "$logind_drop" ]]; then
      if sudo rm -f "$sleep_drop" "$logind_drop" 2>/dev/null; then
        sudo systemctl kill -s HUP systemd-logind.service >/dev/null 2>&1 || true
        ok "removed desktop no-sleep drop-ins (${reason})"
      else
        warn "could not remove desktop no-sleep drop-ins (sudo unavailable)"
      fi
    else
      log "${reason}; leaving systemd sleep/logind defaults intact"
    fi
    return 0
  fi

  # Stream static policy drop-ins directly into root `install /dev/stdin`
  # (zero user-owned /tmp staging TOCTOU).
  local _power_ok=1
  sudo install -D -m 0644 -o root -g root /dev/stdin "$sleep_drop" 2>/dev/null <<'EOF' || _power_ok=0
# Managed by dotfiles local_setup.sh (desktop chassis only).
# Keeps desktops awake (unlocked, locked, and at SDDM/LightDM greeter)
# while displays still power off via PowerDevil / X11 DPMS.
# Opt out: touch ~/.config/dotfiles-local/allow-desktop-sleep && ./local_setup.sh deploy
[Sleep]
AllowSuspend=no
AllowHibernation=no
AllowSuspendThenHibernate=no
AllowHybridSleep=no
EOF
  if (( _power_ok )); then
    sudo install -D -m 0644 -o root -g root /dev/stdin "$logind_drop" 2>/dev/null <<'EOF' || _power_ok=0
# Managed by dotfiles local_setup.sh (desktop chassis only).
# Ignore idle suspend and hardware sleep/hibernate keys on desktops.
# Opt out: touch ~/.config/dotfiles-local/allow-desktop-sleep && ./local_setup.sh deploy
[Login]
IdleAction=ignore
HandleSuspendKey=ignore
HandleSuspendKeyLongPress=ignore
HandleHibernateKey=ignore
HandleHibernateKeyLongPress=ignore
EOF
  fi
  if (( _power_ok )); then
    sudo systemctl kill -s HUP systemd-logind.service >/dev/null 2>&1 || true
    ok "${sleep_drop} (desktop never-sleep)"
    ok "${logind_drop} (desktop logind policy)"
  else
    warn "could not install systemd desktop power drop-ins (sudo unavailable or refused)"
  fi
}

deploy_phase() {
  ensure_sudo
  log "Deploying config files (desktop=${DESKTOP}) …"
  local entry name dest

  if (( ! NO_SUDO )) && [[ "$HOME" != "/etc/skel" ]]; then
    reconcile_apt_sources dedupe-only || warn "(apt source deduplication had warnings)"
  fi

  # NVIDIA Wayland env vars — system-wide file under /etc/environment.d/.
  # Gated internally on GPU_VENDOR=nvidia; no-op + log on Intel/AMD-only
  # boxes (e.g. T14).  Applies to BOTH desktops (i3 + plasma) because
  # the env vars are session-wide and only meaningful when the NVIDIA
  # driver is loaded — harmless on i3 if someone reverse-runs that path.
  deploy_nvidia_wayland_env || warn "(nvidia-wayland env step had warnings)"

  # Common configs — split cleanly for headless vs desktop.
  if [[ "$DESKTOP" == "headless" ]]; then
    for entry in "${CONFIG_MAP_HEADLESS[@]}"; do
      name="${entry%%:*}"
      dest="${entry#*:}"
      deploy_one "$name" "$dest"
    done
  else
    for entry in "${CONFIG_MAP_COMMON[@]}"; do
      name="${entry%%:*}"
      dest="${entry#*:}"
      deploy_one "$name" "$dest"
    done
  fi

  # Repo-root pointer for the deployed python helpers.  health.py's
  # supply-chain row needs the checkout path to find
  # scripts/verify-pins.sh: the poller's user unit gets it as
  # DOTFILES_REPO (template substitution), but conky's execpi
  # children (i3 mode) inherit no env — the pointer is what resolves
  # it there (candidate #2 in check_pins).
  local pointer_dir="${HOME}/.local/state/dotfiles"
  local pointer="${pointer_dir}/dotfiles-repo"
  if install -d -m 0700 "$pointer_dir" \
     && printf '%s\n' "$SCRIPT_DIR" > "${pointer}.tmp"; then
    chmod 0600 "${pointer}.tmp"
    mv -f "${pointer}.tmp" "$pointer"
    ok ".local/state/dotfiles/dotfiles-repo (repo-root pointer for the deployed helpers)"
  else
    rm -f "${pointer}.tmp"
    warn "could not write the repo-root pointer — the supply-chain row degrades in conky mode"
  fi

  # Desktop-specific config trees.
  case "$DESKTOP" in
    i3)
      for entry in "${CONFIG_MAP_I3[@]}"; do
        name="${entry%%:*}"
        dest="${entry#*:}"
        deploy_one "$name" "$dest"
      done
      ;;
    plasma)
      for entry in "${CONFIG_MAP_PLASMA[@]}"; do
        name="${entry%%:*}"
        dest="${entry#*:}"
        deploy_one "$name" "$dest"
      done
      # Single-file Plasma configs (live at ~/.config/<name>, not under
      # a subdir).  Each is a direct copy; idempotent re-runs overwrite.
      local plasma_src="${DOTFILES_DIR}/plasma"
      local f
      # kdeglobals / kwinrc / plasmarc / konsolerc / breezerc —
      # full-file overwrite is safe.  These contain only OUR theme
      # tunables (cyberpunk colours, kwin desktops/effects); plasma's
      # runtime additions go in other files (plasma-org.kde.plasma.
      # desktop-appletsrc, kactivitymanagerdrc, …) that we deliberately
      # don't touch.  kwinrulesrc is NO LONGER deployed: its only
      # rule was the conky-desktop-pin, and conky's desktop integration
      # is retired on this path (retire_conky_plasma removes the pin
      # from any pre-existing file; on a fresh box the file is simply
      # never created — KWin runs with the default empty ruleset).
      for f in kdeglobals kwinrc plasmarc konsolerc breezerc krunnerrc; do
        if [[ -f "${plasma_src}/${f}" ]]; then
          install -D -m 0644 "${plasma_src}/${f}" "${HOME}/.config/${f}"
          ok ".config/${f}"
        fi
      done

      # Plasma explicit-sync — must run AFTER the kwinrc install above
      # so we merge our key into the file we just shipped (not into a
      # stale plasma-default that the install -D would then overwrite).
      # No-op when GPU_VENDOR != nvidia (T14 path).  See function header
      # for the KWin / NVIDIA version-detection rationale.
      enable_plasma_explicit_sync || warn "(explicit-sync toggle had warnings)"

      # kglobalshortcutsrc gets MERGED, not overwritten, because plasma
      # auto-populates it with dozens of factory defaults the user
      # actively relies on:
      #   • [plasmashell]          — Activities, KRunner (Alt+Space)
      #   • [org_kde_powerdevil]   — Sleep / Hibernate / Lock / PowerOff
      #   • [kmix]                 — XF86Audio* volume keys
      #   • [mediacontrol]         — Play / Pause / Next / Prev keys
      #   • [KDE Keyboard Layout Switcher]
      #   • [ksmserver]            — Logout (Ctrl+Alt+Del)
      # A full-file overwrite would silently nuke all of those.  Use
      # kwriteconfig6 to surgically set ONLY the keys our shipped
      # kglobalshortcutsrc owns (Meta+1..4 desktop switching,
      # Meta+Shift+1..4 window-to-desktop, Meta+Return / Ctrl+Return
      # → alacritty,
      # Meta+comma/period cycle, Meta+Tab overview, Meta+Q → close
      # window) plus the plasmashell unbindings that pre-empt
      # kglobalaccel's conflict resolver (see kglobalshortcutsrc
      # header comment for why those nones are load-bearing), and
      # preserve the rest of the file as plasma left it.
      if [[ -f "${plasma_src}/kglobalshortcutsrc" ]] \
         && have kwriteconfig6; then
        local f="${HOME}/.config/kglobalshortcutsrc"
        local n
        for n in 1 2 3 4; do
          kwriteconfig6 --file "$f" --group kwin \
            --key "Switch to Desktop $n" "Meta+$n,none,Switch to Desktop $n"
          kwriteconfig6 --file "$f" --group kwin \
            --key "Window to Desktop $n" "Meta+Shift+$n,none,Window to Desktop $n"
          # plasma ships these bound to Meta+N by default — kglobalaccel's
          # conflict resolver picks plasmashell over kwin on tie, which
          # silently demotes our Switch-to-Desktop bindings.  Force unbind.
          kwriteconfig6 --file "$f" --group plasmashell \
            --key "activate task manager entry $n" \
            "none,none,Activate Task Manager Entry $n"
        done
        kwriteconfig6 --file "$f" --group kwin \
          --key "Switch One Desktop to the Right" \
          $'Meta+period\tMeta+Ctrl+Right,Meta+Ctrl+Right,Switch One Desktop to the Right'
        kwriteconfig6 --file "$f" --group kwin \
          --key "Switch One Desktop to the Left" \
          $'Meta+comma\tMeta+Ctrl+Left,Meta+Ctrl+Left,Switch One Desktop to the Left'
        kwriteconfig6 --file "$f" --group kwin \
          --key "Overview" $'Meta+Tab\tMeta+W,Meta+W,Toggle Overview'
        # Close focused window — i3's $mod+Shift+q minus the Shift.
        # Alt+F4 stays as an active alternate (tab-separated Field 1).
        kwriteconfig6 --file "$f" --group kwin \
          --key "Window Close" $'Meta+Q\tAlt+F4,Alt+F4,Close Window'
        # Plasma ships Meta+Q → Show Activity Switcher by default; clear
        # it so our Window Close above wins the conflict resolver.
        kwriteconfig6 --file "$f" --group plasmashell \
          --key "manage activities" "none,none,Show Activity Switcher"
        # Plasma ships Meta+. → emojier _launch by default; clear it so
        # our `Switch One Desktop to the Right` (Meta+period) takes.
        kwriteconfig6 --file "$f" --group "services" \
          --group "org.kde.plasma.emojier.desktop" --key "_launch" \
          "none,none,Emoji Selector"
        # Konsole's _launch owns Ctrl+Alt+T on installed systems; clear it
        # FIRST so Alacritty takes Ctrl+Alt+T cleanly (never hijack Ctrl+Return,
        # which browsers, editors, and chat apps use as Submit).
        kwriteconfig6 --file "$f" --group "services" \
          --group "org.kde.konsole.desktop" --key "_launch" \
          "none,none,Konsole"
        # services][Alacritty.desktop][_launch] — global hotkey launches Alacritty.
        kwriteconfig6 --file "$f" --group "services" \
          --group "Alacritty.desktop" --key "_launch" \
          $'Meta+Return\tCtrl+Alt+T,Ctrl+Alt+T,Alacritty'
        # services][cyberpunk-cheatsheet.desktop][_launch] — Meta+/
        kwriteconfig6 --file "$f" --group "services" \
          --group "cyberpunk-cheatsheet.desktop" --key "_launch" \
          "Meta+Slash,none,Cyberpunk hotkey cheatsheet"
        # services][cybernotes.desktop][_launch] — Meta+Shift+N
        kwriteconfig6 --file "$f" --group "services" \
          --group "cybernotes.desktop" --key "_launch" \
          "Meta+Shift+N,none,Cyber Notes"
        ok ".config/kglobalshortcutsrc (merged via kwriteconfig6)"
        local kf="${HOME}/.config/klipperrc"
        kwriteconfig6 --file "$kf" --group General \
          --key PreventEmptyClipboard --type bool false
        kwriteconfig6 --file "$kf" --group General \
          --key KeepClipboardContents --type bool false
        kwriteconfig6 --file "$kf" --group General \
          --key SyncClipboards --type bool false
        kwriteconfig6 --file "$kf" --group General \
          --key IgnoreSelection --type bool true
        kwriteconfig6 --file "$kf" --group General \
          --key IgnoreImages --type bool true
        kwriteconfig6 --file "$kf" --group General \
          --key MaxClipItems 1
        kwriteconfig6 --file "$kf" --group General \
          --key URLGrabberEnabled --type bool false
        kwriteconfig6 --file "$kf" --group General \
          --key EnableMagicMimeActions --type bool false
        ok ".config/klipperrc (Klipper neutered → CopyQ is sole manager)"
      elif [[ -f "${plasma_src}/kglobalshortcutsrc" ]]; then
        # Fallback: kwriteconfig6 missing (apt list raced terminal_phase).
        # Only install if NO existing file — refuse to clobber.
        if [[ ! -f "${HOME}/.config/kglobalshortcutsrc" ]]; then
          install -D -m 0644 "${plasma_src}/kglobalshortcutsrc" \
            "${HOME}/.config/kglobalshortcutsrc"
          ok ".config/kglobalshortcutsrc (fresh — kwriteconfig6 unavailable)"
        else
          warn "kwriteconfig6 missing AND ~/.config/kglobalshortcutsrc"
          warn "exists — skipping rather than clobber.  Re-run after"
          warn "\`sudo apt install libkf6config-bin\` (which ships"
          warn "kwriteconfig6) to apply our hotkey defaults."
        fi
      fi
      # CyberpunkCyan color scheme → ~/.local/share/color-schemes/
      # Individual file copy (NOT rsync --delete) — that directory is
      # shared with any color schemes the user installed manually via
      # System Settings → Colors → Get New… or third-party packages.
      if [[ -f "${plasma_src}/color-schemes/CyberpunkCyan.colors" ]]; then
        install -D -m 0644 \
          "${plasma_src}/color-schemes/CyberpunkCyan.colors" \
          "${HOME}/.local/share/color-schemes/CyberpunkCyan.colors"
        ok ".local/share/color-schemes/CyberpunkCyan.colors"
      fi
      # Konsole profile + colorscheme → ~/.local/share/konsole/
      # Same rationale: this directory may have other user-installed
      # profiles (downloaded from KDE Store, or set up manually); we
      # only own the two CyberpunkCyan.* files.
      local kf
      for kf in CyberpunkCyan.profile CyberpunkCyan.colorscheme; do
        if [[ -f "${plasma_src}/konsole/${kf}" ]]; then
          install -D -m 0644 "${plasma_src}/konsole/${kf}" \
            "${HOME}/.local/share/konsole/${kf}"
          ok ".local/share/konsole/${kf}"
        fi
      done
      # kscreenlockerrc — templated (@HOME@ → real $HOME for wallpaper path).
      # Only seed when missing so existing custom single-image or slideshow
      # lockscreens are never clobbered; configure-power.sh + sync-lockscreen-wallpaper.py
      # update [Daemon] and mirror the desktop wallpaper/slideshow below.
      if [[ -f "${HOME}/.config/kscreenlockerrc" ]]; then
        ok ".config/kscreenlockerrc (preserved existing — syncing Daemon & wallpaper)"
      else
        deploy_templated_file \
          "${plasma_src}/kscreenlockerrc" \
          "${HOME}/.config/kscreenlockerrc" 0644
      fi
      # XDG autostart entries — templated.  Both files carry @HOME@ in
      # their Exec= line because the XDG Desktop Entry spec does NOT
      # define %h as a field code (the standard ones are %f/%F/%u/%U/
      # %i/%c/%k); KIO's launcher does not substitute %h and the launch
      # would fail.  Substituting @HOME@ → real $HOME at deploy time is
      # the only correct fix here.  apply-theme.sh lives at ~/.config/
      # plasma/apply-theme.sh and is referenced by cyberpunk-theme.desktop.
      # (The former conky.desktop entry is no longer deployed: conky's
      # desktop integration is retired on this path — retire_conky_plasma
      # removes any pre-existing one.  The dashboard is now the
      # securitypanel widget, placed via appletsrc, not XDG autostart.)
      deploy_templated_file \
        "${plasma_src}/autostart/cyberpunk-theme.desktop" \
        "${HOME}/.config/autostart/cyberpunk-theme.desktop" 0644
      # clipboard-autoclear — Wayland watcher that wipes the clipboard 30s
      # after the last copy (KeePassXC-style auto-clear for ALL content).
      # Templated like the others (@HOME@ in Exec=).  OnlyShowIn=KDE keeps
      # it off the X11/i3 path.  Pairs with the Klipper neutering below:
      # the watcher's clears only STICK because PreventEmptyClipboard=false
      # stops Klipper refilling the board the instant it goes empty.
      deploy_templated_file \
        "${plasma_src}/autostart/clipboard-autoclear.desktop" \
        "${HOME}/.config/autostart/clipboard-autoclear.desktop" 0644
      install -D -m 0755 "${plasma_src}/clipboard-autoclear.sh" \
        "${HOME}/.config/plasma/clipboard-autoclear.sh"
      ok ".config/plasma/clipboard-autoclear.sh"
      # CLIPBOARD_CLEAR_TIMEOUT — session-wide env var read by both the
      # watcher above and ~/.config/conky/clipboard-status.sh.  Dropped
      # into ~/.config/environment.d/ so pam_systemd imports it at
      # graphical-session start (same mechanism as the nvidia env file).
      # Takes effect on next login.  install -D (not rsync --delete) so we
      # never touch other tools' files in this shared dir.
      install -D -m 0644 "${plasma_src}/environment.d/clipboard-autoclear.conf" \
        "${HOME}/.config/environment.d/clipboard-autoclear.conf"
      ok ".config/environment.d/clipboard-autoclear.conf"
      if [[ -f "${plasma_src}/environment.d/50-dotfiles-env.conf" ]]; then
        install -D -m 0644 "${plasma_src}/environment.d/50-dotfiles-env.conf" \
          "${HOME}/.config/environment.d/50-dotfiles-env.conf"
        ok ".config/environment.d/50-dotfiles-env.conf"
      fi
      # Prevent dunst (if also installed from an earlier i3 setup) from
      # fighting Plasma's org.freedesktop.Notifications bus owner on KDE.
      local dunst_drop="${HOME}/.config/systemd/user/dunst.service.d/not-kde.conf"
      mkdir -p "$(dirname "$dunst_drop")"
      printf '[Unit]\nConditionEnvironment=!XDG_CURRENT_DESKTOP=KDE\n' > "$dunst_drop"
      chmod 0644 "$dunst_drop"
      install -D -m 0755 "${plasma_src}/apply-theme.sh" \
        "${HOME}/.config/plasma/apply-theme.sh"
      ok ".config/plasma/apply-theme.sh"
      install -D -m 0755 "${plasma_src}/configure-power.sh" \
        "${HOME}/.config/plasma/configure-power.sh"
      ok ".config/plasma/configure-power.sh"
      if [[ -f "${plasma_src}/configure-steam-wayland.sh" ]]; then
        install -D -m 0755 "${plasma_src}/configure-steam-wayland.sh" \
          "${HOME}/.config/plasma/configure-steam-wayland.sh"
        ok ".config/plasma/configure-steam-wayland.sh"
        if [[ "$HOME" != "/etc/skel" ]]; then
          "${HOME}/.config/plasma/configure-steam-wayland.sh" --gpu-vendor="${GPU_VENDOR}" \
            || warn "(Steam NVIDIA+Wayland config had warnings)"
        fi
      fi
      install -D -m 0755 "${plasma_src}/sync-lockscreen-wallpaper.py" \
        "${HOME}/.config/plasma/sync-lockscreen-wallpaper.py"
      ok ".config/plasma/sync-lockscreen-wallpaper.py"
      # Live desktop->lockscreen wallpaper/slideshow watcher (uses %h, no @HOME@)
      if [[ -f "${plasma_src}/systemd/dotfiles-wallpaper-sync.path" \
            && -f "${plasma_src}/systemd/dotfiles-wallpaper-sync.service" ]]; then
        install -D -m 0644 "${plasma_src}/systemd/dotfiles-wallpaper-sync.path" \
          "${HOME}/.config/systemd/user/dotfiles-wallpaper-sync.path"
        install -D -m 0644 "${plasma_src}/systemd/dotfiles-wallpaper-sync.service" \
          "${HOME}/.config/systemd/user/dotfiles-wallpaper-sync.service"
        mkdir -p "${HOME}/.config/systemd/user/plasma-workspace.target.wants"
        ln -sf "../dotfiles-wallpaper-sync.path" \
          "${HOME}/.config/systemd/user/plasma-workspace.target.wants/dotfiles-wallpaper-sync.path"
        ok ".config/systemd/user/dotfiles-wallpaper-sync.{path,service}"
      fi
      # Apply chassis-aware Plasma power/lockscreen policy (15m auto-lock,
      # 10s locked DPMS off, never sleep on desktops; preserves slideshow) and
      # sync desktop wallpaper/slideshow to kscreenlockerrc.
      # Skipped during /etc/skel ISO chroot builds so target hardware decides
      # at first login via apply-theme.sh.
      if [[ "$HOME" != "/etc/skel" ]]; then
        "${HOME}/.config/plasma/configure-power.sh" || true
        python3 "${HOME}/.config/plasma/sync-lockscreen-wallpaper.py" || true
        if sp_user_bus; then
          systemctl --user daemon-reload >/dev/null 2>&1 || true
          systemctl --user enable --now dotfiles-wallpaper-sync.path >/dev/null 2>&1 || true
        fi
      fi
      # cyberpunk-glass custom desktop theme — frosted-glass panel
      # background + ContrastEffect (plasmarc).
      for tf in metadata.json plasmarc widgets/panel-background.svg \
                translucent/widgets/panel-background.svg; do
        if [[ -f "${plasma_src}/desktoptheme/cyberpunk-glass/${tf}" ]]; then
          install -D -m 0644 "${plasma_src}/desktoptheme/cyberpunk-glass/${tf}" \
            "${HOME}/.config/plasma/desktoptheme/cyberpunk-glass/${tf}"
        fi
      done
      ok ".config/plasma/desktoptheme/cyberpunk-glass/"
      # kga_push.py — Python helper that apply-theme.sh invokes to
      # push every kglobalaccel binding over a SINGLE D-Bus session
      # connection.  Replaces the previous 17-sequential-dbus-send
      # loop; see comments in apply-theme.sh and kga_push.py.  Needs
      # python3-dbus (in DESKTOP_PLASMA_PACKAGES) — apply-theme.sh
      # falls back to the legacy dbus-send loop if the import fails.
      install -D -m 0755 "${plasma_src}/kga_push.py" \
        "${HOME}/.config/plasma/kga_push.py"
      ok ".config/plasma/kga_push.py"
      # kscreen-baseline.py — Python helper that apply-theme.sh
      # invokes to apply per-monitor refresh / VRR / HDR baseline
      # (D3 + D7).  The baseline JSON itself lives at
      # ~/.config/dotfiles/kscreen-baseline.json and is intentionally
      # NOT in the repo — it's per-machine state generated by the
      # user via `kscreen-baseline.py --snapshot` after configuring
      # monitors in System Settings → Display.  See the script's
      # docstring for the two-phase usage model.
      install -D -m 0755 "${plasma_src}/kscreen-baseline.py" \
        "${HOME}/.config/plasma/kscreen-baseline.py"
      ok ".config/plasma/kscreen-baseline.py"
      # Display autoconfig vs. strict preservation of existing working setups:
      # • /etc/skel (fresh ISO) or virgin install with empty ~/.local/share/kscreen/:
      #     arm GPU display autoconfigurator for first Plasma login.
      # • Existing machine with saved KScreen configs:
      #     mark display-preserved so deploy/login NEVER changes working monitors.
      mkdir -p "${HOME}/.local/state/dotfiles"
      if [[ "$HOME" == "/etc/skel" ]]; then
        : > "${HOME}/.local/state/dotfiles/display-autoconfig-armed"
      elif { [[ -s "${HOME}/.config/kwinoutputconfig.json" ]] \
             || { [[ -d "${HOME}/.local/share/kscreen" ]] \
                  && [[ -n "$(find "${HOME}/.local/share/kscreen" -maxdepth 2 -type f -size +0c 2>/dev/null)" ]]; }; } \
           && [[ ! -e "${HOME}/.local/state/dotfiles/display-autoconfig-armed" ]]; then
        : > "${HOME}/.local/state/dotfiles/display-preserved"
        : > "${HOME}/.local/state/dotfiles/scale-managed"
        ok "existing display config detected (kwinoutputconfig.json / kscreen) — preserved working monitor setup"
      elif [[ ! -e "${HOME}/.local/state/dotfiles/display-preserved" \
              && ! -e "${HOME}/.local/state/dotfiles/display-autoconfig-done" ]]; then
        : > "${HOME}/.local/state/dotfiles/display-autoconfig-armed"
        log "virgin display state — armed GPU display autoconfigurator for first Plasma login"
      fi
      # cheatsheet.sh — Meta+/ popup script that re-renders the
      # cyberpunk-dotfiles shortcuts table from ~/.config/
      # kglobalshortcutsrc each invocation (single source of truth).
      install -D -m 0755 "${plasma_src}/cheatsheet.sh" \
        "${HOME}/.config/plasma/cheatsheet.sh"
      ok ".config/plasma/cheatsheet.sh"
      # cyberpunk-cheatsheet.desktop — templated like the autostart
      # entries because its Exec= line carries @HOME@ (XDG Desktop
      # Entry spec has no %h field code).  Deployed to
      # ~/.local/share/applications/ so kglobalaccel can resolve the
      # `[services][cyberpunk-cheatsheet.desktop] _launch=Meta+/`
      # entry in kglobalshortcutsrc.
      deploy_templated_file \
        "${plasma_src}/cyberpunk-cheatsheet.desktop" \
        "${HOME}/.local/share/applications/cyberpunk-cheatsheet.desktop" 0644
      if [[ -f "${plasma_src}/cybernotes.desktop" ]]; then
        deploy_templated_file \
          "${plasma_src}/cybernotes.desktop" \
          "${HOME}/.local/share/applications/cybernotes.desktop" 0644
      fi
      if [[ "$HOME" != "/etc/skel" ]]; then
        have kbuildsycoca6 && kbuildsycoca6 >/dev/null 2>&1 || true
        # Stop KRunner if idle-running so next Meta+Space reloads krunnerrc
        # (krunner_appstreamEnabled=false) and indexes cybernotes.desktop.
        if have pgrep && pgrep -u "$USER" -x krunner >/dev/null 2>&1; then
          if have kquitapp6; then
            kquitapp6 krunner >/dev/null 2>&1 || true
          else
            systemctl --user stop plasma-krunner.service >/dev/null 2>&1 || true
          fi
        fi
      fi

      # ── Security panel widget (replaces conky on the plasma path) ──
      # retire_conky_plasma:      remove conky's desktop integration
      #                           (autostart entry, kwin pin rule,
      #                           running processes — NOT the package)
      # install_security_panel_widget: plasmoid + poller + user service
      # seed_security_panel_placement: desktop [1] top-right + the
      #                           multi-resolution geometry matrix
      # (measures the live grid step when a session is up; standard
      # matrix otherwise).  Every sub-step is non-fatal by design —
      # validate_phase flags anything that is missing.
      retire_conky_plasma
      install_security_panel_widget
      seed_security_panel_placement
      install_cybernotes_widget
      seed_cybernotes_placement
      ;;
  esac

  # Always wire sectop TUI console + provenance boot auto-baseliner on EVERY role
  # (Plasma, i3, headless server, dev-server).
  install_sectop_and_autobaseline

  # Single-file copies — desktop-only GTK theme.
  if [[ "$DESKTOP" != "headless" ]]; then
    local gtk2_src="${DOTFILES_DIR}/gtk-2.0/gtkrc"
    [[ -f "$gtk2_src" ]] && { cp "$gtk2_src" "${HOME}/.gtkrc-2.0"; ok ".gtkrc-2.0"; }
  fi

  # ~/.xsession is X11-only — only deploy on the i3 path.  Also disable the
  # Plasma securitypanel poller when switching to i3 so conky isn't doubled.
  if [[ "$DESKTOP" == "i3" ]]; then
    local xsess="${SCRIPTS_DIR}/xsession.sh"
    if [[ -f "$xsess" ]]; then
      install -m 0755 "$xsess" "${HOME}/.xsession"
      ok ".xsession"
    fi
    local xres="${SCRIPTS_DIR}/Xresources"
    [[ -f "$xres" ]] && { cp "$xres" "${HOME}/.Xresources"; ok ".Xresources"; }
    # Remove any KDE conky.desktop mask created on a prior --plasma deploy
    if [[ -f "${HOME}/.local/share/applications/conky.desktop" ]] \
       && grep -q '^NotShowIn=KDE;$' "${HOME}/.local/share/applications/conky.desktop" 2>/dev/null; then
      rm -f "${HOME}/.local/share/applications/conky.desktop"
    fi
    rm -f "${HOME}/.config/systemd/user/plasma-workspace.target.wants/${SECURITY_PANEL_UNIT}.service" \
          "${HOME}/.config/systemd/user/default.target.wants/${SECURITY_PANEL_UNIT}.service" 2>/dev/null || true
    if sp_user_bus; then
      systemctl --user disable --now "${SECURITY_PANEL_UNIT}.service" >/dev/null 2>&1 || true
    fi
  fi

  local zshrc_src="${DOTFILES_DIR}/zsh/.zshrc"
  [[ -f "$zshrc_src" ]] && { cp "$zshrc_src" "${HOME}/.zshrc"; ok ".zshrc"; }

  # Mark every shell helper executable.  rsync usually preserves perms,
  # but if anything came in via scp or a manual copy the +x bit can be
  # lost — re-applying it here is cheap and idempotent.  Each chmod is
  # guarded with `2>/dev/null || true` so missing-on-this-desktop paths
  # (e.g. polybar/lockscreen on plasma) don't fail the deploy.
  chmod +x "${HOME}/.config/polybar/launch.sh"      2>/dev/null || true
  chmod +x "${HOME}/.config/conky/launch.sh"        2>/dev/null || true
  chmod +x "${HOME}/.config/lockscreen/lock.sh"     2>/dev/null || true
  chmod +x "${HOME}/.config/wallpaper/download_wallpaper.sh" 2>/dev/null || true
  chmod +x "${HOME}/.config/i3/scripts/"*.sh        2>/dev/null || true
  chmod +x "${HOME}/.config/polybar/scripts/"*.sh   2>/dev/null || true
  chmod +x "${HOME}/.config/plasma/apply-theme.sh"               2>/dev/null || true
  chmod +x "${HOME}/.config/plasma/configure-power.sh"           2>/dev/null || true
  chmod +x "${HOME}/.config/plasma/sync-lockscreen-wallpaper.py" 2>/dev/null || true
  chmod +x "${HOME}/.config/plasma/kscreen-baseline.py"          2>/dev/null || true
  chmod +x "${HOME}/.config/plasma/cheatsheet.sh"                2>/dev/null || true
  chmod +x "${HOME}/.config/plasma/kga_push.py"                  2>/dev/null || true

  # SECURITY: WireGuard config files contain a private key in cleartext.
  # `wg-quick` actually refuses to bring an interface up if the .conf is
  # group/world-readable, but the warning is easy to miss.  Force 0600
  # owned by root — and 0700 on the directory itself — so even a future
  # `chmod -R` mistake doesn't expose the private keys.
  if [[ -d /etc/wireguard ]]; then
    sudo chown -R root:root /etc/wireguard 2>/dev/null || true
    sudo chmod 700 /etc/wireguard 2>/dev/null || true
    sudo find /etc/wireguard -type f -name '*.conf' \
      -exec chmod 600 {} + 2>/dev/null || true
  fi
  # Also tighten the user's own zsh history if it already exists.
  # (.zshrc does this on every shell start, but doing it during deploy
  # closes the gap before the first new shell is spawned.)
  [[ -f "${HOME}/.zsh_history" ]] && chmod 600 "${HOME}/.zsh_history" \
    2>/dev/null || true

  # Desktop-specific config patches (skipped on headless servers).
  if [[ "$DESKTOP" != "headless" ]]; then
    case "$DESKTOP" in
      i3) patch_picom_backend ;;
    esac
    # Always patch conky window type — the function handles both desktops
    # (i3: sed to 'override' + relaunch; plasma: deliberate no-op, since
    # retire_conky_plasma removed the conky desktop integration there and
    # the securitypanel widget replaced it).  Must run after deploy so
    # rsync doesn't overwrite the patched config.
    patch_conky_window_type

    # Wallpaper: prefer the curated Unsplash hacker image
    # (download_wallpaper.sh, SHA-256 pinned).  If the download fails —
    # offline install, CDN unreachable, hash mismatch the user hasn't
    # acked — fall back to the procedural Pillow generator so we always
    # leave ~/.config/wallpaper/wallpaper.png in place.  The same PNG is
    # consumed by feh (i3) and Plasma (kscreenlockerrc + apply-theme.sh).
    if [[ -x "${HOME}/.config/wallpaper/download_wallpaper.sh" ]] \
         && bash "${HOME}/.config/wallpaper/download_wallpaper.sh" \
              >"${LOG_DIR}/wallpaper.log" 2>&1; then
      ok "wallpaper (Unsplash, hacker theme)"
    elif [[ -f "${HOME}/.config/wallpaper/generate_wallpaper.py" ]]; then
      warn "online wallpaper download failed — using procedural generator"
      python3 "${HOME}/.config/wallpaper/generate_wallpaper.py" \
        --width 1920 --height 1080 \
        --output "${HOME}/.config/wallpaper/wallpaper.png" \
        && ok "wallpaper (procedural)" \
        || warn "wallpaper generation also failed (see ${LOG_DIR}/wallpaper.log)"
    else
      warn "no wallpaper source available"
    fi

    mkdir -p "${HOME}/Pictures"
  fi

  # Hyper-V Xorg config — only meaningful on Hyper-V with the i3/Xorg
  # stack.  Under plasma+Wayland Hyper-V there's no Xorg config to write;
  # plasma users on Hyper-V should rely on the hyperv-daemons + KMS.
  local hv_src="${DOTFILES_DIR}/xorg.conf.d/10-hyperv.conf"
  if [[ "$VIRT_TYPE" == "hyperv" && "$DESKTOP" == "i3" && -f "$hv_src" ]]; then
    log "Deploying Hyper-V Xorg config …"
    sudo install -d /etc/X11/xorg.conf.d
    sudo install -m 0644 "$hv_src" /etc/X11/xorg.conf.d/10-hyperv.conf
    ok "/etc/X11/xorg.conf.d/10-hyperv.conf"
  else
    sudo rm -f /etc/X11/xorg.conf.d/10-hyperv.conf 2>/dev/null || true
  fi

  # Display manager + greeter config — split by $DESKTOP.
  case "$DESKTOP" in
    i3)
      # Copy wallpaper to a system-readable path so the lightdm greeter
      # user can render it even when $HOME is mode 0700.
      if [[ -f "${HOME}/.config/wallpaper/wallpaper.png" ]]; then
        sudo install -D -m 0644 -o root -g root \
          "${HOME}/.config/wallpaper/wallpaper.png" \
          /usr/share/backgrounds/dotfiles-wallpaper.png 2>/dev/null \
          && ok "/usr/share/backgrounds/dotfiles-wallpaper.png" || true
      fi
      # LightDM greeter — template substitution.
      deploy_templated_file \
        "${DOTFILES_DIR}/lightdm/lightdm-gtk-greeter.conf.in" \
        "/etc/lightdm/lightdm-gtk-greeter.conf" 0644

      # If xrdp happens to be installed (manually), wire it up to ~/.xsession
      if dpkg -l xrdp 2>/dev/null | grep -q '^ii'; then
        log "xrdp detected — configuring (start service, add ssl-cert group)"
        sudo usermod -aG ssl-cert "$USER" 2>/dev/null || true
        sudo usermod -aG ssl-cert xrdp  2>/dev/null || true
        sudo systemctl enable --now xrdp 2>/dev/null || true
        sudo systemctl restart xrdp 2>/dev/null || true
        ok "xrdp configured"
      else
        log "xrdp not installed (intentional) — skipping"
      fi

      # Disable sddm (if a prior plasma install left it enabled) BEFORE
      # enabling lightdm.  display-manager.service is a single-target
      # systemd alias; whichever DM was enabled last "wins" the symlink,
      # so two enabled DMs leaves the boot session ambiguous.  Symmetric
      # to the lightdm-disable in the plasma branch below.
      if systemctl list-unit-files sddm.service 2>/dev/null | grep -q '^sddm.service'; then
        sudo systemctl disable sddm >/dev/null 2>&1 || true
        ok "sddm disabled"
      fi

      log "Enabling lightdm …"
      if sudo systemctl enable lightdm >/dev/null 2>&1; then
        ok "lightdm enabled (run \`sudo systemctl start lightdm\` to start now)"
      else
        warn "could not enable lightdm (sudo refused or unit missing) — if not already enabled, run \`sudo systemctl enable lightdm\`"
      fi
      ;;
    plasma)
      # SDDM dropin (Wayland default session, breeze theme) — root-owned.
      local sddm_src="${DOTFILES_DIR}/sddm/10-wayland.conf"
      if [[ -f "$sddm_src" ]]; then
        sudo install -d -m 0755 /etc/sddm.conf.d
        sudo install -m 0644 "$sddm_src" /etc/sddm.conf.d/10-wayland.conf
        ok "/etc/sddm.conf.d/10-wayland.conf"
      fi

      # Skip host-level SDDM X11 pinning and per-user sudoers when deploying
      # into /etc/skel (Generic-OS ISO chroot build) — the ISO hook manages
      # SDDM and sudoers for the real target user, not build-user `lbbuild`.
      if [[ "$HOME" != "/etc/skel" ]]; then
        local nvidia_present=0
        if modinfo nvidia >/dev/null 2>&1 \
           || lsmod 2>/dev/null | grep -q '^nvidia' \
           || [[ -d /proc/driver/nvidia ]] \
           || dpkg -l 'nvidia-kernel-*' 'nvidia-open-kernel-*' 'nvidia-driver*' 2>/dev/null | grep -q '^ii'; then
          nvidia_present=1
        fi
        if [[ "$nvidia_present" -eq 1 ]]; then
          if [[ -f /etc/sddm.conf.d/20-displayserver-x11.conf ]]; then
            sudo rm -f /etc/sddm.conf.d/20-displayserver-x11.conf
            ok "removed stale /etc/sddm.conf.d/20-displayserver-x11.conf (NVIDIA present — Wayland session available)"
          else
            log "NVIDIA driver present — not pinning SDDM to X11 (Wayland session available)"
          fi
        else
          sudo bash -c 'printf "[Main]\nDisplayServer=x11\n" > /etc/sddm.conf.d/20-displayserver-x11.conf'
          ok "/etc/sddm.conf.d/20-displayserver-x11.conf (X11 pinned — no NVIDIA driver installed or loaded)"
        fi

        # Stage & validate /etc/sudoers.d/dotfiles-net strictly inside a root-only
        # 0700 /run directory (zero user-writable /tmp TOCTOU window).
        if {
          cat <<EOF
# /etc/sudoers.d/dotfiles-net — passwordless read-only ss for the
# Plasma securitypanel widget (dotfiles netstat.py / listenports.py).
# Generated by local_setup.sh on $(date -Iseconds).
Defaults!/usr/bin/ss !syslog, !pam_session
${USER} ALL=(root) NOPASSWD: /usr/bin/ss -ta -nip, /usr/bin/ss -ua -nip, /usr/bin/ss -wa -nip, /usr/bin/ss -tl -nlp, /usr/bin/ss -ul -nlp
EOF
        } | sudo bash -c '
set -euo pipefail
d="$(mktemp -d /run/dotfiles-sudoers.XXXXXX)"
trap "rm -rf \"\$d\"" EXIT
chmod 0700 "$d"
cat > "$d/sudoers"
chmod 0440 "$d/sudoers"
/usr/sbin/visudo -cf "$d/sudoers" >/dev/null 2>&1
install -m 0440 -o root -g root "$d/sudoers" /etc/sudoers.d/dotfiles-net
'; then
          ok "/etc/sudoers.d/dotfiles-net (passwordless ss — full process names in the widget)"
        else
          warn "dotfiles-net sudoers failed visudo validation — not installed (widget degrades to user-owned procs only)"
        fi
      fi

      # Disable lightdm (if present from a previous i3 install) BEFORE
      # enabling sddm — two DMs both `enabled` leaves systemd ambiguous
      # about which one display-manager.service should point at.
      if systemctl list-unit-files lightdm.service 2>/dev/null | grep -q '^lightdm.service'; then
        sudo systemctl disable lightdm >/dev/null 2>&1 || true
        ok "lightdm disabled"
      fi

      log "Enabling sddm …"
      if sudo systemctl enable sddm >/dev/null 2>&1; then
        ok "sddm enabled (run \`sudo systemctl start sddm\` to start now)"
      else
        warn "could not enable sddm (sudo refused or unit missing) — if not already enabled, run \`sudo systemctl enable sddm\`"
      fi

      # Live-apply theme + wallpaper if plasmashell is already running
      # (explicit --reconfigure so KWin reloads updated kwinrc on deploy,
      # while login autostart skips disruptive KWin reloads).
      if [[ -x "${HOME}/.config/plasma/apply-theme.sh" ]]; then
        "${HOME}/.config/plasma/apply-theme.sh" --reconfigure || true
      fi
      ;;
  esac

  # Remediate legacy security/permission leftovers from older installs.
  remediate_legacy_risks || true

  # Chassis-gated system hooks (laptop suspend/dock + desktop never-sleep).
  # Skipped on headless servers.
  if [[ "$DESKTOP" != "headless" ]]; then
    deploy_suspend_hook
    deploy_dock_handler
    deploy_desktop_power_policy
  fi

  # Per-host overrides — final layer.  See apply_local_overrides() for
  # the rationale + DOTFILES_NO_LOCAL escape hatch.  Runs AFTER all
  # other deploy steps so it overlays cleanly over both common +
  # desktop-specific configs, including the Plasma single-file writes
  # above.  Tightly scoped to ~/.config/.
  apply_local_overrides

  # Refresh user-persistence baseline on real user installs so legitimate
  # `./local_setup.sh deploy` updates never false-alarm `user persist`.
  if [[ "$HOME" != "/etc/skel" && -x "${SCRIPT_DIR}/scripts/audit.sh" ]]; then
    "${SCRIPT_DIR}/scripts/audit.sh" --refresh-baseline user-persist >/dev/null 2>&1 || true
  fi
}

# ============================================================
# Terminal stack: tpm / oh-my-zsh / starship / nerd font / shell
# ============================================================
install_nerd_font() {
  # We deliberately install the *Nerd Font* JetBrainsMono variant from
  # the upstream `ryanoasis/nerd-fonts` release rather than Debian's
  # `fonts-jetbrains-mono` apt package.  They are NOT the same font:
  #   • fonts-jetbrains-mono (apt, already in BASE_PACKAGES) is the
  #     plain JetBrains Mono — used by lightdm, gtk theming, and any
  #     fontconfig consumer that asks for "JetBrains Mono".
  #   • The Nerd Font patched build adds Material/FontAwesome/DevIcons
  #     glyphs in the Unicode Private Use Area.  i3 title bars,
  #     polybar, alacritty, rofi all rely on those PUA glyphs to render
  #     icons (battery indicator, vpn status, app prefixes …).  Without
  #     this build, those slots render as tofu boxes.
  # Debian does not ship the Nerd-patched build in any of its repos
  # (bookworm, trixie, or experimental as of writing), so a manual
  # download is the only path.  We make it tamper-evident below.
  if fc-list 2>/dev/null | grep -qi 'JetBrainsMonoNerd'; then
    ok "JetBrainsMono Nerd Font already installed"
    return 0
  fi
  log "Installing JetBrainsMono Nerd Font …"
  mkdir -p "${HOME}/.local/share/fonts/NerdFonts"
  local nf_ver="v3.5.1"
  local nf_sha256="fab782a66f7d3019da64f6572db9fc5d3a4bcb19f9fa13e2d8a62e3693d6396e"
  local rel="https://github.com/ryanoasis/nerd-fonts/releases/download/${nf_ver}"
  local zip="${LOG_DIR}/JetBrainsMono.zip"

  # SECURITY: verify against our locally committed SHA-256 pin (never trust a
  # remote SHA-256.txt fetched from the same origin), enforce HTTPS TLS 1.2+,
  # and extract safely rejecting symlinks and path traversal (ZipSlip).
  curl --proto '=https' --tlsv1.2 -fsSL "$rel/JetBrainsMono.zip" -o "$zip" \
    || { warn "Nerd Font zip download failed"; return 1; }
  if ! printf '%s  %s\n' "$nf_sha256" "$zip" | sha256sum -c - >/dev/null 2>&1; then
    warn "JetBrainsMono.zip SHA-256 mismatch against pinned ${nf_ver} — refusing to install"
    rm -f "$zip"
    return 1
  fi
  ok "JetBrainsMono.zip SHA-256 verified (${nf_ver} pinned)"

  /usr/bin/python3 -I - "$zip" <<'PYEOF'
import os, pathlib, stat, sys, zipfile
dest = (pathlib.Path.home() / ".local/share/fonts/NerdFonts").resolve()
dest.mkdir(parents=True, exist_ok=True)
n = 0
with zipfile.ZipFile(sys.argv[1]) as z:
    for info in z.infolist():
        if info.is_dir():
            continue
        # Reject symlinks (Unix mode bits in upper 16 bits of external_attr)
        if stat.S_ISLNK(info.external_attr >> 16):
            continue
        name = os.path.basename(info.filename)
        if not name.endswith(".ttf") or "NerdFont" not in name or "/" in name or "\\" in name or ".." in info.filename.split("/"):
            continue
        out_p = (dest / name).resolve()
        if out_p.parent != dest:
            continue
        with z.open(info, "r") as src, open(out_p, "wb") as dst:
            dst.write(src.read())
        os.chmod(out_p, 0o644)
        n += 1
print(f"extracted {n} TTFs")
PYEOF
  fc-cache -f "${HOME}/.local/share/fonts/" >/dev/null 2>&1 || true
  ok "JetBrainsMono Nerd Font installed"
}

# Pinned 40-hex commit SHAs for shell & tmux repos (zero mutable-HEAD clones or
# remote `tpm/bin/install_plugins` script execution).
readonly _PIN_OMZ_SHA="2dee1cb94f5221de0bc13f4f3fa3680d58207f9e"
readonly _PIN_ZSH_AUTOSUGGEST_SHA="85919cd1ffa7d2d5412f6d3fe437ebdbeeec4fc5"
readonly _PIN_ZSH_SYNTAX_SHA="c4d95591843d49838b7ad30081e7aba3135a6703"
readonly _PIN_TPM_SHA="e261deb1b47614eed3400089ce7197dc68acc4eb"
readonly _PIN_TMUX_SENSIBLE_SHA="25cb91f42d020f675bb0a2ce3fbd3a5d96119efa"
readonly _PIN_TMUX_YANK_SHA="acfd36e4fcba99f8310a7dfb432111c242fe7392"
readonly _PIN_TMUX_RESURRECT_SHA="cff343cf9e81983d3da0c8562b01616f12e8d548"
readonly _PIN_TMUX_CONTINUUM_SHA="0698e8f4b17d6454c71bf5212895ec055c578da0"
readonly _PIN_TMUX_FZF_SHA="e5f427e9dcf180ca92e2f8af47ba07f644fd4585"

git_clone_pinned() {
  local url="$1" sha="$2" dest="$3" logf="${4:-/dev/null}"
  rm -rf "$dest"
  mkdir -p "$dest"
  if git -C "$dest" init -q >>"$logf" 2>&1 \
     && git -C "$dest" remote add origin "$url" >>"$logf" 2>&1 \
     && git -C "$dest" fetch --depth=1 -q origin "$sha" >>"$logf" 2>&1 \
     && git -C "$dest" -c advice.detachedHead=false checkout -q FETCH_HEAD >>"$logf" 2>&1 \
     && [[ "$(git -C "$dest" rev-parse HEAD 2>/dev/null)" == "$sha" ]]; then
    return 0
  fi
  rm -rf "$dest"
  return 1
}

install_omz() {
  if [[ -f "${HOME}/.oh-my-zsh/oh-my-zsh.sh" ]]; then
    ok "oh-my-zsh already installed"
    return 0
  fi
  # SECURITY: pin exact 40-hex commit SHA instead of mutable HEAD or `curl | sh`.
  log "Cloning oh-my-zsh (pinned ${_PIN_OMZ_SHA:0:10}) …"
  if git_clone_pinned "https://github.com/ohmyzsh/ohmyzsh.git" \
       "$_PIN_OMZ_SHA" "${HOME}/.oh-my-zsh" "${LOG_DIR}/omz.log"; then
    ok "oh-my-zsh cloned (pinned)"
  else
    warn "oh-my-zsh clone failed (see ${LOG_DIR}/omz.log)"
    return 1
  fi
}

install_zsh_plugins() {
  local custom="${HOME}/.oh-my-zsh/custom"
  local plugin repo sha dest
  for plugin in zsh-autosuggestions zsh-syntax-highlighting; do
    case "$plugin" in
      zsh-autosuggestions)
        repo="https://github.com/zsh-users/zsh-autosuggestions.git"
        sha="$_PIN_ZSH_AUTOSUGGEST_SHA" ;;
      zsh-syntax-highlighting)
        repo="https://github.com/zsh-users/zsh-syntax-highlighting.git"
        sha="$_PIN_ZSH_SYNTAX_SHA" ;;
    esac
    dest="${custom}/plugins/${plugin}"
    if [[ -d "$dest" ]]; then
      ok "${plugin} already present"
    else
      git_clone_pinned "$repo" "$sha" "$dest" \
        && ok "${plugin} (pinned)" || warn "$plugin clone failed"
    fi
  done
}

install_starship() {
  if command -v starship >/dev/null 2>&1 \
     || [[ -x "${HOME}/.local/bin/starship" ]]; then
    ok "starship already installed"
    return 0
  fi

  # PREFERRED PATH: install via apt.  Debian 13 (trixie) ships starship
  # in main — using it removes the manual SHA-256 dance, places the
  # binary under apt's upgrade path, and avoids a privileged write into
  # /usr/local/bin/.  We check apt-cache first to avoid the noisy
  # `Unable to locate package` failure on Debian 12 (bookworm), which
  # does not ship starship in main.
  if (( ! NO_SUDO )) && apt-cache show starship >/dev/null 2>&1; then
    log "Installing starship from apt …"
    if sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
         --no-install-recommends starship \
         >"${LOG_DIR}/apt_starship.log" 2>&1; then
      ok "starship installed via apt"
      return 0
    else
      tail -10 "${LOG_DIR}/apt_starship.log" || true
      warn "apt install starship failed — falling back to tarball"
    fi
  else
    log "starship not in apt (likely pre-trixie) — using tarball fallback"
  fi

  # FALLBACK PATH (Debian 12 / older / apt failure): download the locally
  # version- and SHA-256-pinned tarball (matching scripts/lib/install-common.sh)
  # over HTTPS TLS 1.2+ and extract safely via Python tarfile(filter="data").
  log "Installing starship from pinned GitHub release (verified SHA-256) …"
  mkdir -p "${HOME}/.local/bin"
  local arch st_ver="v1.28.0" st_sha256="354eb37cf2e7ccbaead900d07e7b2f20e3e981ad0b2e6ea1390572fc5cb1d136"
  local tarball url tmp
  arch="$(uname -m)"
  if [[ "$arch" != "x86_64" ]]; then
    warn "starship: pinned fallback tarball only covers x86_64 (got '$arch') — install via apt or verify manually"
    return 1
  fi
  tarball="starship-x86_64-unknown-linux-gnu.tar.gz"
  url="https://github.com/starship/starship/releases/download/${st_ver}/${tarball}"
  tmp="$(mktemp -d)" || { warn "starship: mktemp -d failed"; return 1; }
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'; trap - RETURN" RETURN
  if ! curl --proto '=https' --tlsv1.2 -fsSL "$url" -o "$tmp/starship.tar.gz"; then
    warn "starship: download failed"
    return 1
  fi
  if ! printf '%s  %s\n' "$st_sha256" "$tmp/starship.tar.gz" | sha256sum -c - >/dev/null 2>&1; then
    warn "starship: SHA-256 mismatch against pinned ${st_ver} — refusing to install"
    return 1
  fi
  /usr/bin/python3 -I - "$tmp/starship.tar.gz" "$tmp" <<'PYEOF'
import os, sys, tarfile
dst_dir = os.path.realpath(sys.argv[2])
with tarfile.open(sys.argv[1], "r:gz") as tf:
    member = tf.getmember("starship")
    if not member.isfile() or member.issym() or member.islnk():
        raise SystemExit("starship archive member is not a regular file")
    tf.extract(member, dst_dir, filter="data")
PYEOF
  install -m 0755 "$tmp/starship" "${HOME}/.local/bin/starship"
  ok "starship → ~/.local/bin/starship (${st_ver}, pinned SHA-256 verified)"
}

install_tpm() {
  # SECURITY: clone tpm and all 5 configured tmux plugins at pinned 40-hex
  # commit SHAs directly instead of executing remote `tpm/bin/install_plugins`.
  local pdir="${HOME}/.tmux/plugins"
  mkdir -p "$pdir"
  local spec name url sha dest
  for spec in \
    "tpm|https://github.com/tmux-plugins/tpm.git|${_PIN_TPM_SHA}" \
    "tmux-sensible|https://github.com/tmux-plugins/tmux-sensible.git|${_PIN_TMUX_SENSIBLE_SHA}" \
    "tmux-yank|https://github.com/tmux-plugins/tmux-yank.git|${_PIN_TMUX_YANK_SHA}" \
    "tmux-resurrect|https://github.com/tmux-plugins/tmux-resurrect.git|${_PIN_TMUX_RESURRECT_SHA}" \
    "tmux-continuum|https://github.com/tmux-plugins/tmux-continuum.git|${_PIN_TMUX_CONTINUUM_SHA}" \
    "tmux-fzf|https://github.com/sainnhe/tmux-fzf.git|${_PIN_TMUX_FZF_SHA}"; do
    IFS='|' read -r name url sha <<< "$spec"
    dest="${pdir}/${name}"
    if [[ -d "$dest" ]]; then
      ok "tmux plugin ${name} already present"
    else
      git_clone_pinned "$url" "$sha" "$dest" \
        && ok "tmux plugin ${name} cloned (pinned)" \
        || warn "tmux plugin ${name} clone failed"
    fi
  done
}

symlink_debian_aliases() {
  # Debian renames fd→fdfind and bat→batcat; restore canonical names locally.
  mkdir -p "${HOME}/.local/bin"
  if command -v fdfind >/dev/null 2>&1 && ! command -v fd >/dev/null 2>&1; then
    ln -sf "$(command -v fdfind)" "${HOME}/.local/bin/fd"
    ok "fd → fdfind"
  fi
  if command -v batcat >/dev/null 2>&1 && ! command -v bat >/dev/null 2>&1; then
    ln -sf "$(command -v batcat)" "${HOME}/.local/bin/bat"
    ok "bat → batcat"
  fi
}

set_default_shell() {
  local zsh_path current
  zsh_path="$(command -v zsh 2>/dev/null || true)"
  current="$(getent passwd "$USER" | cut -d: -f7)"
  if [[ "$current" == *zsh* ]]; then
    ok "default shell already zsh ($current)"
    return 0
  fi
  if [[ -z "$zsh_path" || "${zsh_path:0:1}" != "/" ]]; then
    warn "zsh not found in PATH — install base packages first"
    return 1
  fi
  sudo usermod -s "$zsh_path" "$USER" \
    && ok "default shell → $zsh_path" \
    || warn "usermod -s failed"
}

nvim_plugin_sync() {
  if ! command -v nvim >/dev/null 2>&1; then
    warn "nvim not installed — skipping plugin sync"
    return 0
  fi
  log "Pre-installing neovim plugins + treesitter parsers (headless) …"
  # TSUpdateSync blocks until parsers compile; without it, auto_install
  # fires async and parsers may not be ready when headless nvim exits.
  nvim --headless '+Lazy! sync' '+TSUpdateSync' +qa \
    >"${LOG_DIR}/nvim_lazy.log" 2>&1 || true
  local n_plug n_pars
  n_plug="$(ls "${HOME}/.local/share/nvim/lazy/" 2>/dev/null | wc -l)"
  n_pars="$(ls "${HOME}/.local/share/nvim/lazy/nvim-treesitter/parser/" 2>/dev/null | wc -l)"
  if [[ "$n_plug" -gt 0 ]]; then
    ok "${n_plug} neovim plugin(s), ${n_pars} treesitter parser(s)"
  else
    warn "neovim plugin sync produced no plugins (see ${LOG_DIR}/nvim_lazy.log)"
  fi
}

install_nix() {
  # Install the Nix package manager (daemon mode) on top of Debian and
  # wire up direnv + nix-direnv for per-project flake-based dev shells.
  #
  # Coexists with apt — apt remains the system package manager.  The
  # only "everyday" Nix command becomes `nix develop` (auto-activated
  # by direnv when you cd into a project with a `flake.nix`).  See
  # `templates/` for starter flakes and `readme/nix.md` for the model.
  #
  # Skip this step entirely with `./local_setup.sh setup --no-nix`.
  if [[ "${WANT_NIX:-1}" != 1 ]]; then
    log "Skipping Nix install (--no-nix)"
    return 0
  fi

  # ── Detect a prior Nix install BEFORE deciding to run the installer.
  #
  # The previous version of this function only checked `command -v nix`.
  # That misses a common case: Nix IS installed (full multi-user
  # install — /nix/store, daemon unit, /etc/profile.d/nix.sh all
  # present), but the in-flight `bash` running this script hasn't
  # sourced /etc/profile.d/nix.sh yet, so `command -v nix` returns
  # false.  Re-running the installer in that state hits the
  # "backup-file-already-exists" guard and aborts the whole stage.
  #
  # We treat ANY of these as "Nix is here, don't curl|sh":
  #   • `command -v nix`                                    (on PATH)
  #   • /nix/var/nix/profiles/default/bin/nix              (canonical)
  #   • /nix/store dir exists                              (store)
  #   • /etc/profile.d/nix.sh exists                       (sourcing hook)
  #   • the `nixbld` group exists                          (multi-user)
  # If any are present, we source the profile script and skip ahead to
  # configuring flakes + nix-direnv (idempotent re-runs of the rest).
  local nix_present=0
  if command -v nix >/dev/null 2>&1 \
     || [[ -x /nix/var/nix/profiles/default/bin/nix ]] \
     || [[ -d /nix/store ]] \
     || [[ -f /etc/profile.d/nix.sh ]] \
     || getent group nixbld >/dev/null 2>&1; then
    nix_present=1
  fi

  if (( nix_present )); then
    # Pull the daemon profile into THIS shell so subsequent `nix
    # profile install` calls below work without forcing a logout.
    if ! command -v nix >/dev/null 2>&1 && [[ -f /etc/profile.d/nix.sh ]]; then
      # shellcheck disable=SC1091
      . /etc/profile.d/nix.sh
    fi
    if command -v nix >/dev/null 2>&1; then
      ok "Nix already installed ($(nix --version 2>/dev/null | head -1)) — skipping installer"
    else
      # Half-installed state: store/group exist but no runnable `nix`.
      # We refuse to run the installer here because it would collide
      # with the leftover backup files (see step 1 of readme/nix.md
      # uninstall).  The user has to either fully uninstall first or
      # fix their PATH.  We DO continue — the rest of the function
      # (flakes config, direnv hook) is harmless without nix on PATH.
      warn "Nix state on disk but \`nix\` not on PATH — partial install."
      warn "  /nix/store : $([[ -d /nix/store ]]                    && echo yes || echo no)"
      warn "  profile.d  : $([[ -f /etc/profile.d/nix.sh ]]         && echo yes || echo no)"
      warn "  nixbld grp : $(getent group nixbld >/dev/null         && echo yes || echo no)"
      warn "Skipping curl|sh installer (would trip its backup-file guard)."
      warn "Open a new shell to test \`nix --version\`; if missing, see"
      warn "readme/nix.md for full-uninstall instructions and re-run."
    fi
  else
    log "Installing Nix (daemon mode) via Debian-signed nix-setup-systemd package …"
    # SECURITY: install Nix from Debian's GPG-signed apt repository
    # (`nix-setup-systemd` + `nix-bin`) rather than executing `curl | sh`
    # against an unpinned remote shell script.
    if ! sudo DEBIAN_FRONTEND=noninteractive apt-get install -y nix-setup-systemd \
           >"${LOG_DIR}/nix_install.log" 2>&1; then
      tail -30 "${LOG_DIR}/nix_install.log" || true
      warn "Nix apt install (nix-setup-systemd) failed — see ${LOG_DIR}/nix_install.log"
      return 1
    fi
    sudo usermod -aG nix-users "$USER" >/dev/null 2>&1 || true
    ok "Nix daemon installed via Debian-signed nix-setup-systemd"
    if [[ -f /etc/profile.d/nix.sh ]]; then
      # shellcheck disable=SC1091
      . /etc/profile.d/nix.sh
    fi
  fi

  # Per-user nix.conf — enable flakes + the unified `nix` CLI.  Does
  # not need root (system /etc/nix/nix.conf is left untouched).
  install -d -m 0755 "${HOME}/.config/nix"
  if ! grep -q 'experimental-features.*\(nix-command\|flakes\)' \
         "${HOME}/.config/nix/nix.conf" 2>/dev/null; then
    cat >> "${HOME}/.config/nix/nix.conf" <<'EOF'
# Enable flakes + the unified `nix` CLI.  Both required for the
# `nix develop` / `nix shell` / `nix run` workflow.
experimental-features = nix-command flakes
EOF
    ok "flakes enabled in ~/.config/nix/nix.conf"
  fi

  # nix-direnv — fast cached `use flake` integration for direnv.
  # Without it, `direnv reload` re-evaluates the flake from scratch
  # every time you cd in (slow on Python+CUDA flakes).  Idempotent.
  local nd_rc="${HOME}/.nix-profile/share/nix-direnv/direnvrc"
  if [[ ! -f "$nd_rc" ]]; then
    log "Installing nix-direnv via nix profile …"
    if ! command -v nix >/dev/null 2>&1; then
      warn "nix not on PATH — skipping nix-direnv (open a new shell and re-run)"
    elif nix profile install nixpkgs#nix-direnv \
           >"${LOG_DIR}/nix_direnv.log" 2>&1; then
      ok "nix-direnv installed"
    else
      tail -20 "${LOG_DIR}/nix_direnv.log" || true
      warn "nix-direnv install failed — see ${LOG_DIR}/nix_direnv.log"
    fi
  fi

  # direnv glue: tell direnv to source nix-direnv's `use flake` impl.
  install -d -m 0755 "${HOME}/.config/direnv"
  if [[ -f "$nd_rc" ]] \
     && ! grep -qF "$nd_rc" "${HOME}/.config/direnv/direnvrc" 2>/dev/null; then
    echo "source $nd_rc" >> "${HOME}/.config/direnv/direnvrc"
    ok "nix-direnv sourced from ~/.config/direnv/direnvrc"
  fi

  # Helpful hint: where the starter flakes live in this repo.
  if [[ -d "${SCRIPT_DIR}/templates" ]]; then
    log "Starter flakes available at ${SCRIPT_DIR}/templates/"
    log "  cp -r ${SCRIPT_DIR}/templates/python /path/to/your/project/"
    log "  cd /path/to/your/project/ && direnv allow"
  fi
}

terminal_phase() {
  (( ! NO_SUDO )) && ensure_sudo
  log "Setting up terminal tools …"
  if [[ "$DESKTOP" != "headless" ]]; then
    install_nerd_font
  else
    log "Skipping GUI Nerd Font download on headless profile"
  fi
  symlink_debian_aliases
  install_tpm
  install_omz
  install_zsh_plugins
  install_starship
  # OMZ install OVERWRITES ~/.zshrc; restore ours after.
  local zshrc_src="${DOTFILES_DIR}/zsh/.zshrc"
  [[ -f "$zshrc_src" ]] && { cp "$zshrc_src" "${HOME}/.zshrc"; ok ".zshrc redeployed"; }
  # Ensure minimal / terminal-only runs still get the security telemetry
  # engine + `sectop` interactive console + provenance auto-baseliner.
  if [[ ! -f "${HOME}/.config/conky/sectop.py" ]]; then
    deploy_one "conky" ".config/conky"
  fi
  install_sectop_and_autobaseline
  if (( ! NO_SUDO )); then
    set_default_shell
    sudo sensors-detect --auto >"${LOG_DIR}/sensors.log" 2>&1 || true
    ok "sensors-detect done"
  else
    log "Skipping set_default_shell + sensors-detect (--no-sudo)"
  fi
  nvim_plugin_sync
  install_nix
}

# ============================================================
# Validation
# ============================================================
# Common checks — relevant under either desktop.  Terminal stack, CLI
# tooling, VPN, network backbone, hardware diagnostics.
declare -a VAL_CHECKS_COMMON=(
  # (The former "sudo (NOPASSWD)" validate line was removed: on a FRESH
  # box the dotfiles sudoers drop-in is only written in stage 6, so the
  # check always failed on healthy fresh installs and printed a
  # spurious bad line in the final report.  Sudo state is reported by
  # stage 6 itself and the /etc/dotfiles-hardened marker instead.)
  "alacritty|command -v alacritty"
  "wallpaper|test -f ${HOME}/.config/wallpaper/wallpaper.png"
  "tmux|command -v tmux"
  "neovim|command -v nvim"
  "zsh|command -v zsh"
  "fzf|command -v fzf"
  "starship|command -v starship || test -x ${HOME}/.local/bin/starship"
  "oh-my-zsh|test -d ${HOME}/.oh-my-zsh"
  "tpm|test -d ${HOME}/.tmux/plugins/tpm"
  "tmux config|test -f ${HOME}/.config/tmux/tmux.conf"
  "nvim config|test -f ${HOME}/.config/nvim/init.lua"
  "~/.zshrc|test -f ${HOME}/.zshrc"
  "starship config|test -f ${HOME}/.config/starship/starship.toml"
  "default shell zsh|getent passwd $USER | cut -d: -f7 | grep -q zsh"
  "bat|command -v bat || command -v batcat"
  "grc|command -v grc"
  "netstat|command -v netstat"
  "security telemetry|test -f ${HOME}/.config/conky/health.py && test -f ${HOME}/.config/conky/securitypanel_data.py"
  "lm-sensors|command -v sensors"
  "mullvad CLI|command -v mullvad"
  "mullvad daemon|systemctl is-active mullvad-daemon"
  "wg-quick|command -v wg-quick"
  "wg|command -v wg"
  "NetworkManager active|systemctl is-active NetworkManager"
  "nmcli|command -v nmcli"
  # iw / rfkill / powertop / tlp-stat live in /usr/sbin, which is NOT on
  # a non-root user's PATH on Debian (see /etc/profile).  Fall back to a
  # direct test on the absolute path so the validation passes for a
  # regular user without forcing them to source root's profile.
  "iw|command -v iw || test -x /usr/sbin/iw"
  "rfkill|command -v rfkill || test -x /usr/sbin/rfkill"
  "acpi|command -v acpi"
  "powertop|command -v powertop || test -x /usr/sbin/powertop"
  "fwupd|command -v fwupdmgr || test -x /usr/bin/fwupdmgr"
  "direnv|command -v direnv"
  "sectop TUI|test -x ${HOME}/.local/bin/sectop"
  "notes CLI|test -x ${HOME}/.local/bin/notes"
  "auto-baseliner|test -x ${HOME}/.local/share/dotfiles/securitypanel/auto_baseline.py"
)

# Headless / dev-server checks — shell + security telemetry + sectop (no GUI).
declare -a VAL_CHECKS_HEADLESS=(
  "tmux|command -v tmux"
  "neovim|command -v nvim"
  "zsh|command -v zsh"
  "fzf|command -v fzf"
  "starship|command -v starship || test -x ${HOME}/.local/bin/starship"
  "oh-my-zsh|test -d ${HOME}/.oh-my-zsh"
  "tpm|test -d ${HOME}/.tmux/plugins/tpm"
  "tmux config|test -f ${HOME}/.config/tmux/tmux.conf"
  "nvim config|test -f ${HOME}/.config/nvim/init.lua"
  "~/.zshrc|test -f ${HOME}/.zshrc"
  "starship config|test -f ${HOME}/.config/starship/starship.toml"
  "default shell zsh|getent passwd $USER | cut -d: -f7 | grep -q zsh"
  "bat|command -v bat || command -v batcat"
  "grc|command -v grc"
  "ss / iproute2|command -v ss"
  "btop|command -v btop"
  "sectop TUI|test -x ${HOME}/.local/bin/sectop"
  "notes CLI|test -x ${HOME}/.local/bin/notes"
  "auto-baseliner|test -x ${HOME}/.local/share/dotfiles/securitypanel/auto_baseline.py"
  "health telemetry|test -f ${HOME}/.config/conky/health.py"
  "inbound defense|test -f ${HOME}/.config/conky/inbound_data.py"
  "allowlists feed|test -f ${HOME}/.config/conky/allowlists_data.py"
  "wg|command -v wg"
  "direnv|command -v direnv"
)

# i3 path — X11 stack: WM, compositor, bar, launcher, notifications,
# screenshot, DM, lockscreen script, polybar helper scripts.
declare -a VAL_CHECKS_I3=(
  "i3|command -v i3"
  "conky|command -v conky"
  "conky launch.sh|test -x ${HOME}/.config/conky/launch.sh"
  "conky config|test -f ${HOME}/.config/conky/conky.conf"
  "polybar|command -v polybar"
  "picom|command -v picom"
  "rofi|command -v rofi"
  "dunst|command -v dunst"
  "feh|command -v feh"
  "lightdm enabled|systemctl is-enabled lightdm"
  "~/.xsession|test -x ${HOME}/.xsession"
  "~/.config/i3/config|test -f ${HOME}/.config/i3/config"
  "i3 power-policy.sh|test -x ${HOME}/.config/i3/scripts/power-policy.sh"
  "lockscreen script|test -x ${HOME}/.config/lockscreen/lock.sh"
  "rofi config|test -f ${HOME}/.config/rofi/config.rasi"
  "polybar config|test -f ${HOME}/.config/polybar/config.ini"
  "polybar mullvad-status|test -x ${HOME}/.config/polybar/scripts/mullvad-status.sh"
  "polybar wireguard-status|test -x ${HOME}/.config/polybar/scripts/wireguard-status.sh"
  "nm-applet|command -v nm-applet"
  "nm-connection-editor|command -v nm-connection-editor"
)

# Plasma path — KDE Plasma 6 Wayland: WM/compositor (kwin_wayland), DM
# (sddm), native apps, pipewire audio, Wayland clipboard, and deployed
# theme/config files.  Checks that lightdm has been disabled (otherwise
# display-manager.service is ambiguous — both DMs claim the alias).
declare -a VAL_CHECKS_PLASMA=(
  "plasma-desktop|dpkg -l plasma-desktop 2>/dev/null | grep -q '^ii'"
  "kwin_wayland|command -v kwin_wayland"
  "kwin_x11 (VM fallback)|command -v kwin_x11"
  "systemsettings (GUI config)|command -v systemsettings"
  "kscreen (display config — required for monitor setup)|dpkg -l kscreen 2>/dev/null | grep -q '^ii'"
  "powerdevil (power mgmt)|dpkg -l powerdevil 2>/dev/null | grep -q '^ii'"
  "xdg-desktop-portal-kde|dpkg -l xdg-desktop-portal-kde 2>/dev/null | grep -q '^ii'"
  "breeze-gtk-theme|dpkg -l breeze-gtk-theme 2>/dev/null | grep -q '^ii'"
  "sddm enabled|systemctl is-enabled sddm"
  "lightdm not active|! systemctl is-enabled lightdm 2>/dev/null | grep -qx enabled"
  "konsole|command -v konsole"
  "dolphin|command -v dolphin"
  "kde-spectacle|command -v spectacle"
  "kwallet6|dpkg -l kwallet6 2>/dev/null | grep -q '^ii'"
  "polkit-kde-agent-1|dpkg -l polkit-kde-agent-1 2>/dev/null | grep -q '^ii'"
  "pipewire-pulse|command -v pipewire-pulse"
  "wireplumber|command -v wireplumber"
  "wl-clipboard|command -v wl-copy"
  "qt6-wayland|test -f /usr/lib/x86_64-linux-gnu/qt6/plugins/platforms/libqwayland-generic.so || test -f /usr/lib/qt6/plugins/platforms/libqwayland-generic.so"
  "Xwayland|command -v Xwayland"
  "plasma-nm|test -f /usr/lib/x86_64-linux-gnu/qt6/plugins/plasma/applets/plasma_applet_org.kde.plasma.networkmanagement.so || dpkg -l plasma-nm 2>/dev/null | grep -q '^ii'"
  "plasma-pa|dpkg -l plasma-pa 2>/dev/null | grep -q '^ii'"
  "kdeglobals|test -f ${HOME}/.config/kdeglobals"
  "kwinrc|test -f ${HOME}/.config/kwinrc"
  # conky desktop integration must be RETIRED on the plasma path —
  # these verify the removal (absent file / absent pin block), not
  # presence.  A leftover kwinrulesrc with no pin is fine (KWin
  # defaults); a leftover conky.desktop is a real regression.
  "conky autostart retired|! test -e ${HOME}/.config/autostart/conky.desktop"
  "conky pin retired|! grep -q 'conky-desktop-pin' ${HOME}/.config/kwinrulesrc 2>/dev/null"
  "conky package absent|! dpkg -l conky-all conky-std conky 2>/dev/null | grep -q '^ii'"
  "conky process absent|! pgrep -u $USER -x conky"
  "kscreenlockerrc|test -f ${HOME}/.config/kscreenlockerrc"
  "CyberpunkCyan color scheme|test -f ${HOME}/.local/share/color-schemes/CyberpunkCyan.colors"
  "konsole CyberpunkCyan profile|test -f ${HOME}/.local/share/konsole/CyberpunkCyan.profile"
  "apply-theme.sh|test -x ${HOME}/.config/plasma/apply-theme.sh"
  "configure-power.sh|test -x ${HOME}/.config/plasma/configure-power.sh"
  "sync-lockscreen-wallpaper.py|test -x ${HOME}/.config/plasma/sync-lockscreen-wallpaper.py"
  "kscreen-baseline.py|test -x ${HOME}/.config/plasma/kscreen-baseline.py"
  "wallpaper-sync path unit|test -f ${HOME}/.config/systemd/user/dotfiles-wallpaper-sync.path"
  "cyberpunk-theme autostart|test -f ${HOME}/.config/autostart/cyberpunk-theme.desktop"
  "/etc/sddm.conf.d/10-wayland.conf|test -f /etc/sddm.conf.d/10-wayland.conf"
  # securitypanel widget — the plasma-path dashboard (replaces conky).
  # Placement passes if the applet is already in appletsrc OR the
  # first-login helper is armed (fresh install: appletsrc does not
  # exist yet and the helper seeds it at first login).
  "securitypanel plasmoid|test -f ${HOME}/.local/share/plasma/plasmoids/org.dotfiles.securitypanel/metadata.json"
  "securitypanel poller|test -x ${HOME}/.local/share/dotfiles/securitypanel/poller.py"
  "securitypanel unit|test -f ${HOME}/.config/systemd/user/dotfiles-security-panel.service"
  "securitypanel unit enabled|systemctl --user is-enabled dotfiles-security-panel 2>/dev/null | grep -qx enabled || test -L ${HOME}/.config/systemd/user/plasma-workspace.target.wants/dotfiles-security-panel.service || test -L ${HOME}/.config/systemd/user/default.target.wants/dotfiles-security-panel.service"
  "securitypanel placement|grep -q 'plugin=org.dotfiles.securitypanel' ${HOME}/.config/plasma-org.kde.plasma.desktop-appletsrc 2>/dev/null || test -f ${HOME}/.config/autostart/dotfiles-securitypanel-placement.desktop"
  "cybernotes plasmoid|test -f ${HOME}/.local/share/plasma/plasmoids/org.dotfiles.cybernotes/contents/ui/main.qml"
  "plasma-widgets-addons (cybernotes backend)|dpkg -s plasma-widgets-addons >/dev/null 2>&1"
  "cybernotes launcher|test -f ${HOME}/.local/share/applications/cybernotes.desktop"
  "krunner appstream disabled|grep -q 'krunner_appstreamEnabled=false' ${HOME}/.config/krunnerrc"
)

# ============================================================
# harden / unharden — opt-in security tightening
# ============================================================
# `setup` itself uses NOPASSWD ALL and a permissive base config to keep
# the install pipeline frictionless.  After install, the user can opt
# into a tighter security posture by running `./local_setup.sh harden`,
# which:
#
#   1. Replaces /etc/sudoers.d/<user> with a narrow Cmnd_Alias allowing
#      only the dotfiles' actual runtime/maintenance commands without a
#      password — everything else (including `sudo bash`) prompts.
#   2. Installs ufw with a default-deny INPUT policy + allow-rule for
#      already-established connections + an explicit ssh allow for the
#      user's current SSH peer (so the in-progress session survives).
#   3. Installs `unattended-upgrades` and configures it to apply only
#      Debian-Security packages automatically.  Doesn't touch reboot
#      behaviour — that's a per-user tradeoff.
#   4. Installs systemd-resolved + Quad9 over DNS-over-TLS with DNSSEC
#      validation.  Removes the dhcpcd `static domain_name_servers=` line
#      we may have added during DNS-recovery so resolved owns DNS.
#
# `./local_setup.sh unharden` reverses each of these (broad NOPASSWD
# back, ufw disable, unattended-upgrades disabled, dhcpcd DNS restored).
# Both sub-commands are idempotent and safe to re-run.
#
# As of 2026-09-27 `setup` ALSO runs this baseline automatically as its
# final stage — `./local_setup.sh baseline` (security_baseline_phase)
# sweeps an existing system first and applies only the missing pieces,
# with foreign-config guards in the components below (backup before
# replace; ufw rules preserved).  Manual `harden`/`baseline` remain the
# way to re-apply or re-check on an installed system.

# --- 1. Sudoers narrowing -----------------------------------
# Path layout: we keep /etc/sudoers.d/<user> as the canonical sudoers
# file; harden writes the narrow form, unharden writes the broad form.
# The sudoers files are validated with `visudo -cf` BEFORE being
# installed, because a syntactically-broken sudoers file can lock the
# user out of root entirely.
_sudoers_narrow() {
  cat <<EOF
# /etc/sudoers.d/${USER}  —  NARROW ruleset
# Generated by ./local_setup.sh harden on $(date -Iseconds)
#
# Allows the dotfiles' runtime + day-to-day maintenance commands without
# a password.  Anything else still prompts — including \`sudo -i\`,
# \`sudo bash\`, \`sudo su\`, \`sudo nano /etc/...\`, etc.

# SECURITY: Never use trailing \`*\` wildcards in sudoers — sudoers(5) fnmatch
# \`*\` matches whitespace + extra arguments (e.g. systemctl stop wg-quick@a ufw.service).
# Anchored POSIX ERE regexes (\`^...$\`) restrict arguments to a single safe unit name.
Cmnd_Alias DOTFILES_VPN = \\
    /usr/bin/wg show, \\
    /usr/bin/wg ^show [A-Za-z0-9_-]{1,32}$, \\
    /usr/bin/systemctl ^(start|stop|status) wg-quick@[A-Za-z0-9_-]{1,32}(\\.service)?$, \\
    /usr/bin/ls /etc/wireguard, \\
    /usr/bin/ls /etc/wireguard/

# SECURITY: \`apt-get -y install *\` would let the user
# \`sudo apt-get -y install ./malicious.deb\` and gain root via
# postinst — a near-complete sudoers escape.  The hardened set keeps
# only the read-only / cache-cleaning operations.  Re-running setup or
# installing new packages from now on requires \`unharden\` first (or
# \`sudo apt …\` with a real password prompt — which is the point).
Cmnd_Alias DOTFILES_APT = \\
    /usr/bin/apt-get update,           \\
    /usr/bin/apt-get clean,            \\
    /usr/bin/apt-get autoclean

# Network introspection — used by conky's listenports.py and netstat.py.
# \`ss -p\` shows process names for sockets owned by other users only when
# run as root.  Read-only commands; safe to NOPASSWD.
Cmnd_Alias DOTFILES_NET = \\
    /usr/bin/ss -nlp,                  \\
    /usr/bin/ss -nip,                  \\
    /usr/bin/ss -tl -nlp,              \\
    /usr/bin/ss -ul -nlp,              \\
    /usr/bin/ss -ta -nip,              \\
    /usr/bin/ss -ua -nip,              \\
    /usr/bin/ss -wa -nip

# Security event log (Tier 2) — the ONLY privileged write the dotfiles
# need at runtime.  The helper takes NO arguments (the log path is
# hard-coded), reads ONE validated JSON record from stdin, stamps root
# host_ts + monotonic seq + root-secret HMAC chain, enforces a flood rate
# limit, and appends to root-owned, append-only /var/log/dotfiles/security.log.
Cmnd_Alias DOTFILES_SECLOG = \\
    /usr/local/lib/dotfiles/seclog-append

# Critical-file SHA-256, boot/SMART, & inbound defense zero-arg root helpers —
# return ONLY \`<sha256>  <path>\` or sanitized JSON scalars, never raw secrets.
Cmnd_Alias DOTFILES_CRITFILES = \\
    /usr/local/lib/dotfiles/critfile-hashes, \\
    /usr/local/lib/dotfiles/disk-boot-probe, \\
    /usr/local/lib/dotfiles/net-defense-probe

# Read-only audit query — exact fixed arguments only (no trailing \`*\`
# wildcard that would allow passing \`--input <arbitrary-file>\`).
Cmnd_Alias DOTFILES_AUDITQ = \\
    /usr/sbin/ausearch --input-logs -i -k integrity -ts recent, \\
    /usr/sbin/ausearch --input-logs -i -k integrity

Defaults!/usr/bin/ss, /usr/local/lib/dotfiles/critfile-hashes, /usr/local/lib/dotfiles/disk-boot-probe, /usr/local/lib/dotfiles/net-defense-probe !syslog, !pam_session
${USER} ALL=(root) NOPASSWD: DOTFILES_VPN, DOTFILES_APT, DOTFILES_NET, DOTFILES_SECLOG, DOTFILES_CRITFILES, DOTFILES_AUDITQ
EOF
}

_sudoers_broad() {
  cat <<EOF
# /etc/sudoers.d/${USER}  —  BROAD ruleset (default during install)
# Generated by ./local_setup.sh unharden on $(date -Iseconds)
#
# WARNING: this allows any command as root without a password.  Use
# this ONLY while installing or re-provisioning the system.  Run
# \`./local_setup.sh harden\` to tighten as soon as you're done.

${USER} ALL=(ALL) NOPASSWD: ALL
EOF
}

_sudo_install_sudoers_stdin() {
  # Validate and install a sudoers drop-in strictly inside a root-only 0700 /run
  # directory (zero user-writable /tmp TOCTOU window).
  local target="$1"
  sudo bash -c '
set -euo pipefail
target="$1"
d="$(mktemp -d /run/dotfiles-sudoers.XXXXXX)"
trap "rm -rf \"\$d\"" EXIT
chmod 0700 "$d"
cat > "$d/sudoers"
chmod 0440 "$d/sudoers"
/usr/sbin/visudo -c -f "$d/sudoers" >/dev/null
install -m 0440 -o root -g root "$d/sudoers" "$target"
' _ "$target"
}

_install_sudoers_file() {
  local content="$1"
  local target="/etc/sudoers.d/${USER}"
  # Foreign-config guard: if the target already exists and is NOT one of
  # ours (no dotfiles generation marker), preserve it verbatim before replacing.
  if [[ -f "$target" ]] && ! sudo grep -q "Generated by ./local_setup.sh" "$target" 2>/dev/null; then
    sudo install -m 0440 -o root -g root "$target" "${target}.dotfiles-pre-$(date +%Y%m%d-%H%M%S)" \
      && warn "pre-existing ${target} backed up to ${target}.dotfiles-pre-* (restored by \`unharden\`)" \
      || warn "could not back up ${target} — replacing it with the dotfiles ruleset"
  fi
  if ! printf '%s\n' "$content" | _sudo_install_sudoers_stdin "$target"; then
    err "sudoers content failed visudo -c — refusing to install"
    return 1
  fi
}

_sudoers_hardening_defaults() {
  cat <<EOF
# /etc/sudoers.d/dotfiles-hardening-defaults
# Managed by ./local_setup.sh harden — isolate sudo PTY & limit ticket caching
Defaults:${USER} timestamp_timeout=1, tty_tickets, use_pty, passwd_tries=3
EOF
}

harden_sudo() {
  log "Narrowing /etc/sudoers.d/${USER} (NOPASSWD limited to VPN + apt + svc)…"
  if ! _sudoers_hardening_defaults | _sudo_install_sudoers_stdin /etc/sudoers.d/dotfiles-hardening-defaults 2>/dev/null; then
    warn "dotfiles-hardening-defaults failed visudo -c — skipping Defaults drop-in"
  fi
  _install_sudoers_file "$(_sudoers_narrow)" \
    && ok "sudoers narrowed (timestamp_timeout=1, use_pty, tty_tickets; revert with \`./local_setup.sh unharden\`)"
}

unharden_sudo() {
  sudo rm -f /etc/sudoers.d/dotfiles-hardening-defaults 2>/dev/null || true
  # Correct inverse on an existing system: if the baseline/harden guard
  # preserved the user's pre-existing sudoers file, restoring THAT is
  # the right revert — not re-broadening on top of it.
  local target="/etc/sudoers.d/${USER}" backup
  backup="$(ls -1 "${target}".dotfiles-pre-* 2>/dev/null | sort | tail -1 || true)"
  if [[ -n "$backup" ]]; then
    if sudo visudo -c -f "$backup" >/dev/null; then
      sudo install -m 0440 -o root -g root "$backup" "$target"
      sudo rm -f "$backup"
      ok "sudoers restored from pre-baseline backup (${backup##*/})"
      return 0
    fi
    warn "backup ${backup} failed visudo -c — leaving it in place and continuing"
  fi
  log "Restoring broad NOPASSWD sudoers (install-mode)…"
  _install_sudoers_file "$(_sudoers_broad)" \
    && ok "sudoers re-broadened (suitable for setup re-runs)"
}

# --- 1b. security event log (Tier 2) ------------------------
# Promotes the always-on Tier-1 security log (~/.local/state/dotfiles/
# security.log, written directly by conky's health.py) to a Tier-2,
# tamper-RESISTANT log: root-owned + `chattr +a` at
# /var/log/dotfiles/security.log, written only by the root-owned
# seclog-append helper via the DOTFILES_SECLOG NOPASSWD rule (added by
# harden_sudo).  A non-root process — including one as your UID — then
# cannot edit, truncate, or backdate the log.
#
# The helper MUST be installed root-owned and the log MUST be created
# eagerly here: seclog.py only routes to Tier 2 when BOTH the root log
# and the helper exist, so creating the empty +a log is what flips
# health.py over to the privileged writer.
SECLOG_HELPER_SRC="${DOTFILES_DIR}/system/usr/local/lib/dotfiles/seclog-append"
SECLOG_HELPER_DST="/usr/local/lib/dotfiles/seclog-append"
CRITFILES_HELPER_SRC="${DOTFILES_DIR}/system/usr/local/lib/dotfiles/critfile-hashes"
CRITFILES_HELPER_DST="/usr/local/lib/dotfiles/critfile-hashes"
DISKBOOT_HELPER_SRC="${DOTFILES_DIR}/system/usr/local/lib/dotfiles/disk-boot-probe"
DISKBOOT_HELPER_DST="/usr/local/lib/dotfiles/disk-boot-probe"
NETDEF_HELPER_SRC="${DOTFILES_DIR}/system/usr/local/lib/dotfiles/net-defense-probe"
NETDEF_HELPER_DST="/usr/local/lib/dotfiles/net-defense-probe"
POLICY_HELPER_SRC="${SCRIPTS_DIR}/policy-auth.sh"
POLICY_HELPER_DST="/usr/local/lib/dotfiles/policy-auth"
LEDGER_HELPER_SRC="${DOTFILES_DIR}/system/usr/local/lib/dotfiles/allowlist-ledgerctl"
LEDGER_HELPER_DST="/usr/local/lib/dotfiles/allowlist-ledgerctl"
SECLOG_ROTATE_SRC="${DOTFILES_DIR}/system/usr/local/lib/dotfiles/dotfiles-seclog-rotate.c"
SECLOG_ROTATE_DST="/usr/local/lib/dotfiles/dotfiles-seclog-rotate"
SECLOG_ROOT_LOG="/var/log/dotfiles/security.log"

harden_seclog() {
  log "Installing Tier-2 security log + zero-arg telemetry probe helpers…"
  if [[ ! -f "$SECLOG_HELPER_SRC" ]]; then
    warn "seclog-append helper missing from repo ($SECLOG_HELPER_SRC) — skipping Tier 2"
    return 1
  fi
  sudo install -D -m 0755 -o root -g root "$SECLOG_HELPER_SRC" "$SECLOG_HELPER_DST" \
    || { warn "could not install seclog-append helper"; return 1; }
  if [[ -f "$CRITFILES_HELPER_SRC" ]]; then
    sudo install -D -m 0755 -o root -g root "$CRITFILES_HELPER_SRC" "$CRITFILES_HELPER_DST" \
      || warn "could not install critfile-hashes helper"
  fi
  if [[ -f "$DISKBOOT_HELPER_SRC" ]]; then
    sudo install -D -m 0755 -o root -g root "$DISKBOOT_HELPER_SRC" "$DISKBOOT_HELPER_DST" \
      || warn "could not install disk-boot-probe helper"
  fi
  if [[ -f "$NETDEF_HELPER_SRC" ]]; then
    sudo install -D -m 0755 -o root -g root "$NETDEF_HELPER_SRC" "$NETDEF_HELPER_DST" \
      || warn "could not install net-defense-probe helper"
  fi
  if [[ -f "$POLICY_HELPER_SRC" ]]; then
    sudo install -D -m 0755 -o root -g root "$POLICY_HELPER_SRC" "$POLICY_HELPER_DST" \
      || warn "could not install policy-auth helper"
  fi
  if [[ -f "$LEDGER_HELPER_SRC" ]]; then
    sudo install -D -m 0755 -o root -g root "$LEDGER_HELPER_SRC" "$LEDGER_HELPER_DST" \
      || warn "could not install allowlist-ledgerctl helper"
  fi
  # Compile dedicated zero-arg ELF rotation helper (`dotfiles-seclog-rotate`, 0700 root:root +i)
  # inside a root-only 0700 /run directory so net-defense-probe never trusts user-mutable PROCTITLE.
  if [[ -f "$SECLOG_ROTATE_SRC" ]] && command -v gcc >/dev/null 2>&1; then
    if sudo bash -c '
set -euo pipefail
src="$1"; dst="$2"
d="$(mktemp -d /run/dotfiles-cc.XXXXXX)"
trap "rm -rf \"\$d\"" EXIT
chmod 0700 "$d"
cp -- "$src" "$d/rotate.c"
gcc -O2 -Wall -Wextra -Werror -fPIE -pie -Wl,-z,relro,-z,now "$d/rotate.c" -o "$d/rotate"
chattr -i "$dst" 2>/dev/null || true
install -D -m 0700 -o root -g root "$d/rotate" "$dst"
chattr +i "$dst" 2>/dev/null || true
' _ "$SECLOG_ROTATE_SRC" "$SECLOG_ROTATE_DST"; then
      ok "compiled + sealed zero-arg rotation helper → $SECLOG_ROTATE_DST (0700 root:root, +i)"
    else
      warn "could not compile dotfiles-seclog-rotate helper"
    fi
  fi
  # Install root-owned forensics library so `forensic-scan.sh` root blocks NEVER
  # import Python modules from a user-writable or VM-shared repo checkout.
  local _fl_dst="/usr/local/lib/dotfiles/forensics"
  sudo install -d -m 0755 -o root -g root "$_fl_dst"
  local _fl_f
  for _fl_f in proc_forensics.py health.py; do
    if [[ -f "${DOTFILES_DIR}/conky/${_fl_f}" ]]; then
      sudo install -m 0644 -o root -g root "${DOTFILES_DIR}/conky/${_fl_f}" "${_fl_dst}/${_fl_f}" \
        || warn "could not install root forensics lib ${_fl_f}"
    fi
  done
  # Snapshot deployed user-space collector script + user systemd unit hashes into
  # root-owned immutable /etc/dotfiles/collector-hashes.sha256 directly via stdin
  # into a root-only /run staging file (zero /tmp TOCTOU).
  rm -rf "${HOME}/.config/conky/__pycache__" "${HOME}/.local/share/dotfiles/securitypanel/__pycache__" 2>/dev/null || true
  local _ch_data="" _cf _h_ln
  for _cf in "${HOME}/.config/conky/"*.py \
             "${HOME}/.config/conky/clipboard-status.sh" \
             "${HOME}/.local/share/dotfiles/securitypanel/"*.py \
             "${HOME}/.config/systemd/user/dotfiles-security-panel.service" \
             "${HOME}/.config/systemd/user/dotfiles-auto-baseline.service"; do
    if [[ -f "$_cf" && ! -L "$_cf" ]]; then
      _h_ln="$(sha256sum "$_cf" 2>/dev/null || true)"
      [[ -n "$_h_ln" ]] && _ch_data+="${_h_ln}"$'\n'
    fi
  done
  if [[ -n "$_ch_data" ]]; then
    printf '%s' "$_ch_data" | sudo bash -c '
set -euo pipefail
install -d -m 0755 /etc/dotfiles
chattr -i /etc/dotfiles/collector-hashes.sha256 2>/dev/null || true
install -m 0644 -o root -g root /dev/stdin /etc/dotfiles/collector-hashes.sha256
chattr +i /etc/dotfiles/collector-hashes.sha256 2>/dev/null || true
'
  fi
  local log_grp
  log_grp="$(id -gn 2>/dev/null || echo adm)"
  sudo install -d -m 0700 -o root -g root /var/lib/dotfiles/seclog
  # Migrate legacy state/lock files out of /var/log/dotfiles into root-only /var/lib/dotfiles/seclog
  # so normal seclog-append / allowlist-ledgerctl calls never trigger auditd rules on /var/log/dotfiles.
  sudo bash -c '
set -euo pipefail
if [[ -f /var/log/dotfiles/.chain.state && ! -f /var/lib/dotfiles/seclog/chain.state ]]; then
  install -m 0600 -o root -g root /var/log/dotfiles/.chain.state /var/lib/dotfiles/seclog/chain.state
fi
rm -f /var/log/dotfiles/.chain.state /var/log/dotfiles/.chain.state.tmp \
      /var/log/dotfiles/.ratelimit /var/log/dotfiles/.ratelimit.tmp \
      /var/log/dotfiles/.lock /var/log/dotfiles/.ledger.lock 2>/dev/null || true
'
  sudo install -d -m 0750 -o root -g "$log_grp" "$(dirname "$SECLOG_ROOT_LOG")"
  if [[ ! -f "$SECLOG_ROOT_LOG" ]]; then
    sudo install -m 0640 -o root -g "$log_grp" /dev/null "$SECLOG_ROOT_LOG"
  else
    sudo chattr -a "$SECLOG_ROOT_LOG" 2>/dev/null || true
    sudo chown "root:${log_grp}" "$SECLOG_ROOT_LOG" 2>/dev/null || true
    sudo chmod 0640 "$SECLOG_ROOT_LOG" 2>/dev/null || true
  fi
  if ! sudo chattr +a "$SECLOG_ROOT_LOG" 2>/dev/null; then
    warn "chattr +a failed on $SECLOG_ROOT_LOG (fs may not support it; root ownership still applies)"
  fi
  ok "Tier-2 security log armed → $SECLOG_ROOT_LOG (0640 root:${log_grp}, +a)"
}

unharden_seclog() {
  log "Reverting Tier-2 security log (helpers removed; log kept as record)…"
  [[ -f "$SECLOG_ROOT_LOG" ]] && sudo chattr -a "$SECLOG_ROOT_LOG" 2>/dev/null || true
  local rot
  for rot in 1 2 3 4 5 6 7 8; do
    [[ -f "${SECLOG_ROOT_LOG}.${rot}" ]] && sudo chattr -a "${SECLOG_ROOT_LOG}.${rot}" 2>/dev/null || true
  done
  sudo chattr -i /etc/dotfiles/collector-hashes.sha256 "$SECLOG_ROTATE_DST" 2>/dev/null || true
  sudo rm -f /etc/dotfiles/collector-hashes.sha256 "$SECLOG_ROTATE_DST" 2>/dev/null || true
  sudo rm -f "$SECLOG_HELPER_DST" "$CRITFILES_HELPER_DST" "$DISKBOOT_HELPER_DST" "$NETDEF_HELPER_DST" "$POLICY_HELPER_DST" "$LEDGER_HELPER_DST"
  sudo rm -rf /usr/local/lib/dotfiles/forensics /var/lib/dotfiles/seclog 2>/dev/null || true
  sudo rmdir --ignore-fail-on-non-empty "$(dirname "$SECLOG_HELPER_DST")" 2>/dev/null || true
  ok "Tier-2 reverted — security log falls back to ~/.local/state/dotfiles/security.log"
}

# --- 2. ufw firewall ----------------------------------------
# Order matters: ALWAYS allow ssh BEFORE enable when SSH is required,
# otherwise we lock our own SSH session out of the box.
# On local plasma/i3 desktops without an active SSH session (and without
# explicit `/etc/dotfiles/allow-inbound-ssh`), keep inbound 22/tcp CLOSED.
_has_sshd_ancestor() {
  /usr/bin/python3 -I - <<'PYEOF'
import os, stat, sys
from pathlib import Path
pid = os.getpid()
seen = set()
while pid > 1 and pid not in seen:
    seen.add(pid)
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
        exe_c = exe[:-10] if exe.endswith(" (deleted)") else exe
        if exe_c in ("/usr/sbin/sshd", "/usr/lib/openssh/sshd-session"):
            st = os.stat(exe_c)
            if st.st_uid == 0 and (st.st_mode & 0o022) == 0:
                sys.exit(0)
        txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
        rp = txt.rfind(")")
        if rp < 0:
            break
        fields = txt[rp + 2:].split()
        pid = int(fields[1]) if len(fields) >= 2 else 0
    except Exception:
        break
sys.exit(1)
PYEOF
}

_want_inbound_ssh() {
  [[ "${DESKTOP:-}" == "headless" ]] && return 0
  [[ -n "${SSH_CONNECTION:-}" ]] && _has_sshd_ancestor && return 0
  [[ -f /etc/dotfiles/allow-inbound-ssh ]] && return 0
  return 1
}

harden_ufw() {
  if ! dpkg -l ufw 2>/dev/null | grep -q '^ii'; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y ufw \
      >"${LOG_DIR}/apt_ufw.log" 2>&1 \
      || { warn "ufw install failed — see ${LOG_DIR}/apt_ufw.log"; return 1; }
  fi
  sudo /usr/sbin/ufw default deny incoming   >/dev/null
  sudo /usr/sbin/ufw default allow outgoing  >/dev/null
  if _want_inbound_ssh; then
    log "Configuring ufw (allow SSH [headless/SSH session/opt-in], deny everything else inbound)…"
    if ! sudo /usr/sbin/ufw status 2>/dev/null | grep -q '^22/tcp'; then
      sudo /usr/sbin/ufw allow ssh             >/dev/null   # <-- BEFORE enable
    fi
    sudo /usr/sbin/ufw --force enable          >/dev/null
    sudo /usr/sbin/ufw logging low             >/dev/null 2>&1 || true
    ok "ufw enabled (SSH allowed, inbound denied, logging low for probe detection)"
  else
    log "Configuring ufw (default-deny ALL inbound; local desktop — SSH closed)…"
    if sudo /usr/sbin/ufw status 2>/dev/null | grep -qE '^(22/tcp|OpenSSH)[[:space:]]+ALLOW'; then
      sudo /usr/sbin/ufw delete allow ssh >/dev/null 2>&1 || true
      sudo /usr/sbin/ufw delete allow 22/tcp >/dev/null 2>&1 || true
    fi
    sudo /usr/sbin/ufw --force enable          >/dev/null
    sudo /usr/sbin/ufw logging low             >/dev/null 2>&1 || true
    ok "ufw enabled (ALL inbound denied incl. SSH; opt-in anytime: \`sudo touch /etc/dotfiles/allow-inbound-ssh && ./local_setup.sh harden\`)"
  fi
}

unharden_ufw() {
  # `command -v ufw` misses `/usr/sbin/ufw` because non-root users on
  # Debian don't have /usr/sbin in PATH by default.  Check by absolute
  # path AND by `dpkg -l` to be safe.
  if dpkg -l ufw 2>/dev/null | grep -q '^ii'; then
    sudo /usr/sbin/ufw --force disable >/dev/null \
      && ok "ufw disabled"
  else
    log "ufw not installed — nothing to do"
  fi
}

# --- 3. Unattended-upgrades ---------------------------------
# Two files live in /etc/apt/apt.conf.d/:
#   • 50unattended-upgrades — WHAT to upgrade (origins, blacklists, mail,
#     reboot policy).  Shipped as config/system/etc/apt/apt.conf.d/...
#     and installed verbatim via `sudo install -m 0644`.
#   • 20auto-upgrades       — WHETHER the periodic timer fires daily.
#     Generated inline here because it's a 3-line file with no per-host
#     variability worth tracking in the repo.
#
# Rollback (after harden):
#   sudo rm /etc/apt/apt.conf.d/20auto-upgrades
#   sudo apt-get install --reinstall unattended-upgrades   # restore distro 50-file
#
# Email notifications: configured only if `mailx` is on the host.  Without
# mailx, MailReport would queue messages into /var/mail/root that never
# get delivered — journal logs (`journalctl -u unattended-upgrades`) are
# the audit trail in that case.
harden_uu() {
  log "Enabling unattended-upgrades for Debian-Security only…"
  if ! dpkg -l unattended-upgrades 2>/dev/null | grep -q '^ii'; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
      unattended-upgrades apt-listchanges >"${LOG_DIR}/apt_uu.log" 2>&1 \
      || { warn "unattended-upgrades install failed"; return 1; }
  fi
  # Drop the security-only origin policy.  The repo file is canonical;
  # use `sudo install` (NOT `cp`) so mode + ownership are predictable.
  local src50="${DOTFILES_DIR}/system/etc/apt/apt.conf.d/50unattended-upgrades"
  local live50="/etc/apt/apt.conf.d/50unattended-upgrades"
  if [[ -f "$src50" ]]; then
    # Foreign-config guard: a hand-customized 50-file (differs from ours,
    # no dotfiles marker) is the user's apt policy — preserve it before
    # replacing.  Backup lands in /var/backups, NOT in apt.conf.d: apt
    # parses every regular file in apt.conf.d, so a duplicate there would
    # silently override ours by alphabetical order.
    if [[ -f "$live50" ]] && ! grep -q "Managed by ./local_setup.sh harden" "$live50" \
         && ! cmp -s "$live50" "$src50"; then
      sudo install -d -m 0755 /var/backups
      sudo install -m 0644 -o root -g root "$live50" \
           "/var/backups/50unattended-upgrades.dotfiles-pre-$(date +%Y%m%d-%H%M%S)" \
        && warn "custom ${live50} backed up to /var/backups/ (restored by \`unharden\`)" \
        || warn "could not back up ${live50} — replacing it with the dotfiles policy"
    fi
    sudo install -D -m 0644 -o root -g root "$src50" "$live50"
    ok "/etc/apt/apt.conf.d/50unattended-upgrades (security-only origins)"
  else
    warn "${src50} missing — keeping distro default 50unattended-upgrades"
  fi
  # Mail-on-change ONLY if mailx is present.  Drop-in is a separate file
  # so it's easy to spot in `ls /etc/apt/apt.conf.d/` and trivially
  # removable by hand.
  if have mailx || have bsd-mailx || have s-nail; then
    sudo install -D -m 0644 /dev/stdin \
         /etc/apt/apt.conf.d/51unattended-upgrades-mail <<EOF
// Generated by ./local_setup.sh harden — root mail is delivered locally
// via mailx.  Edit the address below to forward off-box.
Unattended-Upgrade::Mail "root";
Unattended-Upgrade::MailReport "on-change";
EOF
    ok "/etc/apt/apt.conf.d/51unattended-upgrades-mail (mailx present)"
  else
    sudo rm -f /etc/apt/apt.conf.d/51unattended-upgrades-mail
    log "  (no mailx — mail disabled; use \`journalctl -u unattended-upgrades\`)"
  fi
  # Drive the periodic timer.  Daily apt update + daily upgrade.
  sudo install -D -m 0644 /dev/stdin /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
// Generated by ./local_setup.sh harden.
// Remove this file (or set values to "0") to halt automatic upgrades:
//     sudo rm /etc/apt/apt.conf.d/20auto-upgrades
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
  sudo systemctl enable --now unattended-upgrades.service >/dev/null 2>&1 || true
  ok "unattended-upgrades enabled (security patches will install automatically)"
}

unharden_uu() {
  # Correct inverse on an existing system: if the baseline guard preserved
  # the user's custom 50-file, restore it.  Otherwise our security-only
  # file stays in place — disabling 20auto-upgrades below is what actually
  # halts the upgrades.
  local backup50
  backup50="$(ls -1 /var/backups/50unattended-upgrades.dotfiles-pre-* 2>/dev/null | sort | tail -1 || true)"
  if [[ -n "$backup50" ]]; then
    sudo install -m 0644 -o root -g root "$backup50" /etc/apt/apt.conf.d/50unattended-upgrades
    sudo rm -f "$backup50"
    ok "pre-baseline 50unattended-upgrades restored from /var/backups/"
  fi
  log "Disabling unattended-upgrades…"
  sudo install -D -m 0644 /dev/stdin /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "0";
APT::Periodic::Unattended-Upgrade "0";
EOF
  sudo rm -f /etc/apt/apt.conf.d/51unattended-upgrades-mail
  sudo systemctl disable --now unattended-upgrades.service >/dev/null 2>&1 || true
  ok "unattended-upgrades disabled"
}

# --- 3b. auditd rules ---------------------------------------
# Drop /etc/audit/rules.d/dotfiles.rules from the repo and ask augenrules
# to reload.  On Debian 13, `augenrules --load` is the canonical apply
# step — it concatenates everything under rules.d/ and atomically swaps
# /etc/audit/audit.rules, then nudges auditd.  Falls back to a service
# restart if augenrules is unavailable (very old systems).
#
# Rule contents live in config/system/etc/audit/rules.d/dotfiles.rules.
# To grep for events afterward:
#   sudo ausearch -k identity      # passwd/shadow/group writes
#   sudo ausearch -k sudoers       # sudoers edits
#   sudo ausearch -k modules       # kernel module load/unload
#   sudo ausearch -k mount         # mount/umount syscalls
#   sudo ausearch -k privesc       # sudo/su exec — OPT-IN, see rules file
# Generate /etc/audit/rules.d/dotfiles-integrity.rules from the user's
# monitored-file manifest (~/.config/conky/.integrity-paths), one `-w`
# watch per file.  Kept SEPARATE (paths are user/$HOME-specific, so they
# can't live in the static dotfiles.rules) — removed on unharden.  This is
# what gives `ausearch -k integrity` the comm/pid/uid of whoever touches a
# monitored file, which health.py embeds into the alert.
_install_integrity_audit_rules() {
  local manifest="${HOME}/.config/conky/.integrity-paths"
  local tmp p
  local -a paths=()
  if [[ -f "$manifest" ]]; then
    while IFS= read -r p; do
      [[ "$p" =~ ^[[:space:]]*# ]] && continue   # comment
      [[ -z "${p//[[:space:]]/}" ]] && continue  # blank
      p="${p/#\~/$HOME}"
      # Reject malformed / injected manifest lines (must be absolute under
      # $HOME/, no whitespace, no control chars, no leading `-` audit flags).
      if [[ "$p" != "${HOME}/"* || "$p" == *".."* || "$p" =~ [[:space:][:cntrl:]] ]]; then
        warn "ignoring invalid integrity manifest path: $p"
        continue
      fi
      paths+=("$p")
    done < "$manifest"
  else
    # Manifest not bootstrapped yet (conky hasn't run) — fall back to the
    # documented defaults so the watches still land.
    paths=("${HOME}/.aws/credentials.bak" "${HOME}/.ssh/id_rsa_old" \
           "${HOME}/Documents/passwords.txt")
  fi
  (( ${#paths[@]} )) || return 0
  {
    printf '# dotfiles file-integrity watches — generated by harden %s\n' "$(date -Iseconds)"
    printf '# Query: sudo ausearch -k integrity --start recent\n'
    for p in "${paths[@]}"; do
      printf -- '-w %s -p rwa -k integrity\n' "$p"
    done
    # Credential & SSH persistence tamper watches
    [[ -e "${HOME}/.ssh/authorized_keys" ]] \
      && printf -- '-w %s -p wa -k ssh_persist\n' "${HOME}/.ssh/authorized_keys"
    [[ -d "${HOME}/.gnupg/private-keys-v1.d" ]] \
      && printf -- '-w %s -p wa -k cred_tamper\n' "${HOME}/.gnupg/private-keys-v1.d"
    local _k
    for _k in "${HOME}/.ssh/id_"*; do
      [[ -f "$_k" && ! -L "$_k" ]] || continue
      [[ "$_k" == "${HOME}/.ssh/"* && "$_k" != *".."* && ! "$_k" =~ [[:space:][:cntrl:]] ]] || continue
      case "$_k" in *.pub|*/id_rsa_old) continue ;; esac
      printf -- '-w %s -p wa -k cred_tamper\n' "$_k"
    done
    # User-space security collector tamper watches — watch the actual executable
    # .py/.sh scripts rather than the mutable ~/.config/conky state directory
    # (which holds known-subnets.json, baseline-*.txt, and __pycache__).
    local _cf
    for _cf in "${HOME}/.config/conky/"*.py "${HOME}/.config/conky/"*.sh \
               "${HOME}/.local/share/dotfiles/securitypanel/"*.py \
               "${HOME}/.local/share/dotfiles/"*.sh; do
      [[ -f "$_cf" && ! -L "$_cf" ]] || continue
      [[ "$_cf" == "${HOME}/"* && "$_cf" != *".."* && ! "$_cf" =~ [[:space:][:cntrl:]] ]] || continue
      printf -- '-w %s -p wa -k collector_tamper\n' "$_cf"
    done
  } | sudo install -D -m 0640 -o root -g root /dev/stdin \
        /etc/audit/rules.d/dotfiles-integrity.rules
}

harden_auditd() {
  log "Configuring auditd rules (identity, sudoers, modules, mount, file-integrity)…"
  if ! dpkg -l auditd 2>/dev/null | grep -q '^ii'; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
      auditd audispd-plugins >"${LOG_DIR}/apt_auditd.log" 2>&1 \
      || { warn "auditd install failed — see ${LOG_DIR}/apt_auditd.log"; return 1; }
  fi
  local src="${DOTFILES_DIR}/system/etc/audit/rules.d/dotfiles.rules"
  if [[ ! -f "$src" ]]; then
    warn "${src} missing — refusing to deploy empty audit ruleset"
    return 1
  fi
  # Ensure /var/log/dotfiles exists before augenrules --load so `-F dir=/var/log/dotfiles`
  # rules succeed even on a fresh install before harden_seclog creates security.log.
  local _aud_grp
  _aud_grp="$(id -gn 2>/dev/null || echo adm)"
  sudo install -d -m 0750 -o root -g "$_aud_grp" /var/log/dotfiles
  sudo install -D -m 0640 -o root -g root "$src" \
       /etc/audit/rules.d/dotfiles.rules
  # File-integrity watches — generated from the user's monitored-file
  # manifest so `sudo ausearch -k integrity` attributes any access to a
  # UID/PID/comm.  The health.py polling check is the FAST alert; this is
  # the forensic "who touched it" layer (catches reads even on noatime).
  _install_integrity_audit_rules || warn "(file-integrity audit watches not added)"
  # Apply.  augenrules is preferred; failure isn't fatal because the
  # rules will still load on next auditd start.
  if have augenrules; then
    if ! sudo augenrules --load >"${LOG_DIR}/augenrules.log" 2>&1; then
      warn "augenrules --load reported issues — see ${LOG_DIR}/augenrules.log"
      sudo systemctl restart auditd >/dev/null 2>&1 || true
    fi
  else
    sudo systemctl restart auditd >/dev/null 2>&1 || true
  fi
  sudo systemctl enable auditd >/dev/null 2>&1 || true
  ok "auditd rules loaded (\`sudo auditctl -l\` to inspect, \`ausearch -k <key>\` to query)"
}

unharden_auditd() {
  log "Removing dotfiles auditd rules…"
  # Drop the generated file-integrity watches alongside the main ruleset.
  sudo rm -f /etc/audit/rules.d/dotfiles-integrity.rules 2>/dev/null || true
  if [[ -f /etc/audit/rules.d/dotfiles.rules ]]; then
    sudo rm -f /etc/audit/rules.d/dotfiles.rules
    if have augenrules; then
      sudo augenrules --load >/dev/null 2>&1 || true
    else
      sudo systemctl restart auditd >/dev/null 2>&1 || true
    fi
    ok "auditd dotfiles.rules removed (other rules.d/ files preserved)"
  else
    log "  /etc/audit/rules.d/dotfiles.rules absent — nothing to do"
  fi
}

# --- 4. systemd-resolved + DNS-over-TLS (opportunistic) ------
# Goal: encrypted DNS lookups (TCP/853) when the network supports it,
# graceful fall-back to plain DNS when it doesn't.  The threat model is
# passive on-path observers on untrusted networks (coffee-shop wifi etc).
#
# Why opportunistic, not strict: a strict `DNSOverTLS=yes` policy would
# break name resolution on any network that blocks TCP/853 -- including
# captive-portal pages we need to load to even authenticate.  The cost
# of opportunistic mode is that a hostile network CAN RST-downgrade us
# to plain DNS; check_dot() in conky/health.py surfaces that state.
#
# Why NetworkManager-aware: on Debian, NM owns /etc/resolv.conf by
# default and rewrites it every connection event.  We drop a
# `dns=systemd-resolved` conf.d file telling NM to push DNS into
# resolved via D-Bus instead -- preserves per-link DNS (VPN, corporate)
# while letting our global DoT settings ride on top.
#
# Why hostname-pinned servers (`1.1.1.1#cloudflare-dns.com`): the `#name`
# is the SNI/cert-CN hint resolved uses to verify the TLS connection.
# Without it, opportunistic mode can't validate the cert.
#
# Per-host overlay: if
#   ~/.config/dotfiles-local/etc/systemd/resolved.conf.d/cyberpunk-dot.conf
# exists, that file is deployed instead of the repo template -- useful
# for hosts on a corporate split-horizon DNS or a Pi-hole.
harden_dot() {
  log "Configuring systemd-resolved with opportunistic DoT + DNSSEC …"

  # Step 1: VALIDATE installability BEFORE touching /etc/resolv.conf.
  # If apt fails halfway through, the user keeps working DNS.  Order
  # of operations matters here -- a Ctrl-C between the install and the
  # symlink swap leaves a recoverable state.
  if ! command -v resolvectl >/dev/null 2>&1; then
    log "  systemd-resolved not present — installing …"
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y systemd-resolved \
      >"${LOG_DIR}/apt_resolved.log" 2>&1 \
      || { warn "systemd-resolved install failed — see ${LOG_DIR}/apt_resolved.log"; return 1; }
    ok "  systemd-resolved installed"
  else
    log "  systemd-resolved already present"
  fi

  # Step 2: pick the source file.  Do NOT accept user-writable overrides from
  # ~/.config/dotfiles-local/ for system DNS resolvers (prevents unprivileged
  # DNS hijacking); only honor an explicit root-owned /etc/dotfiles/resolved-dot.conf.
  local repo_src="${DOTFILES_DIR}/system/etc/systemd/resolved.conf.d/cyberpunk-dot.conf"
  local root_override="/etc/dotfiles/resolved-dot.conf"
  local src="$repo_src"
  if [[ -f "$root_override" && ! -L "$root_override" ]] \
     && [[ "$(stat -c '%u' "$root_override" 2>/dev/null || echo 1)" == "0" ]] \
     && (( (8#$(stat -c '%a' "$root_override" 2>/dev/null || echo 777) & 0022) == 0 )); then
    src="$root_override"
    log "  using root-owned DoT override: ${root_override}"
  fi
  if [[ ! -f "$src" ]]; then
    warn "${src} missing — refusing to deploy DoT without a template"
    return 1
  fi

  # Step 3: deploy resolved drop-in.  `install -D` is atomic at the
  # file level (write-temp + rename) so a Ctrl-C mid-write can't leave
  # a half-written conf.
  sudo install -D -m 0644 -o root -g root "$src" \
       /etc/systemd/resolved.conf.d/cyberpunk-dot.conf
  ok "  /etc/systemd/resolved.conf.d/cyberpunk-dot.conf"

  # Step 4: tell NetworkManager to back off /etc/resolv.conf and push
  # DNS into resolved instead.  Without this NM will overwrite our
  # symlink on the next connection event.
  local nm_src="${DOTFILES_DIR}/system/etc/NetworkManager/conf.d/cyberpunk-dns.conf"
  if [[ -f "$nm_src" ]]; then
    sudo install -D -m 0644 -o root -g root "$nm_src" \
         /etc/NetworkManager/conf.d/cyberpunk-dns.conf
    ok "  /etc/NetworkManager/conf.d/cyberpunk-dns.conf (dns=systemd-resolved)"
  else
    warn "${nm_src} missing — NM may overwrite /etc/resolv.conf"
  fi

  # Step 5: enable + start resolved BEFORE swapping resolv.conf, so
  # the stub at 127.0.0.53 is actually listening when we point at it.
  sudo systemctl enable --now systemd-resolved >/dev/null 2>&1 \
    || { warn "failed to start systemd-resolved"; return 1; }
  ok "  systemd-resolved running"

  # Step 6: point /etc/resolv.conf at the resolved stub.  `ln -sf` is
  # atomic on the same filesystem (POSIX-mandated rename semantics) --
  # there's no window where /etc/resolv.conf doesn't exist.
  #
  # Defensive: some hardening guides (Lynis, the resolvconf-immutable
  # recipe in CIS) suggest `chattr +i /etc/resolv.conf`.  If a user did
  # that, `ln -sf` returns EPERM and the symlink never gets created --
  # silently leaving DNS routed to whatever the immutable file says.
  # Drop the immutable bit first; harmless no-op when not set.  Errors
  # swallowed because tmpfs/overlay roots don't support chattr at all.
  if [[ -e /etc/resolv.conf ]] && ! [[ -L /etc/resolv.conf ]]; then
    sudo chattr -i /etc/resolv.conf 2>/dev/null || true
    # Preserve original static/DHCP resolv.conf so unharden on headless servers
    # without NetworkManager can restore DNS losslessly.
    if [[ ! -f /var/backups/resolv.conf.dotfiles-pre ]]; then
      sudo install -d -m 0755 /var/backups
      sudo install -m 0644 -o root -g root /etc/resolv.conf /var/backups/resolv.conf.dotfiles-pre 2>/dev/null || true
    fi
  fi
  sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
  ok "  /etc/resolv.conf → /run/systemd/resolve/stub-resolv.conf"

  # Step 7: reload NM so it picks up the dns=systemd-resolved setting.
  # RELOAD, not restart -- restart drops the current connection mid-run.
  sudo systemctl reload NetworkManager >/dev/null 2>&1 || true

  # Step 8: nudge resolved to re-read the drop-in (it does so on
  # restart anyway, but we want the new conf live NOW for verification).
  sudo systemctl restart systemd-resolved >/dev/null 2>&1 || true

  ok "DNS-over-TLS active (opportunistic).  Verify: \`resolvectl status\`"
  log "  on a network without DoT support this falls back to plain DNS —"
  log "  check the DoT line in conky/health.py to see which mode is live."
}

unharden_dot() {
  log "Reverting systemd-resolved DoT configuration …"

  # Remove our drop-ins first so a service reload doesn't re-apply
  # them.  Both files are owned by us (not the systemd-resolved
  # package), so plain rm is safe.
  if [[ -f /etc/systemd/resolved.conf.d/cyberpunk-dot.conf ]]; then
    sudo rm -f /etc/systemd/resolved.conf.d/cyberpunk-dot.conf
    ok "  removed /etc/systemd/resolved.conf.d/cyberpunk-dot.conf"
  fi
  if [[ -f /etc/NetworkManager/conf.d/cyberpunk-dns.conf ]]; then
    sudo rm -f /etc/NetworkManager/conf.d/cyberpunk-dns.conf
    ok "  removed /etc/NetworkManager/conf.d/cyberpunk-dns.conf"
  fi

  # Drop the resolv.conf symlink BEFORE stopping resolved.  Otherwise
  # everything that calls getaddrinfo() between the disable and the NM
  # reload would silently fail (stub listener gone, no nameserver).
  if [[ -L /etc/resolv.conf ]]; then
    sudo rm -f /etc/resolv.conf
    log "  removed stub symlink at /etc/resolv.conf"
  fi

  # Reload NetworkManager -- now that the dns= override is gone, NM
  # reverts to writing /etc/resolv.conf directly with the DHCP-supplied
  # nameservers from the active connection.  Reload (not restart) keeps
  # the current connection up.
  sudo systemctl reload NetworkManager >/dev/null 2>&1 || true
  # Some NM versions only rewrite resolv.conf on a connection-state
  # change, not on a config reload.  If the file still isn't there,
  # kick the active connection to force a rewrite.
  if [[ ! -e /etc/resolv.conf ]]; then
    local conn=""
    if command -v nmcli >/dev/null 2>&1; then
      conn=$(nmcli -t -f NAME connection show --active 2>/dev/null | head -1 || true)
    fi
    if [[ -n "$conn" ]]; then
      log "  asking NM to refresh /etc/resolv.conf via 'nmcli connection up'"
      sudo nmcli connection up "$conn" >/dev/null 2>&1 || true
    fi
  fi
  # Headless server fallback (no NetworkManager): restore pre-harden resolv.conf
  # or write reliable public resolvers before stopping systemd-resolved.
  if [[ ! -e /etc/resolv.conf ]]; then
    if [[ -f /var/backups/resolv.conf.dotfiles-pre ]]; then
      sudo install -m 0644 -o root -g root /var/backups/resolv.conf.dotfiles-pre /etc/resolv.conf
      sudo rm -f /var/backups/resolv.conf.dotfiles-pre
      ok "  restored pre-harden /etc/resolv.conf from /var/backups/"
    else
      printf 'nameserver 1.1.1.1\nnameserver 9.9.9.9\n' | sudo tee /etc/resolv.conf >/dev/null
      sudo chmod 0644 /etc/resolv.conf
      warn "  wrote fallback /etc/resolv.conf (1.1.1.1 / 9.9.9.9)"
    fi
  fi

  # Disable resolved last.  If anything above failed, the user still
  # has the stub listener as a working DNS source while they debug.
  sudo systemctl disable --now systemd-resolved >/dev/null 2>&1 || true
  ok "DNS-over-TLS reverted (NM now owns /etc/resolv.conf again)"
}

# --- 5. Outbound RFC1918 lateral-pivot guard (nftables) ------
harden_egress() {
  log "Arming outbound RFC1918 lateral-pivot nftables guard…"
  if ! command -v nft >/dev/null 2>&1 && [[ ! -x /usr/sbin/nft ]]; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y nftables \
      >"${LOG_DIR}/apt_nftables.log" 2>&1 \
      || { warn "nftables install failed"; return 1; }
  fi
  if [[ -x "${SCRIPTS_DIR}/egress-lan-ctl.sh" ]]; then
    "${SCRIPTS_DIR}/egress-lan-ctl.sh" --apply
  else
    warn "scripts/egress-lan-ctl.sh missing — skipping egress guard"
    return 1
  fi
}

unharden_egress() {
  if [[ -x "${SCRIPTS_DIR}/egress-lan-ctl.sh" ]]; then
    "${SCRIPTS_DIR}/egress-lan-ctl.sh" --disable --internal-unlocked || true
  fi
}

# --- 6. AppArmor document-viewer confinement ----------------
harden_apparmor() {
  log "Loading AppArmor confinement profiles for high-risk viewers…"
  local aa_src="${DOTFILES_DIR}/system/etc/apparmor.d/dotfiles-sandboxed-viewers"
  local aa_dst="/etc/apparmor.d/dotfiles-sandboxed-viewers"
  if [[ ! -f "$aa_src" ]]; then
    warn "${aa_src} missing — skipping AppArmor viewer policy"
    return 1
  fi
  if [[ ! -x /usr/sbin/apparmor_parser ]]; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y apparmor apparmor-utils \
      >"${LOG_DIR}/apt_apparmor.log" 2>&1 \
      || { warn "apparmor install failed"; return 1; }
  fi
  sudo /usr/sbin/apparmor_parser -Q --skip-cache "$aa_src" >/dev/null 2>&1 \
    || { warn "AppArmor policy failed syntax check — not installing"; return 1; }
  sudo install -D -m 0644 -o root -g root "$aa_src" "$aa_dst"
  sudo /usr/sbin/apparmor_parser -r "$aa_dst" >/dev/null 2>&1 \
    && ok "AppArmor viewer profile loaded (${aa_dst})" \
    || warn "AppArmor profile installed (${aa_dst}); will enforce on next boot"
}

unharden_apparmor() {
  local aa_dst="/etc/apparmor.d/dotfiles-sandboxed-viewers"
  if [[ -f "$aa_dst" ]]; then
    [[ -x /usr/sbin/apparmor_parser ]] && sudo /usr/sbin/apparmor_parser -R "$aa_dst" >/dev/null 2>&1 || true
    sudo rm -f "$aa_dst"
    ok "removed AppArmor viewer profile"
  fi
}

# --- 7. USBGuard kernel USB authorization -------------------
harden_usbguard() {
  log "Configuring USBGuard policy (allow attached peripherals; block BadUSB HID/RNDIS)…"
  if [[ -d /run/live/medium ]]; then
    log "Live ISO session detected — skipping USBGuard activation"
    return 0
  fi
  if [[ -x "${SCRIPTS_DIR}/usbguard-ctl.sh" ]]; then
    "${SCRIPTS_DIR}/usbguard-ctl.sh" enable
  else
    warn "scripts/usbguard-ctl.sh missing — skipping USBGuard"
    return 1
  fi
}

unharden_usbguard() {
  if [[ -x "${SCRIPTS_DIR}/usbguard-ctl.sh" ]]; then
    "${SCRIPTS_DIR}/usbguard-ctl.sh" disable --internal-unlocked || true
  fi
}

# --- 8. Secure Boot MOK signing + Kernel Lockdown -----------
harden_lockdown() {
  log "Checking DKMS MOK signing & kernel lockdown=integrity…"
  if [[ -x "${SCRIPTS_DIR}/secureboot-mok.sh" ]]; then
    "${SCRIPTS_DIR}/secureboot-mok.sh" enable-lockdown
  else
    warn "scripts/secureboot-mok.sh missing — skipping kernel lockdown"
    return 1
  fi
}

unharden_lockdown() {
  if [[ -x "${SCRIPTS_DIR}/secureboot-mok.sh" ]]; then
    "${SCRIPTS_DIR}/secureboot-mok.sh" disable-lockdown --internal-unlocked || true
  fi
}

# --- 9. Hardware-backed PAM U2F / YubiKey sudo (opt-in enrolled) ---
harden_yubikey() {
  if [[ ! -x "${SCRIPTS_DIR}/yubikey-pam.sh" ]]; then
    return 0
  fi
  if [[ -r /etc/dotfiles/u2f_keys ]] && grep -q "^${USER}:" /etc/dotfiles/u2f_keys 2>/dev/null; then
    "${SCRIPTS_DIR}/yubikey-pam.sh" enable --mode=required \
      || warn "PAM U2F sudo skipped (plug in enrolled YubiKey and run \`./local_setup.sh yubikey-enable\`)"
  else
    log "PAM U2F sudo ready (enroll hardware key anytime with \`./local_setup.sh yubikey-enroll\`)"
  fi
}

unharden_yubikey() {
  if [[ -x "${SCRIPTS_DIR}/yubikey-pam.sh" ]]; then
    "${SCRIPTS_DIR}/yubikey-pam.sh" disable --internal-unlocked || true
  fi
}

# --- 9b. Kernel sysctl hardening + QEMU guest-agent RPC lockdown ---
harden_sysctl() {
  log "Applying kernel sysctl hardening (/etc/sysctl.d/90-dotfiles-hardening.conf)…"
  local src="${DOTFILES_DIR}/system/etc/sysctl.d/90-dotfiles-hardening.conf"
  local dst="/etc/sysctl.d/90-dotfiles-hardening.conf"
  if [[ ! -f "$src" ]]; then
    warn "${src} missing — skipping kernel sysctl hardening"
    return 1
  fi
  sudo chattr -i "$dst" 2>/dev/null || true
  sudo install -D -m 0644 -o root -g root "$src" "$dst"
  sudo chattr +i "$dst" 2>/dev/null || true
  sudo /usr/sbin/sysctl --system >/dev/null 2>&1 || true
  # On non-live systems with qemu-guest-agent installed, block dangerous host RPCs
  if [[ ! -d /run/live/medium ]] && dpkg -l qemu-guest-agent 2>/dev/null | grep -q '^ii'; then
    sudo install -d -m 0755 -o root -g root /etc/qemu
    cat <<'EOF' | sudo install -m 0644 -o root -g root /dev/stdin /etc/qemu/qemu-ga.conf
# Managed by dotfiles local_setup.sh harden — disable arbitrary host exec/file RPCs
[general]
block-rpcs = guest-exec,guest-exec-status,guest-file-open,guest-file-read,guest-file-write,guest-file-seek,guest-file-flush,guest-file-close,guest-set-user-password
EOF
    sudo systemctl try-restart qemu-guest-agent.service >/dev/null 2>&1 || true
  fi
  ok "kernel sysctl hardening active (${dst})"
}

unharden_sysctl() {
  local dst="/etc/sysctl.d/90-dotfiles-hardening.conf"
  if [[ -f "$dst" ]]; then
    sudo chattr -i "$dst" 2>/dev/null || true
    sudo rm -f "$dst"
    sudo /usr/sbin/sysctl --system >/dev/null 2>&1 || true
    ok "removed ${dst}"
  fi
}

# --- harden orchestrator ------------------------------------
# World-readable marker recording that the system is in HARDENED mode.
# The narrow sudoers file is root-only (0440), so an unprivileged shell
# (zsh login banner, conky health.py, `status`) can't read it to infer
# mode.  This marker is the user-readable source of truth: written by
# harden_phase, removed by unharden_phase.  Format is simple key=value
# lines so both shell and python can parse it trivially.
HARDENED_MARKER="/etc/dotfiles-hardened"

_is_lockdown_enforced() {
  grep -qE '\[(integrity|confidentiality)\]' /sys/kernel/security/lockdown 2>/dev/null
}

_write_hardened_marker() {
  local measures="$1"
  {
    printf 'hardened_at=%s\n' "$(date -Iseconds)"
    printf 'hardened_by=%s\n' "${USER}"
    printf 'measures=%s\n' "$measures"
  } | sudo install -m 0644 -o root -g root /dev/stdin "$HARDENED_MARKER"
}

_reconcile_policy_seal_if_needed() {
  local pre_has_key="${1:-}"
  if [[ "$pre_has_key" == "0" ]]; then
    return 0
  elif [[ "$pre_has_key" != "1" ]]; then
    if ! sudo test -f /etc/dotfiles/policy.key.enc 2>/dev/null; then
      return 0
    fi
  fi
  [[ -x "${SCRIPTS_DIR}/policy-auth.sh" ]] || return 0
  if "${SCRIPTS_DIR}/policy-auth.sh" verify-seal >/dev/null 2>&1; then
    ok "Ed25519 Policy Seal intact"
    return 0
  fi
  if ( exec </dev/tty ) 2>/dev/null; then
    log "Policy file updated by hardening — re-signing Ed25519 Policy Seal …"
    "${SCRIPTS_DIR}/policy-auth.sh" reseal \
      || warn "Policy Seal refresh skipped — run \`./scripts/policy-auth.sh reseal\`"
  else
    warn "Policy Seal key enrolled and policy files changed — run \`./scripts/policy-auth.sh reseal\` interactively"
  fi
}

_refresh_post_harden_baselines() {
  [[ "$HOME" != "/etc/skel" ]] || return 0
  if [[ -x "${SCRIPT_DIR}/scripts/audit.sh" ]]; then
    "${SCRIPT_DIR}/scripts/audit.sh" --refresh-baseline all >/dev/null 2>&1 \
      && ok "refreshed Golden Anchors + baselines (ports, modules, critfiles, suid, usb, user-persist, boot)" \
      || true
  fi
  local seclog_py="${HOME}/.config/conky/seclog.py"
  if [[ -f "$seclog_py" ]]; then
    /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc "$seclog_py" --clear critfile >/dev/null 2>&1 || true
    /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc "$seclog_py" --clear modules  >/dev/null 2>&1 || true
    /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc "$seclog_py" --clear runtime_integrity >/dev/null 2>&1 || true
  fi
  local sp_dir="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/dotfiles/securitypanel"
  rm -f "${sp_dir}/net-defense-probe.json" "${sp_dir}/alert_state.json" 2>/dev/null || true
}

harden_phase() {
  ensure_sudo
  log "Running security-hardening pass — narrow sudoers, ufw, "
  log "unattended-upgrades, DNS-over-TLS.  Reverse with \`unharden\`."
  local measures=""
  # NOTE: seclog MUST run before sudo — once sudoers is narrowed, the
  # `sudo install/chattr` calls inside harden_seclog are no longer
  # allowlisted and Tier-2 silently never arms.
  harden_uu       && measures+="unattended-upgrades," || warn "(unattended-upgrades step had warnings)"
  harden_auditd   && measures+="auditd,"              || warn "(auditd step had warnings)"
  harden_sysctl   && measures+="sysctl,"              || warn "(sysctl hardening step had warnings)"
  harden_dot      && measures+="dot,"                 || warn "(DNS-over-TLS step had warnings)"
  harden_ufw      && measures+="ufw,"                 || warn "(ufw step had warnings)"
  harden_egress   && measures+="egress-guard,"        || warn "(RFC1918 egress guard step had warnings)"
  harden_apparmor && measures+="apparmor,"            || warn "(AppArmor viewer policy step had warnings)"
  harden_usbguard && measures+="usbguard,"            || warn "(USBGuard step had warnings)"
  harden_lockdown || warn "(kernel lockdown step had warnings)"
  if _is_lockdown_enforced; then
    measures+="lockdown,"
  fi
  harden_yubikey  || true
  harden_seclog   && measures+="seclog-tier2,"        || warn "(security-log Tier-2 step had warnings; Tier-1 user log still active)"
  if [[ -x "$LEDGER_HELPER_DST" ]] && ! sudo test -s /var/log/dotfiles/allowlist-ledger.jsonl 2>/dev/null; then
    sudo "$LEDGER_HELPER_DST" record --authorized --kind=init --actor="${USER}" >/dev/null 2>&1 || true
  fi
  # Probe policy.key.enc and write /etc/dotfiles-hardened BEFORE harden_sudo
  # narrows sudoers (otherwise `sudo install` / `sudo test` prompt unexpectedly
  # in --bypass mode; roll back the marker if harden_sudo fails).
  local _has_policy_key=0
  sudo test -f /etc/dotfiles/policy.key.enc 2>/dev/null && _has_policy_key=1
  local _optimistic_measures="${measures}narrow-sudo"
  _write_hardened_marker "${_optimistic_measures%,}" \
    || warn "(could not write ${HARDENED_MARKER}; status indicators may show install mode)"
  if ! harden_sudo; then
    sudo rm -f "$HARDENED_MARKER" 2>/dev/null || true
    die "(sudoers step failed — refusing to leave system half-hardened)"
  fi
  measures+="narrow-sudo,"
  _reconcile_policy_seal_if_needed "$_has_policy_key"
  _refresh_post_harden_baselines
  echo
  ok "Hardening complete."
  echo
  log "  what changed (old → new):"
  log "    sudo      broad NOPASSWD ALL  →  narrow DOTFILES_* allowlist"
  log "    firewall  none                →  ufw default-deny incoming"
  log "    DNS       NM plain resolvers  →  systemd-resolved opportunistic DoT"
  log "    updates   manual only         →  unattended security upgrades"
  log "    audit     none                →  auditd identity/sudoers/modules/mount"
  log "    seclog    user, tamper-evident→  root, append-only (tamper-resistant)"
  echo
  log "  from now on \`sudo <anything-not-allowlisted>\` will PROMPT for a password — that's the point."
  log "  verify:  sudo -l · sudo ufw status · resolvectl status · sudo auditctl -l"
  log "  status:  ./local_setup.sh status        revert: ./local_setup.sh unharden"
}

unharden_phase() {
  if [[ "${UNHARDEN_UNLOCKED:-0}" != "1" && -x "${SCRIPTS_DIR}/policy-auth.sh" ]]; then
    exec "${SCRIPTS_DIR}/policy-auth.sh" gate "unharden" -- "$0" unharden --internal-unlocked
  fi
  if [[ -x "${SCRIPTS_DIR}/policy-auth.sh" ]]; then
    "${SCRIPTS_DIR}/policy-auth.sh" verify-gate-token "unharden" "${DOTFILES_GATE_TOKEN:-}" \
      || die "REFUSED: unharden requires a valid policy-auth.sh gate token."
  fi
  ensure_sudo
  warn "SECURITY: unharden re-enables broad NOPASSWD ALL (every command, not just VPN/apt),"
  warn "          disables ufw, auto-upgrades, auditd rules, and DoT.  Use only for re-provisioning."
  log "Reverting hardening — broad sudoers, ufw off, "
  log "auto-upgrades off, DNS back to NM-managed plain resolvers."
  [[ -x "${SCRIPTS_DIR}/policy-auth.sh" ]] && "${SCRIPTS_DIR}/policy-auth.sh" unlock-files --internal-unlocked || true
  unharden_sudo
  unharden_yubikey
  unharden_seclog
  unharden_egress
  unharden_apparmor
  unharden_usbguard
  unharden_lockdown
  unharden_sysctl
  unharden_ufw
  unharden_uu
  unharden_auditd
  unharden_dot
  sudo rm -f "$HARDENED_MARKER" 2>/dev/null
  echo
  ok "Hardening reverted (suitable for re-running setup)."
  warn "Remember to re-run \`./local_setup.sh harden\` once setup is complete."
}

# --- install-time security baseline (sweep + guarded harden) ----
#
# Runs as the LAST stage of `setup` (also standalone: `./local_setup.sh
# baseline`) so that installing on a system which may already have
# security features in place never requires a separate `harden` run:
#
#   1. SWEEP  — read-only inventory of the six baseline components.
#               Each probe reports one state word:
#                 absent   nothing there
#                 foreign  user-managed config present (no dotfiles
#                          generation marker) — will be BACKED UP, not
#                          clobbered, by the component's guard
#                 partial  some pieces present, baseline not complete
#                 full     baseline in place (narrow = in place for sudo)
#   2. APPLY  — run the harden_* components for every non-full state.
#               The guards live in the components themselves (foreign
#               file backups, ufw rule preservation) so a manual
#               `harden` is equally safe on an existing system.
#   3. MARKER — write /etc/dotfiles-hardened from the FINAL in-place
#               state.  This is the only thing the security panel's
#               top HEALTH section renders (live, every 5 s poll —
#               health.py reads the marker in a fresh subprocess each
#               tick); the sections below it are pure per-tick
#               telemetry and are unaffected by the baseline.
#
# Fully in place → no-op (marker untouched, or rewritten if it was
# removed by hand while everything else is intact).

# Probes are three-valued:
#   narrow/full   baseline in place
#   absent|broad|foreign|installed-off|partial
#                 definitive NOT in place (apply)
#   unknown       can't tell without root, and root refused (e.g. the
#                 system is ALREADY narrowed, so `sudo test`/`sudo ufw`
#                 aren't allowlisted).  The phase then trusts the
#                 user-readable marker: unknown + marker lists the
#                 measure → treated as in place.
# --- Legacy security / installation risk remediation ----------------
# Cleans up known leftovers from older Generic-OS / dotfiles installs
# when upgrading an existing system in place (`deploy` or `baseline`).
# Safe & idempotent; root-gated steps run only when sudo is available.
remediate_legacy_risks() {
  # 1. User-owned directory permissions & legacy state migrations (no sudo needed).
  local d
  for d in "${HOME}/.gnupg" "${HOME}/.config/conky" "${HOME}/.cache/plasmashell"; do
    if [[ -d "$d" ]]; then
      chmod 0700 "$d" 2>/dev/null || true
    fi
  done
  rm -rf "${HOME}/.config/conky/__pycache__" "${HOME}/.local/share/dotfiles/securitypanel/__pycache__" 2>/dev/null || true

  # Migrate legacy in-repo config/apps/.locks/*.lock to ~/.local/state/dotfiles/locks/
  local legacy_locks="${SCRIPT_DIR}/config/apps/.locks"
  local state_locks="${XDG_STATE_HOME:-${HOME}/.local/state}/dotfiles/locks"
  if [[ -d "$legacy_locks" && "$HOME" != "/etc/skel" ]]; then
    mkdir -p "$state_locks"
    chmod 0700 "$state_locks" 2>/dev/null || true
    local lf
    for lf in "${legacy_locks}"/*.lock; do
      [[ -f "$lf" && ! -L "$lf" ]] || continue
      if [[ ! -e "${state_locks}/$(basename "$lf")" ]]; then
        install -m 0600 "$lf" "${state_locks}/$(basename "$lf")" 2>/dev/null || true
      fi
      rm -f "$lf" 2>/dev/null || true
    done
    rmdir "$legacy_locks" 2>/dev/null || true
  fi

  # Remove legacy QML_XHR_ALLOW_FILE_READ=1 systemd user drop-in if present
  local legacy_qml_dropin="${HOME}/.config/systemd/user/plasma-plasmashell.service.d/securitypanel.conf"
  if [[ -f "$legacy_qml_dropin" ]]; then
    rm -f "$legacy_qml_dropin" 2>/dev/null || true
    rmdir "${HOME}/.config/systemd/user/plasma-plasmashell.service.d" 2>/dev/null || true
    ok "remediated legacy QML_XHR_ALLOW_FILE_READ drop-in (${legacy_qml_dropin})"
  fi

  # Remove legacy host report dumps sitting inside the Git repo root
  local rep_f
  for rep_f in "${SCRIPT_DIR}/forensic-report.log" "${SCRIPT_DIR}/diagnostic-report.log"; do
    if [[ -f "$rep_f" && -O "$rep_f" && ! -L "$rep_f" ]]; then
      rm -f "$rep_f" 2>/dev/null && ok "removed legacy in-repo report: $(basename "$rep_f")" || true
    fi
  done

  # 2. Root-gated cleanup (best-effort when sudo is available).
  [[ "$HOME" == "/etc/skel" ]] && return 0
  sudo -n true 2>/dev/null || return 0

  # Remove live-ISO artifacts if NOT booted from live media.
  if [[ ! -d /run/live/medium ]]; then
    local f
    for f in /etc/sddm.conf.d/zz-live-autologin.conf \
             /etc/live/config.conf.d/zz-username.conf \
             /etc/dpkg/dpkg.cfg.d/calamares-force-unsafe-io; do
      if sudo test -e "$f" 2>/dev/null; then
        sudo rm -f "$f" && ok "remediated legacy live-ISO file: $f" || true
      fi
    done
  fi

  # Lock initramfs permissions so LUKS/host keys inside initrd aren't 0644.
  local irm_conf="/etc/initramfs-tools/conf.d/initramfs-permissions"
  if [[ -d /etc/initramfs-tools/conf.d ]] \
     && ! sudo grep -qx 'UMASK=0077' "$irm_conf" 2>/dev/null; then
    printf 'UMASK=0077\n' | sudo install -m 0644 -o root -g root /dev/stdin "$irm_conf" \
      && ok "wrote ${irm_conf} (UMASK=0077)" || true
  fi
  if compgen -G '/boot/initrd.img-*' >/dev/null 2>&1; then
    sudo chmod 0600 /boot/initrd.img-* 2>/dev/null || true
  fi

  # Strip stale ISO build user `lbbuild` from /etc/sudoers.d/dotfiles-net
  # strictly inside a root-only 0700 /run directory (zero /tmp TOCTOU).
  if sudo test -f /etc/sudoers.d/dotfiles-net 2>/dev/null \
     && sudo grep -q '^lbbuild[[:space:]]' /etc/sudoers.d/dotfiles-net 2>/dev/null; then
    if sudo bash -c '
set -euo pipefail
d="$(mktemp -d /run/dotfiles-sudoers.XXXXXX)"
trap "rm -rf \"\$d\"" EXIT
chmod 0700 "$d"
grep -v "^lbbuild[[:space:]]" /etc/sudoers.d/dotfiles-net > "$d/net" || true
[[ -s "$d/net" ]] && /usr/sbin/visudo -cf "$d/net" >/dev/null 2>&1
install -m 0440 -o root -g root "$d/net" /etc/sudoers.d/dotfiles-net
'; then
      ok "removed stale lbbuild rule from /etc/sudoers.d/dotfiles-net"
    fi
  fi

  # Fix any root-owned layout files created by older cyberpunk-dock-handler.sh.
  # Use an O_NOFOLLOW fd-based walker (never `sudo chown -R` inside $HOME) and
  # refuse symlinks or multi-hardlinked files to prevent symlink/hardlink attacks.
  if [[ -d "${HOME}/.config/dotfiles/dock-layouts" && ! -L "${HOME}/.config/dotfiles/dock-layouts" ]]; then
    sudo /usr/bin/python3 -I - "${HOME}/.config/dotfiles/dock-layouts" "$(id -u)" "$(id -g)" <<'PYEOF' 2>/dev/null || true
import os, stat, sys

root_path, uid, gid = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
O_NF = getattr(os, "O_NOFOLLOW", 0)
O_DIR = getattr(os, "O_DIRECTORY", 0)

def safe_chown_dir(dir_fd: int) -> None:
    st = os.fstat(dir_fd)
    if not stat.S_ISDIR(st.st_mode):
        return
    if st.st_uid == 0:
        os.fchown(dir_fd, uid, gid)
    for name in os.listdir(dir_fd):
        try:
            cst = os.lstat(name, dir_fd=dir_fd)
        except OSError:
            continue
        if stat.S_ISLNK(cst.st_mode):
            continue
        if stat.S_ISDIR(cst.st_mode):
            try:
                cfd = os.open(name, os.O_RDONLY | O_NF | O_DIR, dir_fd=dir_fd)
            except OSError:
                continue
            try:
                safe_chown_dir(cfd)
            finally:
                os.close(cfd)
        elif stat.S_ISREG(cst.st_mode) and cst.st_nlink == 1 and cst.st_uid == 0:
            try:
                ffd = os.open(name, os.O_RDONLY | O_NF, dir_fd=dir_fd)
            except OSError:
                continue
            try:
                fst = os.fstat(ffd)
                if stat.S_ISREG(fst.st_mode) and fst.st_nlink == 1 and fst.st_uid == 0:
                    os.fchown(ffd, uid, gid)
            finally:
                os.close(ffd)

try:
    rfd = os.open(root_path, os.O_RDONLY | O_NF | O_DIR)
    try:
        safe_chown_dir(rfd)
    finally:
        os.close(rfd)
except OSError:
    pass
PYEOF
  fi
}

_bsl_state_sudo() {
  local f="/etc/sudoers.d/${USER}"
  _check_sudo_content() {
    local reader="$1"
    if $reader grep -q "Generated by ./local_setup.sh harden" "$f" 2>/dev/null; then
      # Flag legacy narrow rulesets (wg-quick wildcard, ausearch *, missing
      # critfile-hashes, disk-boot-probe, or net-defense-probe) as `partial`.
      if $reader grep -qE '/usr/bin/wg-quick (up|down)|ausearch -k integrity \*|\^/usr/bin/wg' "$f" 2>/dev/null \
         || ! $reader grep -q 'DOTFILES_CRITFILES' "$f" 2>/dev/null \
         || ! $reader grep -q 'disk-boot-probe' "$f" 2>/dev/null \
         || ! $reader grep -q 'net-defense-probe' "$f" 2>/dev/null; then
        echo partial
      else
        echo narrow
      fi
    elif $reader grep -q "Generated by ./local_setup.sh unharden" "$f" 2>/dev/null; then
      echo broad
    else
      echo foreign
    fi
  }
  if [[ -r "$f" ]]; then
    _check_sudo_content ""
  elif sudo true 2>/dev/null; then
    if sudo test -f "$f" 2>/dev/null; then
      _check_sudo_content "sudo"
    else
      echo absent
    fi
  else
    echo unknown
  fi
}
_bsl_state_ufw() {
  dpkg -l ufw 2>/dev/null | grep -q '^ii' || { echo absent; return; }
  local st
  if ! st="$(sudo /usr/sbin/ufw status verbose 2>/dev/null)"; then
    echo unknown; return
  fi
  if ! grep -q "Status: active" <<<"$st"; then echo installed-off; return; fi
  grep -q "deny (incoming)" <<<"$st" || { echo partial; return; }
  if _want_inbound_ssh; then
    grep -q '^22/tcp' <<<"$st" || { echo partial; return; }
  fi
  echo full
}
_bsl_state_uu() {
  dpkg -l unattended-upgrades 2>/dev/null | grep -q '^ii' || { echo absent; return; }
  grep -q 'Update-Package-Lists "1"' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null || { echo partial; return; }
  local src50="${DOTFILES_DIR}/system/etc/apt/apt.conf.d/50unattended-upgrades"
  local live50="/etc/apt/apt.conf.d/50unattended-upgrades"
  grep -q "Managed by ./local_setup.sh harden" "$live50" 2>/dev/null || { echo partial; return; }
  if [[ -f "$src50" ]] && ! cmp -s "$src50" "$live50" 2>/dev/null; then
    echo partial; return
  fi
  echo full
}
_bsl_state_auditd() {
  dpkg -l auditd 2>/dev/null | grep -q '^ii' || { echo absent; return; }
  local src="${DOTFILES_DIR}/system/etc/audit/rules.d/dotfiles.rules"
  local live="/etc/audit/rules.d/dotfiles.rules"
  local live_int="/etc/audit/rules.d/dotfiles-integrity.rules"
  if [[ -r "$live" ]]; then
    [[ -f "$src" ]] && ! cmp -s "$src" "$live" 2>/dev/null && { echo partial; return; }
    if [[ ! -r "$live_int" ]] || grep -qF -- "-w ${HOME}/.config/conky -p wa" "$live_int" 2>/dev/null; then
      echo partial; return
    fi
    echo full
  elif sudo test -f "$live" 2>/dev/null; then
    [[ -f "$src" ]] && ! sudo cmp -s "$src" "$live" 2>/dev/null && { echo partial; return; }
    if ! sudo test -f "$live_int" 2>/dev/null \
       || sudo grep -qF -- "-w ${HOME}/.config/conky -p wa" "$live_int" 2>/dev/null; then
      echo partial; return
    fi
    echo full
  elif sudo test -d /etc/audit/rules.d 2>/dev/null; then
    echo partial      # dir exists but rules absent
  else
    echo unknown      # can't even see /etc/audit
  fi
}
_bsl_state_dot() {
  local drop="no" sym="no"
  [[ -f /etc/systemd/resolved.conf.d/cyberpunk-dot.conf ]] && drop="yes"
  readlink /etc/resolv.conf 2>/dev/null | grep -q "stub-resolv.conf" && sym="yes"
  [[ "$drop" == yes && "$sym" == yes ]] && echo full \
    || { [[ "$drop" == no && "$sym" == no ]] && echo absent || echo partial; }
}
_bsl_state_seclog() {
  local h="no" l="no"
  [[ -f "$SECLOG_HELPER_DST" ]] && h="yes"
  [[ -f "$SECLOG_ROOT_LOG" ]]   && l="yes"
  if [[ "$h" == no && "$l" == no ]]; then
    echo absent; return
  fi
  if [[ "$h" != yes || "$l" != yes ]]; then
    echo partial; return
  fi
  # Upgrade existing installs missing any zero-arg helper, outdated helpers,
  # or world-readable 0755 /var/log/dotfiles.
  if [[ ! -f "$CRITFILES_HELPER_DST" || ! -f "$DISKBOOT_HELPER_DST" || ! -f "$NETDEF_HELPER_DST" ]]; then
    echo partial; return
  fi
  if [[ -f "$SECLOG_HELPER_SRC" ]] && ! cmp -s "$SECLOG_HELPER_SRC" "$SECLOG_HELPER_DST" 2>/dev/null; then
    echo partial; return
  fi
  if [[ -f "$CRITFILES_HELPER_SRC" ]] && ! cmp -s "$CRITFILES_HELPER_SRC" "$CRITFILES_HELPER_DST" 2>/dev/null; then
    echo partial; return
  fi
  if [[ -f "$DISKBOOT_HELPER_SRC" ]] && ! cmp -s "$DISKBOOT_HELPER_SRC" "$DISKBOOT_HELPER_DST" 2>/dev/null; then
    echo partial; return
  fi
  if [[ -f "$NETDEF_HELPER_SRC" ]] && ! cmp -s "$NETDEF_HELPER_SRC" "$NETDEF_HELPER_DST" 2>/dev/null; then
    echo partial; return
  fi
  if [[ -f "$POLICY_HELPER_SRC" ]] && { [[ ! -f "$POLICY_HELPER_DST" ]] || ! cmp -s "$POLICY_HELPER_SRC" "$POLICY_HELPER_DST" 2>/dev/null; }; then
    echo partial; return
  fi
  if [[ -f "$LEDGER_HELPER_SRC" ]] && { [[ ! -f "$LEDGER_HELPER_DST" ]] || ! cmp -s "$LEDGER_HELPER_SRC" "$LEDGER_HELPER_DST" 2>/dev/null; }; then
    echo partial; return
  fi
  if [[ ! -f /etc/dotfiles/collector-hashes.sha256 ]] \
     || ! sha256sum -c --status /etc/dotfiles/collector-hashes.sha256 >/dev/null 2>&1; then
    echo partial; return
  fi
  if [[ ! -f /usr/local/lib/dotfiles/forensics/proc_forensics.py || ! -f /usr/local/lib/dotfiles/forensics/health.py ]]; then
    echo partial; return
  fi
  local dmode
  dmode="$(stat -c '%a' "$(dirname "$SECLOG_ROOT_LOG")" 2>/dev/null || echo 750)"
  [[ "$dmode" == "755" ]] && { echo partial; return; }
  echo full
}
_bsl_state_egress() {
  if [[ ! -f /etc/dotfiles/egress-guard.status || ! -f /etc/nftables.d/dotfiles-egress.nft ]]; then
    echo absent
    return
  fi
  if [[ -x "${SCRIPTS_DIR}/egress-lan-ctl.sh" ]]; then
    local gen_tmp
    gen_tmp="$(mktemp)"
    if "${SCRIPTS_DIR}/egress-lan-ctl.sh" --generate > "$gen_tmp" 2>/dev/null \
       && ! cmp -s "$gen_tmp" /etc/nftables.d/dotfiles-egress.nft 2>/dev/null; then
      rm -f "$gen_tmp"
      echo partial
      return
    fi
    rm -f "$gen_tmp"
  fi
  # Verify live kernel table exists and carries every entry from trusted-lan.conf
  local nft_bin
  nft_bin="$(command -v nft 2>/dev/null || echo /usr/sbin/nft)"
  if [[ -x "$nft_bin" ]]; then
    local live_tbl=""
    if live_tbl="$(sudo "$nft_bin" list table inet dotfiles_egress 2>/dev/null)"; then
      if [[ -r /etc/dotfiles/trusted-lan.conf ]]; then
        local ln
        while IFS= read -r ln; do
          ln="${ln%%#*}"; ln="${ln//[[:space:]]/}"
          [[ -z "$ln" ]] && continue
          if ! grep -qF "$ln" <<<"$live_tbl"; then
            echo partial
            return
          fi
        done < /etc/dotfiles/trusted-lan.conf
      fi
    else
      echo partial
      return
    fi
  fi
  echo full
}
_bsl_state_apparmor() {
  [[ -f /etc/apparmor.d/dotfiles-sandboxed-viewers ]] || { echo absent; return; }
  if [[ -r /sys/kernel/security/apparmor/profiles ]]; then
    grep -qE '^dotfiles_.*\(enforce\)$' /sys/kernel/security/apparmor/profiles 2>/dev/null \
      && echo full || echo partial
    return
  fi
  if sudo test -r /sys/kernel/security/apparmor/profiles 2>/dev/null; then
    sudo grep -qE '^dotfiles_.*\(enforce\)$' /sys/kernel/security/apparmor/profiles 2>/dev/null \
      && echo full || echo partial
    return
  fi
  echo full
}
_bsl_state_sysctl() {
  local src="${DOTFILES_DIR}/system/etc/sysctl.d/90-dotfiles-hardening.conf"
  local dst="/etc/sysctl.d/90-dotfiles-hardening.conf"
  [[ -f "$dst" ]] || { echo absent; return; }
  [[ -f "$src" ]] && ! cmp -s "$src" "$dst" 2>/dev/null && { echo partial; return; }
  echo full
}
_bsl_state_usbguard() {
  systemctl is-active --quiet usbguard.service 2>/dev/null && echo full || echo absent
}
_bsl_state_lockdown() {
  if _is_lockdown_enforced || [[ -f /etc/default/grub.d/90-dotfiles-lockdown.cfg ]]; then
    echo full
  elif [[ -f /etc/dotfiles/lockdown-staged ]]; then
    echo staged
  else
    echo absent
  fi
}

security_baseline_phase() {
  ensure_sudo
  remediate_legacy_risks || true
  echo
  log "Sweeping existing security features (read-only)…"
  local s_sudo s_ufw s_uu s_audit s_sysctl s_dot s_sec s_egress s_aa s_usb s_lock
  s_sudo="$(_bsl_state_sudo)"
  s_ufw="$(_bsl_state_ufw)"
  s_uu="$(_bsl_state_uu)"
  s_audit="$(_bsl_state_auditd)"
  s_sysctl="$(_bsl_state_sysctl)"
  s_dot="$(_bsl_state_dot)"
  s_sec="$(_bsl_state_seclog)"
  s_egress="$(_bsl_state_egress)"
  s_aa="$(_bsl_state_apparmor)"
  s_usb="$(_bsl_state_usbguard)"
  s_lock="$(_bsl_state_lockdown)"

  # Marker measures (user-readable) — the fallback for 'unknown' probes
  # on an already-narrowed system where root queries are refused.
  local old_measures=""
  [[ -f "$HARDENED_MARKER" ]] \
    && old_measures="$(grep '^measures=' "$HARDENED_MARKER" 2>/dev/null | cut -d= -f2-)"
  _has() { [[ ",$old_measures," == *",$1,"* ]]; }

  # Needs-apply decision: definitive non-in-place → apply; unknown →
  # apply only if the marker doesn't vouch for that measure.
  _needs() { # $1=state $2=measure
    [[ "$1" == full || "$1" == narrow || "$1" == staged ]] && return 1
    [[ "$1" == unknown && "$(_has "$2" && echo y)" == y ]] && return 1
    return 0
  }

  echo
  log "sweep:"
  printf '    %-12s %s\n' "sudoers:"  "$s_sudo"
  printf '    %-12s %s\n' "ufw:"      "$s_ufw"
  printf '    %-12s %s\n' "auto-upg:" "$s_uu"
  printf '    %-12s %s\n' "auditd:"   "$s_audit"
  printf '    %-12s %s\n' "sysctl:"   "$s_sysctl"
  printf '    %-12s %s\n' "dns-dot:"  "$s_dot"
  printf '    %-12s %s\n' "seclog-t2:" "$s_sec"
  printf '    %-12s %s\n' "egress-lan:" "$s_egress"
  printf '    %-12s %s\n' "apparmor:"   "$s_aa"
  printf '    %-12s %s\n' "usbguard:"   "$s_usb"
  printf '    %-12s %s\n' "lockdown:"   "$s_lock"
  echo

  if ! _needs "$s_sudo" narrow-sudo && ! _needs "$s_ufw" ufw \
      && ! _needs "$s_uu" unattended-upgrades && ! _needs "$s_audit" auditd \
      && ! _needs "$s_sysctl" sysctl \
      && ! _needs "$s_dot" dot && ! _needs "$s_sec" seclog-tier2 \
      && ! _needs "$s_egress" egress-guard && ! _needs "$s_aa" apparmor \
      && ! _needs "$s_usb" usbguard && ! _needs "$s_lock" lockdown; then
    if [[ ! -f "$HARDENED_MARKER" ]]; then
      local default_m="unattended-upgrades,auditd,sysctl,dot,ufw,egress-guard,apparmor,usbguard,narrow-sudo,seclog-tier2"
      _is_lockdown_enforced && default_m+=",lockdown"
      _write_hardened_marker "$default_m" \
        && ok "baseline already fully in place — rewrote missing ${HARDENED_MARKER}" \
        || warn "(baseline in place but ${HARDENED_MARKER} could not be rewritten)"
    else
      ok "security baseline already fully in place — nothing to do"
    fi
    _reconcile_policy_seal_if_needed
    return 0
  fi

  local foreign=""
  [[ "$s_sudo" == foreign ]] && foreign="sudoers"
  [[ "$s_uu" == partial ]]   && grep -qv "Managed by ./local_setup.sh harden" /etc/apt/apt.conf.d/50unattended-upgrades 2>/dev/null \
                               && ! cmp -s /etc/apt/apt.conf.d/50unattended-upgrades "${DOTFILES_DIR}/system/etc/apt/apt.conf.d/50unattended-upgrades" 2>/dev/null \
                               && foreign="${foreign:+$foreign, }apt-50"
  [[ -n "$foreign" ]] && warn "foreign config detected (${foreign}) — it will be backed up, not deleted"

  log "applying missing baseline pieces (idempotent; existing rules preserved)…"
  echo
  local applied=""
  if _needs "$s_uu" unattended-upgrades; then
    harden_uu && applied+="unattended-upgrades " || warn "(unattended-upgrades step had warnings)"
  fi
  if _needs "$s_audit" auditd; then
    harden_auditd && applied+="auditd " || warn "(auditd step had warnings)"
  fi
  if _needs "$s_sysctl" sysctl; then
    harden_sysctl && applied+="sysctl " || warn "(sysctl hardening step had warnings)"
  fi
  if _needs "$s_dot" dot; then
    harden_dot && applied+="dot " || warn "(DNS-over-TLS step had warnings)"
  fi
  if _needs "$s_ufw" ufw; then
    harden_ufw && applied+="ufw " || warn "(ufw step had warnings)"
  fi
  if _needs "$s_egress" egress-guard; then
    harden_egress && applied+="egress-guard " || warn "(RFC1918 egress guard step had warnings)"
  fi
  if _needs "$s_aa" apparmor; then
    harden_apparmor && applied+="apparmor " || warn "(AppArmor viewer policy step had warnings)"
  fi
  if _needs "$s_usb" usbguard; then
    harden_usbguard && applied+="usbguard " || warn "(USBGuard step had warnings)"
  fi
  if _needs "$s_lock" lockdown; then
    harden_lockdown || warn "(kernel lockdown step had warnings)"
    if _is_lockdown_enforced; then
      applied+="lockdown "
    fi
  fi
  harden_yubikey || true
  # seclog before sudo, same reason as in harden_phase (above).
  if _needs "$s_sec" seclog-tier2; then
    harden_seclog && applied+="seclog-tier2 " \
      || warn "(security-log Tier-2 step had warnings; Tier-1 user log still active)"
  fi
  if [[ -x "$LEDGER_HELPER_DST" ]] && ! sudo test -s /var/log/dotfiles/allowlist-ledger.jsonl 2>/dev/null \
     && [[ " $applied " == *" egress-guard "* || " $applied " == *" usbguard "* || " $applied " == *" seclog-tier2 "* ]]; then
    sudo "$LEDGER_HELPER_DST" record --authorized --kind=init --actor="${USER}" >/dev/null 2>&1 || true
  fi
  # Probe policy.key.enc and write /etc/dotfiles-hardened BEFORE harden_sudo
  # narrows sudoers so install-mode --bypass runs never stall on sudo install/test.
  local _has_policy_key=0
  sudo test -f /etc/dotfiles/policy.key.enc 2>/dev/null && _has_policy_key=1
  local _will_harden_sudo=0
  _needs "$s_sudo" narrow-sudo && _will_harden_sudo=1

  # Compose the marker from the FINAL state without re-probing: after
  # the sudoers narrow, the two root-gated probes (sudoers, ufw) would
  # read 'unknown' even though we just verified them.  Final state =
  # what was already in place (initial probes; 'unknown' counts only if
  # the pre-run marker vouched for it) + what succeeded this run.
  local final="" m
  _pre_ok() { # $1=initial state $2=measure
    [[ "$1" == full || "$1" == narrow ]] && return 0
    [[ "$1" == unknown && ",$old_measures," == *",$2,"* ]] && return 0
    return 1
  }
  _pre_ok "$s_uu"    unattended-upgrades && final+="unattended-upgrades,"
  _pre_ok "$s_audit"  auditd              && final+="auditd,"
  _pre_ok "$s_sysctl" sysctl              && final+="sysctl,"
  _pre_ok "$s_dot"   dot                 && final+="dot,"
  _pre_ok "$s_ufw"    ufw                 && final+="ufw,"
  _pre_ok "$s_egress" egress-guard        && final+="egress-guard,"
  _pre_ok "$s_aa"     apparmor            && final+="apparmor,"
  _pre_ok "$s_usb"    usbguard            && final+="usbguard,"
  _pre_ok "$s_lock"   lockdown            && final+="lockdown,"
  _pre_ok "$s_sudo"   narrow-sudo         && final+="narrow-sudo,"
  _pre_ok "$s_sec"   seclog-tier2        && final+="seclog-tier2,"
  for m in $applied; do
    [[ ",$final," == *",$m,"* ]] || final+="$m,"
  done
  if (( _will_harden_sudo )) && [[ ",$final," != *",narrow-sudo,"* ]]; then
    final+="narrow-sudo,"
  fi

  local _had_marker=0
  [[ -f "$HARDENED_MARKER" ]] && _had_marker=1
  _write_hardened_marker "${final%,}" \
    || warn "(could not write ${HARDENED_MARKER}; status indicators may show install mode)"
  if (( _will_harden_sudo )); then
    if ! harden_sudo; then
      (( ! _had_marker )) && sudo rm -f "$HARDENED_MARKER" 2>/dev/null || true
      die "(sudoers step failed — baseline not applied; retry with \`./local_setup.sh baseline\`)"
    fi
    applied+="narrow-sudo "
  fi
  _reconcile_policy_seal_if_needed "$_has_policy_key"
  _refresh_post_harden_baselines
  echo
  ok "security baseline applied: ${final%,}"
  log "  the panel's HEALTH section (top) now reports the baseline live;"
  log "  the sections below it stay per-poll current telemetry."
  log "  re-check anytime: \`./local_setup.sh baseline\`   revert: \`./local_setup.sh unharden\`"
}

# ── status — one-glance security/health dashboard ───────────
# Read-only aggregator so the six standalone tools (doctor, audit,
# verify-pins, seclog, hardening state) feel like one suite.  No sudo,
# no system changes.
status_phase() {
  local sec="════════════════════════════════════════════════════════"
  printf '\n%s\n  DOTFILES STATUS\n%s\n' "$sec" "$sec"

  # 1. Hardening mode — the headline "am I secure?" signal.
  echo
  if [[ -f "$HARDENED_MARKER" ]]; then
    local m at
    m="$(sed -n 's/^measures=//p' "$HARDENED_MARKER" 2>/dev/null)"
    at="$(sed -n 's/^hardened_at=//p' "$HARDENED_MARKER" 2>/dev/null)"
    ok "HARDENED  (${m:-?})"
    log "          since ${at:-unknown}"
  else
    warn "INSTALL MODE — broad sudo, no firewall, plain DNS."
    warn "  → harden when setup is stable:  ./local_setup.sh harden"
  fi

  # 2. Disk encryption (LUKS) — a hard prerequisite for the laptop.
  # `|| true`: findmnt exits non-zero when it can't resolve /, which
  # under `set -e` would otherwise abort the whole dashboard.
  local root_src
  root_src="$(findmnt -no SOURCE / 2>/dev/null || true)"
  if [[ -n "$root_src" ]] && lsblk -nso TYPE "$root_src" 2>/dev/null | grep -q crypt; then
    ok "disk encryption: LUKS active on /"
  else
    warn "disk encryption: / is NOT on a LUKS device (see readme/security.md → LUKS)"
  fi

  # File-integrity sentinels (read-only --status: lists state only).
  local fi_py="${HOME}/.config/conky/integrity.py"
  [[ -f "$fi_py" ]] || fi_py="${DOTFILES_DIR}/conky/integrity.py"
  if [[ -f "$fi_py" ]]; then
    local fi_out fi_armed fi_missing
    fi_out="$(python3 "$fi_py" --status 2>/dev/null || true)"
    fi_armed="$(printf '%s\n' "$fi_out" | grep -c '\[armed' || true)"
    fi_missing="$(printf '%s\n' "$fi_out" | grep -c '\[missing' || true)"
    if (( fi_missing > 0 )); then
      warn "file integrity: ${fi_armed} OK, ${fi_missing} MISSING — check seclog / ausearch -k integrity"
    else
      ok "file integrity: ${fi_armed} monitored file(s) intact"
    fi
  fi

  # 3. Supply-chain pins.  Capture first (verify-pins exits 1/2 on
  # stale/bad — expected — and `set -o pipefail` would otherwise make a
  # `| grep` pipeline report that as failure and fire the `|| ok`).
  echo; printf '%s SUPPLY CHAIN %s\n' "----" "------------------------------------"
  if [[ -x "${SCRIPT_DIR}/scripts/verify-pins.sh" ]]; then
    local vp
    vp="$(NO_COLOR=1 "${SCRIPT_DIR}/scripts/verify-pins.sh" 2>/dev/null || true)"
    if printf '%s\n' "$vp" | grep -qE '^\[(bad|stale)\]'; then
      printf '%s\n' "$vp" | grep -E '^\[(bad|stale)\]'
    else
      ok "all pins fresh + verified"
    fi
  fi

  # 4. Drift / baselines.  `|| true` because audit.sh now exits 1/2 on
  # warn/bad (a result, not a tool fault) — don't let it abort `status`.
  echo; printf '%s DRIFT %s\n' "----" "-------------------------------------------"
  if [[ -x "${SCRIPT_DIR}/scripts/audit.sh" ]]; then
    NO_COLOR=1 "${SCRIPT_DIR}/scripts/audit.sh" 2>/dev/null || true
  fi

  # 5. Recent security alerts (seclog) — prefer the deployed viewer.
  # Pipe (non-tty) → no colour → event rows start with the ISO date;
  # filter on that so the viewer's variable-length header is skipped
  # robustly (a rollover adds a header line, so a fixed `tail -n +N`
  # would be fragile).
  echo; printf '%s RECENT ALERTS %s\n' "----" "-----------------------------------"
  local seclog_py="${HOME}/.config/conky/seclog.py"
  [[ -f "$seclog_py" ]] || seclog_py="${DOTFILES_DIR}/conky/seclog.py"
  if [[ -f "$seclog_py" ]]; then
    local alerts
    alerts="$(python3 "$seclog_py" --tail -n 5 2>/dev/null | grep -E '^[0-9]{4}-[0-9]{2}-' || true)"
    if [[ -n "$alerts" ]]; then
      printf '%s\n' "$alerts"
    else
      log "(no security alerts logged yet)"
    fi
  fi
  echo
  log "detail:  ./scripts/dotfiles-doctor.sh   ·   seclog   ·   seclog -n 50"
}

ai_tools_phase() {
  local helper="${SCRIPTS_DIR}/install-ai-tools.sh"
  if [[ ! -x "$helper" ]]; then
    warn "scripts/install-ai-tools.sh missing — skipping AI coding tools"
    return 0
  fi

  if [[ "$AI_TOOLS_SPEC" == "none" ]]; then
    log "AI coding tools: skipped (none selected)"
    return 0
  fi

  if [[ -z "$AI_TOOLS_SPEC" ]]; then
    if [[ "$ACTION" == "ai-tools" && "$INTERACTIVE" == 1 && -t 0 ]]; then
      AI_TOOLS_SPEC="$("$helper" --prompt-print-only)"
    else
      return 0
    fi
  fi

  if [[ -z "$AI_TOOLS_SPEC" || "$AI_TOOLS_SPEC" == "none" ]]; then
    log "AI coding tools: none selected"
    return 0
  fi

  local -a args=("--tools=${AI_TOOLS_SPEC}")
  (( APPS_DRY_RUN )) && args+=("--dry-run")
  log "AI coding tools (${AI_TOOLS_SPEC}) …"
  if ! "$helper" "${args[@]}"; then
    warn "one or more AI coding tools failed — re-run \`./local_setup.sh ai-tools\` to retry"
  fi
}

apps_install_phase() {
  # Dispatches to scripts/apps-cli.sh — the single user-facing entry
  # point for the application install lifecycle.  Validates the manifest
  # first as a hard gate, then runs the actual installs (apt /
  # apt-pinned-repo / github-release adapters, with per-app pre/post
  # hooks for the browser policies generator and editor extension
  # loops).
  #
  # Honored flags:
  #   --no-apps         skip this entire stage (handled by setup orchestrator)
  #   --apps=tier1,tier4 restrict the install set to specific tiers
  #   --apps-dry-run    walk the install pipeline but install nothing
  #                     (per-app DRY_RUN=1 to adapters, no system changes)

  # Record the active desktop choice so install-apps.sh's resolve_profile
  # can target manifests with machines = ["i3"] or ["plasma"] correctly.
  # Per-user, survives reboot, no sudo required.
  local state_dir="${HOME}/.config/dotfiles-state"
  install -d -m 0755 "$state_dir"
  printf '%s\n' "$DESKTOP" > "${state_dir}/desktop"

  if (( ! APPS_DRY_RUN )); then
    ensure_sudo
  fi

  log "validating config/apps/apps.toml…"
  if ! "${SCRIPT_DIR}/scripts/apps-cli.sh" validate; then
    err "apps validation failed — apps will NOT be installed"
    err "fix config/apps/apps.toml and re-run, or pass --no-apps to skip"
    return 1
  fi

  local -a install_args=(install)
  if [[ -n "$APPS_TIER" ]]; then
    install_args+=(--tier "$APPS_TIER")
    log "apps tier filter: $APPS_TIER"
  fi
  if (( APPS_DRY_RUN )); then
    install_args+=(--dry-run)
    log "apps install: DRY-RUN (no system changes)"
  else
    log "apps install: real run (sudo cached for ${SUDO_KEEPALIVE_MINUTES:-90} min)"
  fi

  # Apps install failures are non-fatal for setup as a whole — the rest
  # of the dotfiles (terminal stack, validate phase) should still run.
  # The user sees the per-app summary line either way.
  if ! "${SCRIPT_DIR}/scripts/apps-cli.sh" "${install_args[@]}"; then
    warn "one or more app installs failed — see [install-apps] log above"
    warn "the rest of setup will continue; re-run \`./scripts/apps-cli.sh install\` to retry"
  fi
  ok "apps stage complete"
}

validate_phase() {
  log "Running validation checks (desktop=${DESKTOP}) …"
  echo
  local failures=0
  local entry label cmd

  # Build the active list: headless vs desktop-specific.
  local -a active=()
  if [[ "$DESKTOP" == "headless" ]]; then
    active+=("${VAL_CHECKS_HEADLESS[@]}")
  else
    active+=("${VAL_CHECKS_COMMON[@]}")
    case "$DESKTOP" in
      i3)     active+=("${VAL_CHECKS_I3[@]}") ;;
      plasma) active+=("${VAL_CHECKS_PLASMA[@]}") ;;
    esac
  fi

  for entry in "${active[@]}"; do
    label="${entry%%|*}"
    cmd="${entry#*|}"
    if bash -c "$cmd" >/dev/null 2>&1; then
      printf "  [ ok ]  %s\n" "$label"
    else
      printf "  [FAIL]  %s\n" "$label"
      failures=$((failures + 1))
    fi
  done

  # Nix package manager — only validated when nix is actually present.
  # If the user opted out with --no-nix during setup, nix isn't
  # installed, and we silently skip these checks (no FAIL noise).
  # Once nix IS present, we additionally verify nix-direnv + flakes
  # are wired so a fresh-clone deploy behaves end-to-end.
  if command -v nix >/dev/null 2>&1 \
     || [[ -x /nix/var/nix/profiles/default/bin/nix ]]; then
    printf "  [ ok ]  nix package manager installed\n"
    if [[ -f "${HOME}/.nix-profile/share/nix-direnv/direnvrc" ]]; then
      printf "  [ ok ]  nix-direnv hooked into direnv\n"
    else
      printf "  [FAIL]  nix-direnv missing (~/.nix-profile/share/nix-direnv/direnvrc)\n"
      failures=$((failures + 1))
    fi
    if grep -q 'experimental-features.*\(nix-command\|flakes\)' \
         "${HOME}/.config/nix/nix.conf" 2>/dev/null; then
      printf "  [ ok ]  flakes enabled in ~/.config/nix/nix.conf\n"
    else
      printf "  [FAIL]  flakes not enabled in ~/.config/nix/nix.conf\n"
      failures=$((failures + 1))
    fi
  fi

  # Optional AI coding tools — only validated when explicitly selected in this run.
  if [[ -n "${AI_TOOLS_SPEC:-}" && "${AI_TOOLS_SPEC}" != "none" ]]; then
    local _t _norm_ai
    _norm_ai="$("${SCRIPTS_DIR}/install-ai-tools.sh" --tools="$AI_TOOLS_SPEC" --dry-run >/dev/null 2>&1 || true; printf '%s' "$AI_TOOLS_SPEC" | tr ',' ' ')"
    for _t in $_norm_ai; do
      case "$_t" in
        all|antigravity|agy)
          if [[ -x "${HOME}/.local/bin/agy" ]] || command -v agy >/dev/null 2>&1; then
            printf "  [ ok ]  Antigravity CLI (agy)\n"
          else
            printf "  [FAIL]  Antigravity CLI (agy) missing\n"; failures=$((failures + 1))
          fi
          ;;
      esac
      case "$_t" in
        all|claude-code|claude)
          if [[ -x "${HOME}/.local/bin/claude" ]] || command -v claude >/dev/null 2>&1; then
            printf "  [ ok ]  Claude Code (claude)\n"
          else
            printf "  [FAIL]  Claude Code (claude) missing\n"; failures=$((failures + 1))
          fi
          ;;
      esac
      case "$_t" in
        all|herdr)
          if [[ -x "${HOME}/.local/bin/herdr" ]] || command -v herdr >/dev/null 2>&1; then
            printf "  [ ok ]  Herdr (herdr)\n"
          else
            printf "  [FAIL]  Herdr (herdr) missing\n"; failures=$((failures + 1))
          fi
          ;;
      esac
    done
  fi

  # Hardware-conditional checks
  if [[ "$VIRT_TYPE" == "hyperv" ]]; then
    if [[ -f /etc/X11/xorg.conf.d/10-hyperv.conf ]]; then
      printf "  [ ok ]  hyperv Xorg config\n"
    else
      printf "  [FAIL]  hyperv Xorg config\n"; failures=$((failures + 1))
    fi
  fi
  if [[ "$GPU_VENDOR" == "nvidia" ]]; then
    # nvidia-smi can succeed even when the kernel module isn't loaded
    # (stale binary on PATH) — explicitly verify the module first so a
    # post-install pre-reboot state is reported as "reboot required"
    # rather than a misleading "ok".
    if lsmod 2>/dev/null | grep -qE '^nvidia(_current|_open|_current_open)?\s'; then
      printf "  [ ok ]  nvidia kernel module loaded\n"
    else
      printf "  [FAIL]  nvidia kernel module not loaded (reboot required)\n"
      failures=$((failures + 1))
    fi
    if command -v nvidia-smi >/dev/null && nvidia-smi >/dev/null 2>&1; then
      printf "  [ ok ]  nvidia-smi reports GPU\n"
    else
      printf "  [FAIL]  nvidia-smi (driver may need reboot)\n"
      failures=$((failures + 1))
    fi
    if [[ "$(cat /sys/module/nvidia_drm/parameters/modeset 2>/dev/null || true)" == "Y" ]] \
       || grep -q 'nvidia-drm\.modeset=1' /proc/cmdline 2>/dev/null; then
      printf "  [ ok ]  nvidia-drm.modeset=1 active on running kernel\n"
    else
      printf "  [FAIL]  nvidia-drm.modeset=1 not active (reboot required)\n"
      failures=$((failures + 1))
    fi
    if [[ "$DESKTOP" == "plasma" && "$VIRT_TYPE" == "physical" ]]; then
      if [[ "$(cat /sys/module/nvidia_drm/parameters/fbdev 2>/dev/null || true)" == "Y" ]] \
         || grep -q 'nvidia-drm\.fbdev=1' /proc/cmdline 2>/dev/null; then
        printf "  [ ok ]  nvidia-drm.fbdev=1 active on running kernel\n"
      else
        printf "  [FAIL]  nvidia-drm.fbdev=1 not active (reboot required; see add_nvidia_fbdev)\n"
        failures=$((failures + 1))
      fi
      if sudo test -f /etc/modprobe.d/nvidia-power-management.conf \
         && sudo grep -q 'NVreg_PreserveVideoMemoryAllocations=1' \
              /etc/modprobe.d/nvidia-power-management.conf 2>/dev/null \
         && sudo grep -q 'NVreg_TemporaryFilePath=/var/tmp' \
              /etc/modprobe.d/nvidia-power-management.conf 2>/dev/null; then
        printf "  [ ok ]  NVreg_PreserveVideoMemoryAllocations=1 + /var/tmp set\n"
      else
        printf "  [FAIL]  NVreg_PreserveVideoMemoryAllocations/TemporaryFilePath missing (see add_nvidia_pm_options)\n"
        failures=$((failures + 1))
      fi
      if grep -qE '^[[:space:]]*nvidia-current(-open)?-drm([[:space:]]|$)' \
           /etc/initramfs-tools/modules 2>/dev/null; then
        printf "  [ ok ]  nvidia early-KMS modules in initramfs\n"
      else
        printf "  [FAIL]  nvidia early-KMS modules missing (see add_nvidia_early_kms)\n"
        failures=$((failures + 1))
      fi
      # The three nvidia-suspend units; report any that aren't enabled
      # (they're independent — older driver packages ship only a subset).
      local sunit
      for sunit in nvidia-suspend.service nvidia-resume.service nvidia-hibernate.service; do
        if systemctl list-unit-files "$sunit" 2>/dev/null | grep -q "^${sunit}"; then
          if systemctl is-enabled "$sunit" >/dev/null 2>&1; then
            printf "  [ ok ]  %s enabled\n" "$sunit"
          else
            printf "  [FAIL]  %s not enabled (see add_nvidia_pm_options)\n" "$sunit"
            failures=$((failures + 1))
          fi
        fi
      done
    fi
    # Gaming/workstation userland — only checked on physical hosts
    # where we'd actually have installed it.
    if [[ "$VIRT_TYPE" == "physical" ]]; then
      if dpkg --print-foreign-architectures 2>/dev/null | grep -qx 'i386'; then
        printf "  [ ok ]  i386 multiarch enabled (Steam, Proton)\n"
      else
        printf "  [FAIL]  i386 multiarch missing (Steam/Proton won't run)\n"
        failures=$((failures + 1))
      fi
      # vulkaninfo prints a NVIDIA "deviceName" line when the Vulkan
      # ICD is wired up correctly.  Skip on a fresh post-install
      # pre-reboot state — `vulkaninfo` may fail loudly there too.
      if command -v vulkaninfo >/dev/null \
         && vulkaninfo --summary 2>/dev/null | grep -qi 'nvidia'; then
        printf "  [ ok ]  Vulkan reports NVIDIA device\n"
      else
        printf "  [FAIL]  vulkaninfo can't see the NVIDIA GPU (reboot? driver?)\n"
        failures=$((failures + 1))
      fi
      # 32-bit GL — checks the file exists since we can't run a 32-bit
      # process from a 64-bit script trivially.
      if [[ -e /usr/lib/i386-linux-gnu/libGL.so.1 ]] \
         || dpkg -l nvidia-driver-libs:i386 2>/dev/null \
              | grep -q '^ii'; then
        printf "  [ ok ]  32-bit GL libraries present\n"
      else
        printf "  [FAIL]  no 32-bit libGL — Steam will not start games\n"
        failures=$((failures + 1))
      fi
    fi
  fi
  # tlp (laptops only) + thermald (Intel only) on physical machines.
  if [[ "$VIRT_TYPE" == "physical" ]]; then
    if is_laptop_chassis || [[ -f "${HOME}/.config/dotfiles-local/allow-desktop-tlp" ]]; then
      if systemctl is-active tlp >/dev/null 2>&1; then
        printf "  [ ok ]  tlp service active (laptop)\n"
      else
        printf "  [FAIL]  tlp service (run: sudo systemctl enable --now tlp)\n"
        failures=$((failures + 1))
      fi
    else
      printf "  [ ok ]  desktop chassis (laptop tlp not required)\n"
    fi
    # Battery sysfs presence — ThinkPads expose BAT0 (most) or BAT1
    # (some X1 / dual-battery models).  Either is fine; at least one
    # must exist on a laptop or our polybar battery module won't render.
    if compgen -G '/sys/class/power_supply/BAT*' >/dev/null; then
      printf "  [ ok ]  battery detected (%s)\n" \
        "$(ls -d /sys/class/power_supply/BAT* 2>/dev/null \
            | xargs -n1 basename | tr '\n' ' ')"
    elif is_laptop_chassis; then
      printf "  [FAIL]  no battery detected on a laptop chassis\n"
      failures=$((failures + 1))
    fi
    if [[ "$CPU_VENDOR" == "intel" ]]; then
      if systemctl is-active thermald >/dev/null 2>&1; then
        printf "  [ ok ]  thermald active\n"
      else
        printf "  [FAIL]  thermald (run: sudo systemctl enable --now thermald)\n"
        failures=$((failures + 1))
      fi
    fi
  fi

  echo
  if [[ "$failures" -eq 0 ]]; then
    ok "All checks passed"
  else
    err "${failures} check(s) failed"
  fi
  return "$failures"
}

# ============================================================
# Stage prompting (interactive vs bypass)
# ============================================================
# `setup` runs four sequential stages.  In interactive mode (default) we
# print a description of each stage and ask the user "[Y/n/q]" before
# running it; in bypass mode we run them all back-to-back.  Either way,
# sudo authentication happens once at the start (via ensure_sudo) so the
# user's password is only ever entered a single time.

# Print "what this stage will do" — purely informational text shown above
# the y/n prompt.  Centralising the descriptions keeps install/deploy/
# terminal/validate documentation in lock-step with the actual code.
describe_stage() {
  case "$1" in
    install)
      cat <<EOF
This stage will:
  • Run \`apt-get update\` to refresh the package index
  • Install the common base packages (alacritty, neovim, zsh, tmux,
    fonts, network/audio backbone, hardware diagnostics, …)
  • Install the desktop stack for --desktop=${DESKTOP}:
      i3      → xorg, i3, polybar, picom, rofi, dunst, lightdm,
                pulseaudio, i3lock, feh, thunar (X11 stack)
      plasma  → plasma-desktop, kwin-wayland, sddm, pipewire,
                xwayland, qt6-wayland, konsole, dolphin,
                kde-config-screenlocker, wl-clipboard, breeze
  • If GPU detected: install matching driver stack (nvidia/amd/intel).
    For NVIDIA on physical hardware, additionally:
      - Enable i386 multiarch (Steam, Proton, 32-bit games)
      - Install 32-bit GL/Vulkan + native Vulkan + nvidia-vaapi-driver
        (browser/mpv hardware video decode) + mesa-utils (glxinfo)
      - Pick latest official nvidia-open (Debian 13 repo) for Turing+,
        falling back to Debian nvidia-open-kernel-dkms / proprietary
      - Append nvidia-drm.modeset=1 to the GRUB cmdline (reboot required)
      - --cuda also installs cuda-toolkit / nvidia-cuda-toolkit (opt-in)
      - --steam also installs steam-installer (Debian's Steam bootstrap)
    For NVIDIA on physical hardware + --desktop=plasma, also:
      - Append nvidia-drm.fbdev=1 to the GRUB cmdline
      - Add nvidia early-KMS modules to initramfs
      - Set NVreg_PreserveVideoMemoryAllocations=1 in modprobe.d
      - Enable nvidia-suspend / -resume / -hibernate systemd units
  • If virtualised: install hypervisor guest tools (qemu-guest-agent,
    open-vm-tools, hyperv-daemons, …)
  • Install Mullvad VPN from its official apt repo
  • Install WireGuard userland (wg, wg-quick)
  • Install power management: TLP + acpi + powertop
    (thermald added on Intel hardware; power-profiles-daemon purged
    if installed — it conflicts with TLP)
  • Install network helpers: iw, rfkill (NetworkManager already in base)
  • Time: 3–10 minutes (depends on network), longer with --cuda
EOF
      ;;
    deploy)
      cat <<EOF
This stage will:
  • Copy this repo's common ./config/* into ~/.config/ (alacritty,
    tmux, nvim, starship, wallpaper, conky, gtk-3.0)
  • Deploy the --desktop=${DESKTOP} configs:
      i3      → ./config/{i3,polybar,picom,rofi,dunst,lockscreen} +
                ~/.xsession + lightdm greeter config + lightdm enable
      plasma  → ./config/plasma/{kdeglobals,kwinrc,plasmarc,
                konsolerc,kscreenlockerrc,color-schemes/,konsole/,
                autostart/,apply-theme.sh} +
                security panel widget (plasmoid + poller + user
                service + desktop placement; retires the old conky
                desktop integration) +
                /etc/sddm.conf.d/10-wayland.conf +
                lightdm disable + sddm enable +
                conky own_window_type → 'override' (i3 path only;
                no-op on plasma — conky retired)
  • Generate the desktop wallpaper (Unsplash → procedural fallback)
  • Configure xrdp if it's installed (otherwise skipped)
  • Time: < 30 seconds
EOF
      ;;
    apps)
      cat <<EOF
This stage validates the application manifest at
  config/apps/apps.toml
and installs every app whose machines list intersects the current
profile.  In Phase A install is a stub — the validation gate is real
and refuses to proceed on broken manifests.

What this stage does NOT do: identity setup.  SSH keys, git identity,
GPG, Mullvad account, mail accounts, Signal pairing, Syncthing pairing,
KeePassXC database — all manual after setup finishes.
EOF
      ;;
    terminal)
      cat <<EOF
This stage will:
  • Download JetBrainsMono Nerd Font (~25 MB) → ~/.local/share/fonts/
  • Install oh-my-zsh + zsh-autosuggestions + zsh-syntax-highlighting
  • Install starship prompt (apt on trixie, tarball fallback on bookworm)
  • Install tpm (tmux plugin manager) and the listed tmux plugins
  • Set zsh as your default shell (via \`usermod -s\`)
  • Pre-install neovim plugins + treesitter parsers (headless)
  • Install Nix package manager (multi-user daemon) + nix-direnv for
    per-project flake-based dev shells (apt stays the system PM).
    Skip with --no-nix.
  • Time: 1–3 minutes (4–6 with Nix install on first run)
EOF
      ;;
    validate)
      cat <<EOF
This stage will:
  • Run ~40 sanity checks: tools installed, configs in place, services
    enabled, default shell, fonts, VPN tools, polybar helpers
  • Read-only — no system changes
  • Time: < 5 seconds

After validate, on physical machines with a wifi card stuck in
NetworkManager state 'unmanaged' (caused by Debian's installer
storing wifi creds in /etc/network/interfaces under ifupdown),
\`setup\` runs scripts/take-over-wifi.sh non-interactively to hand
the device to NM.  The takeover pre-imports the SSID + PSK into NM
first so reconnection is automatic — no stranded sessions.  Skipped
on \`--no-wifi-takeover\` and on systems where creds aren't in
/etc/network/interfaces.
EOF
      ;;
    security)
      cat <<EOF
This stage will:
  • SWEEP — inventory existing security features read-only
    (sudoers policy, ufw, unattended-upgrades, auditd,
    DNS-over-TLS, Tier-2 security log) and report each one's
    state: absent / partial / in place / foreign
  • APPLY the harden baseline to whatever is missing:
      - /etc/sudoers.d/<user> narrowed + PTY-isolated 1-min sudo defaults
      - ufw default-deny inbound + SSH allow (existing rules kept)
      - outbound RFC1918 lateral-pivot nftables guard (`table inet dotfiles_egress`)
      - AppArmor 4.x document-viewer confinement + Bubblewrap `sbx` sandbox
      - USBGuard kernel USB authorization (with HID keyboard zero-lockout guard)
      - Secure Boot DKMS MOK signing + Linux Kernel Lockdown (`lockdown=integrity`)
      - unattended-upgrades, Debian-Security origins only
      - auditd rules (identity, sudoers, modules, mount, preload/ptrace/shm/policy_tamper)
      - systemd-resolved opportunistic DoT + DNSSEC
      - root-owned append-only security log (Tier 2) + step-up policy-auth gate
  • FOREIGN configs you already manage are BACKED UP before
    replacement — never deleted (sudoers → beside the live file,
    apt 50-file → /var/backups/); \`unharden\` restores them
  • Write /etc/dotfiles-hardened — the marker the security
    panel's HEALTH section (top) renders live on every poll.
    The sections below it are per-poll telemetry, unaffected.
  • If the baseline is already fully in place: report and no-op
  • Declining this stage (n) ends setup here — re-run later
    with \`./local_setup.sh baseline\`.  Revert with \`unharden\`.
  • Time: 1–3 minutes (apt installs only for missing components)
EOF
      ;;
  esac
}

# Stage titles used in the "STAGE n/4" header.
stage_title() {
  case "$1" in
    install)  echo "Install packages + drivers + VPN" ;;
    deploy)   echo "Deploy configuration files" ;;
    apps)     echo "Validate + install applications" ;;
    terminal) echo "Set up terminal stack (zsh / nvim / starship)" ;;
    validate) echo "Run validation checks" ;;
    security) echo "Security baseline sweep + harden" ;;
  esac
}

# Run one stage with the right wrapper based on $INTERACTIVE.
#
# Usage: run_stage <num> <total> <stage-key> <function-to-call>
#   <stage-key> matches the case branches in describe_stage / stage_title.
#
# In interactive mode: print header + description, ask Y/n/q, run if yes.
# In bypass mode:      print header only, run unconditionally.
run_stage() {
  local n="$1" total="$2" key="$3" fn="$4"

  printf '\n%s\n' "════════════════════════════════════════════════════════"
  printf '  STAGE %d/%d — %s\n' "$n" "$total" "$(stage_title "$key")"
  printf '%s\n' "════════════════════════════════════════════════════════"

  if [[ "$INTERACTIVE" == 1 ]]; then
    describe_stage "$key"
    echo
    local ans
    read -rp "Run this stage now? [Y/n/q] " ans || ans="q"
    case "${ans:-Y}" in
      [Nn]*)
        warn "Stage skipped — aborting setup."
        warn "(Run individual subcommands like \`./local_setup.sh deploy\` to"
        warn " resume from a specific stage later.)"
        exit 0
        ;;
      [Qq]*) warn "Quit at user request."; exit 0 ;;
    esac
  else
    log "(--bypass: running automatically)"
  fi

  "$fn"
}

# ============================================================
# Argument parsing
# ============================================================
ACTION="setup"
FORCE_VIRT=""
FORCE_GPU=""
NO_DRIVERS=0
WANT_CUDA=0
WANT_STEAM=0
WANT_NIX=1
NO_SUDO=0
DEV_SERVER=0
WANT_WIFI_TAKEOVER=1
WANT_APPS=1     # 1 = run apps stage during setup (default-on); 0 = --no-apps opts out
APPS_TIER=""   # empty = install all tiers; comma-list (e.g. "tier1,tier4") restricts
APPS_DRY_RUN=0 # 1 = apps stage walks the pipeline without installing (--apps-dry-run)
AI_TOOLS_SPEC="" # empty = prompt interactively during setup; "none" or comma-list of antigravity,claude-code,herdr
# Desktop stack selection.  Left EMPTY here so it can be resolved from the
# detected virtualization type AFTER detect_virt() runs (see below): bare
# metal defaults to `plasma` (KDE Plasma 6 on Wayland + SDDM + PipeWire),
# while VMs / Hyper-V default to the lighter `i3` X11 stack (Plasma-on-
# Wayland compositing is unreliable under many hypervisors).  An explicit
# --desktop=i3|plasma (or --i3/--plasma) sets it here and always wins.
# See readme/plasma.md.
DESKTOP=""
# --profile=NAME selects a named profile that expands to the equivalent
# desktop/GPU flags (and for `minimal`, to the terminal action).  It is
# a convenience shim over the flags below — mutually exclusive with the
# explicit flags it would otherwise set.  See resolve_profile().
PROFILE=""
# Default for `setup` is INTERACTIVE.  If stdin isn't a TTY (piped, SSH
# without -t, CI), we silently flip to bypass — otherwise read would hang
# the entire pipeline waiting for input that's never coming.
if [[ -t 0 ]]; then INTERACTIVE=1; else INTERACTIVE=0; fi

_MODE_FLAG_SEEN=""    # tracks --interactive vs --bypass to detect conflict

# Resolve a named profile into the equivalent CLI selection.  Called by
# BOTH --profile= (scripted runs) and pick_profile_interactive (menu),
# so the two can never drift.  May set ACTION, DESKTOP, FORCE_GPU.
# Returns non-zero for an unknown name.  The conky/securitypanel rule
# lives here: plasma profiles → widget (no conky on boot); i3 profiles
# → the conky dashboard.  Profiles:
#   nvidia    — GPU desktop, Plasma Wayland (widget; NVIDIA driver)
#   intel-amd — GPU desktop, Plasma Wayland (widget; auto-detected GPU)
#   vm|no-gpu — no-GPU / VM box, i3 X11 (conky dashboard)
#   minimal   — terminal stack only (no desktop)
resolve_profile() {
  local name="$1"
  case "$name" in
    nvidia|full-desktop-nvidia)
      DESKTOP="plasma"; FORCE_GPU="nvidia" ;;
    intel-amd|full-desktop)
      # GPU auto-detected (no pin); leave an explicit GPU flag alone.
      DESKTOP="plasma" ;;
    vm|no-gpu|i3)
      DESKTOP="i3";     FORCE_GPU="none" ;;
    dev-server)
      DESKTOP="headless"; FORCE_GPU="none"; NO_DRIVERS=1; DEV_SERVER=1; WANT_NIX=1
NO_SUDO=0 ;;
    headless|server)
      DESKTOP="headless"; FORCE_GPU="none"; NO_DRIVERS=1; DEV_SERVER=0; WANT_NIX=0 ;;
    minimal)
      # Shell stack + sectop TUI only — reroute the setup action itself.
      ACTION="terminal"; DESKTOP="" ;;
    *)
      return 1 ;;
  esac
}

# Which menu number is the detection-backed recommendation?  (physical +
# GPU → nvidia / intel-amd; anything else → vm.)
recommend_profile() {
  if [[ "$VIRT_TYPE" == "physical" && "$GPU_VENDOR" == "nvidia" ]]; then
    printf 'nvidia'
  elif [[ "$VIRT_TYPE" == "physical" ]]; then
    printf 'intel-amd'
  else
    printf 'vm'
  fi
}

# Interactive profile picker — the user asked for an easy way to choose
# what they're installing.  Shows a numbered menu of the named profiles
# with the detection-backed recommendation marked, then resolves the
# choice exactly like --profile= would.  Runs only for an interactive
# `setup` on a real terminal with nothing pinned on the CLI.
pick_profile_interactive() {
  local default_recommended
  default_recommended="$(recommend_profile)"
  cat <<'MENU'
Which profile are you installing?  (Enter accepts the recommended one)

  1) NVIDIA full desktop (Plasma Wayland + all apps + security baseline)
       securitypanel widget + sectop CLI
  2) AMD/Intel full desktop (Plasma Wayland + all apps + security baseline)
       same widget, AMD/Intel drivers (auto-detected)
  3) VM / no-GPU desktop (i3 X11 + Conky + Polybar pill + sectop scratchpad)
       full i3 desktop + apps + security baseline
  4) Developer server (headless, zero GUI + dev toolchain + Nix + sectop TUI)
       CLI security apps + full ufw/auditd/DoT/auto-baseline hardening
  5) Headless server (lean, zero GUI/Nix + CLI security apps + sectop TUI)
       full ufw/auditd/DoT/auto-baseline hardening
  6) Shell-only minimal (terminal stack + sectop TUI, no firewall/DM changes)
MENU
  printf 'Select [1-6, Enter=%s]: ' \
    "$(case "$default_recommended" in
         nvidia) printf 1 ;; intel-amd) printf 2 ;; vm) printf 3 ;; esac)"
  local n
  IFS= read -r n || true
  [[ -z "$n" ]] && n=""
  local profile
  case "$n" in
    1) profile="nvidia" ;;
    2) profile="intel-amd" ;;
    3) profile="vm" ;;
    4) profile="dev-server" ;;
    5) profile="headless" ;;
    6) profile="minimal" ;;
    "") profile="$default_recommended" ;;
    *)
      warn "invalid choice \"$n\" — using the recommended profile"
      profile="$default_recommended" ;;
  esac
  resolve_profile "$profile"
  log "profile ${profile} selected → ACTION=${ACTION} DESKTOP=${DESKTOP:-terminal}${FORCE_GPU:+ GPU=$FORCE_GPU}"
}

ACTION_ARG=""
UNHARDEN_UNLOCKED=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    setup|detect|install|deploy|terminal|validate|harden|unharden|baseline|status|ai-tools|yubikey-enroll|yubikey-enable|yubikey-disable|enroll-mok|policy-key|policy-verify|policy-disable|allowlist-ack|sudo-ack|forensic-scan|forensics-scan|security-audit)
      ACTION="$1" ;;
    --internal-unlocked)
      UNHARDEN_UNLOCKED=1 ;;
    lan-allow|usb-allow)
      ACTION="$1"
      if [[ $# -gt 1 && "$2" != -* ]]; then
        ACTION_ARG="$2"; shift
      fi ;;
    --show-overrides)
      # Read-only inspection of ~/.config/dotfiles-local/.  Implemented
      # as a flag (not a sub-command) so it composes with --desktop=...
      # if the user wants to see what would apply for that path.
      ACTION="show-overrides" ;;
    --hyperv)   FORCE_VIRT="hyperv" ;;
    --vm)       FORCE_VIRT="vm" ;;
    --physical) FORCE_VIRT="physical" ;;
    --nvidia)   FORCE_GPU="nvidia" ;;
    --amd)      FORCE_GPU="amd" ;;
    --intel)    FORCE_GPU="intel" ;;
    --no-gpu)   FORCE_GPU="none" ;;
    --profile=*) PROFILE="${1#--profile=}" ;;
    --no-drivers) NO_DRIVERS=1 ;;
    --debian-nvidia) DOTFILES_NVIDIA_SOURCE="debian" ;;
    --cuda)       WANT_CUDA=1 ;;
    --steam)      WANT_STEAM=1 ;;
    --no-nix)     WANT_NIX=0 ;;
    --no-sudo)    NO_SUDO=1 ;;
    --no-apps)         WANT_APPS=0 ;;
    --apps=*)          APPS_TIER="${1#--apps=}" ;;
    --apps-dry-run)    APPS_DRY_RUN=1 ;;
    --ai-tools=*)
      AI_TOOLS_SPEC="${1#--ai-tools=}"
      "${SCRIPTS_DIR}/install-ai-tools.sh" --validate-spec="$AI_TOOLS_SPEC" \
        || die "Invalid --ai-tools=${AI_TOOLS_SPEC} (expected: all, none, or subset of antigravity,claude-code,herdr)"
      ;;
    --no-ai-tools)     AI_TOOLS_SPEC="none" ;;
    --no-wifi-takeover) WANT_WIFI_TAKEOVER=0 ;;
    --desktop=*)  DESKTOP="${1#--desktop=}" ;;
    --plasma)     DESKTOP="plasma" ;;
    --i3)         DESKTOP="i3" ;;
    --headless)   DESKTOP="headless"; FORCE_GPU="none"; NO_DRIVERS=1 ;;
    --dev-server) DESKTOP="headless"; FORCE_GPU="none"; NO_DRIVERS=1; DEV_SERVER=1; WANT_NIX=1
NO_SUDO=0 ;;
    --interactive|-i)
      [[ "$_MODE_FLAG_SEEN" == "bypass" ]] \
        && die "--interactive and --bypass are mutually exclusive"
      INTERACTIVE=1; _MODE_FLAG_SEEN="interactive" ;;
    --bypass|--yes|-y)
      [[ "$_MODE_FLAG_SEEN" == "interactive" ]] \
        && die "--interactive and --bypass are mutually exclusive"
      INTERACTIVE=0; _MODE_FLAG_SEEN="bypass" ;;
    -h|--help)
      sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) die "Unknown argument: $1" ;;
  esac
  shift
done

# Validate desktop selection — fail fast before any apt/sudo work.
# Empty is allowed here: it means "not pinned on the CLI", and gets
# resolved from VIRT_TYPE after detect_virt() (physical → plasma, VM → i3).
case "$DESKTOP" in
  ""|i3|plasma|headless) ;;
  *) die "Unknown --desktop=$DESKTOP (expected: i3, plasma, headless)" ;;
esac

# Resolve a --profile= preset.  It stands in for the desktop/GPU flags,
# so refuse a contradictory explicit mix loudly rather than silently
# letting one side win.  (intel-amd/minimal pin no GPU, so an explicit
# GPU flag is allowed with them.)
if [[ -n "$PROFILE" ]]; then
  if [[ -n "$DESKTOP" ]]; then
    die "--profile=$PROFILE conflicts with --desktop/--plasma/--i3/--headless — use one or the other"
  fi
  case "$PROFILE" in
    nvidia|full-desktop-nvidia|vm|no-gpu|i3|headless|server|dev-server)
      if [[ -n "$FORCE_GPU" ]]; then
        die "--profile=$PROFILE pins the GPU — drop the explicit GPU flag (--nvidia/--amd/--intel/--no-gpu)"
      fi ;;
  esac
  resolve_profile "$PROFILE" \
    || die "Unknown --profile=$PROFILE (expected: nvidia, intel-amd, vm, i3, dev-server, headless, minimal)"
  log "profile ${PROFILE} → ACTION=${ACTION} DESKTOP=${DESKTOP:-terminal}${FORCE_GPU:+ GPU=$FORCE_GPU}"
fi

# ============================================================
# Main
# ============================================================
# Read-only sub-commands short-circuit BEFORE detection / sudo / apt.
# --show-overrides just inspects ~/.config/dotfiles-local/ and exits —
# no reason to drag the user through `ensure_detection_tools` (which can
# apt-install lspci/dmidecode on a fresh box) for a 1-second diff.
if [[ "$ACTION" == "show-overrides" ]]; then
  show_overrides
  exit 0
fi
case "$ACTION" in
  yubikey-enroll)  exec "${SCRIPTS_DIR}/yubikey-pam.sh" enroll ;;
  yubikey-enable)  exec "${SCRIPTS_DIR}/yubikey-pam.sh" enable ;;
  yubikey-disable) exec "${SCRIPTS_DIR}/yubikey-pam.sh" disable ;;
  enroll-mok)      exec "${SCRIPTS_DIR}/secureboot-mok.sh" enroll-mok ;;
  lan-allow)       exec "${SCRIPTS_DIR}/egress-lan-ctl.sh" --allow "$ACTION_ARG" ;;
  usb-allow)       exec "${SCRIPTS_DIR}/usbguard-ctl.sh" allow "$ACTION_ARG" ;;
  policy-key)      exec "${SCRIPTS_DIR}/policy-auth.sh" enroll-key ;;
  policy-verify)   exec "${SCRIPTS_DIR}/policy-auth.sh" verify-seal ;;
  policy-disable)  exec "${SCRIPTS_DIR}/policy-auth.sh" disable-key ;;
  ai-tools)        ai_tools_phase; exit $? ;;
  allowlist-ack)
    if [[ ! -x /usr/local/lib/dotfiles/allowlist-ledgerctl ]]; then
      echo "allowlist-ledgerctl not deployed yet (run \`./local_setup.sh harden\` first)." >&2
      exit 1
    fi
    exec "${SCRIPTS_DIR}/policy-auth.sh" gate "allowlist-ack" -- sudo /usr/local/lib/dotfiles/allowlist-ledgerctl record --authorized --kind=ack --actor="${USER}"
    ;;
  forensic-scan|forensics-scan)
    exec "${SCRIPTS_DIR}/forensic-scan.sh"
    ;;
  security-audit)
    exec "${SCRIPTS_DIR}/security-audit.sh"
    ;;
  sudo-ack)
    "${SCRIPTS_DIR}/policy-auth.sh" gate "sudo-ack" -- sudo bash -c \
      'install -d -m 0755 -o root -g root /var/lib/dotfiles && date +%s > /var/lib/dotfiles/failed-sudo-ack.ts && chown root:root /var/lib/dotfiles/failed-sudo-ack.ts && chmod 0644 /var/lib/dotfiles/failed-sudo-ack.ts'
    if [[ -f "${HOME}/.config/conky/seclog.py" ]]; then
      /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc -c 'import sys; sys.path.insert(0, sys.argv[1]); import seclog; seclog.note("failed_sudo", "ok", "failed sudo 24h acknowledged by user (PAM-gated)")' "${HOME}/.config/conky" 2>/dev/null || true
    fi
    rm -f "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/dotfiles/securitypanel/alert_state.json" 2>/dev/null || true
    echo "[ok] failed-sudo 24h counter acknowledged (/var/lib/dotfiles/failed-sudo-ack.ts updated)."
    exit 0
    ;;
esac

# Bootstrap detection tools first (lspci / dmidecode) — they live in tiny
# packages and we need them for the detect_* functions to be accurate on a
# fresh Debian install.  Skipped on `detect`/`validate` if they're already
# present.
ensure_detection_tools
detect_virt
detect_gpu
detect_cpu
[[ -n "$FORCE_VIRT" ]] && VIRT_TYPE="$FORCE_VIRT"
[[ -n "$FORCE_GPU"  ]] && GPU_VENDOR="$FORCE_GPU"

# Interactive profile picker — first-run discovery for `setup`.  Runs
# only when the user is at a real terminal, hasn't pinned a profile/
# desktop on the CLI, and is not in bypass mode.  Placed BEFORE the
# desktop-default block so a picked profile is not over-announced by the
# auto-default ("desktop default …" line) first.
SETUP_REQUESTED=0
[[ "$ACTION" == "setup" ]] && SETUP_REQUESTED=1
if [[ "$ACTION" == "setup" && "$INTERACTIVE" == 1 \
      && -z "$PROFILE" && -z "$DESKTOP" && -t 0 ]]; then
  pick_profile_interactive
  # Re-apply any FORCE_VIRT / FORCE_GPU set by pick_profile_interactive -> resolve_profile!
  [[ -n "$FORCE_VIRT" ]] && VIRT_TYPE="$FORCE_VIRT"
  [[ -n "$FORCE_GPU"  ]] && GPU_VENDOR="$FORCE_GPU"
fi

# Resolve the desktop default from virtualization type, unless the user
# pinned it explicitly or picked the shell-only (`terminal`) profile.
if [[ -z "$DESKTOP" && "$ACTION" != "terminal" ]]; then
    case "$VIRT_TYPE" in
        physical) DESKTOP="plasma" ;;
        *)        DESKTOP="i3" ;;
    esac
    log "desktop default for VIRT_TYPE=${VIRT_TYPE}: ${DESKTOP}"
fi
print_hardware
check_repo_trust_boundary

# Optional AI coding tools prompt (Antigravity CLI, Claude Code, Herdr).
# Only prompts during interactive `setup` when neither --ai-tools= nor
# --no-ai-tools was passed; defaults safely to No on Enter / --bypass so
# bare-metal main desktops stay clean while dev VMs can opt into any subset.
if [[ "$SETUP_REQUESTED" == 1 && "$INTERACTIVE" == 1 \
      && -z "$AI_TOOLS_SPEC" && -t 0 && -x "${SCRIPTS_DIR}/install-ai-tools.sh" ]]; then
  AI_TOOLS_SPEC="$("${SCRIPTS_DIR}/install-ai-tools.sh" --prompt-print-only)"
  log "AI coding tools selected: ${AI_TOOLS_SPEC}"
fi

case "$ACTION" in
  detect)
    : ;;
  install)
    install_phase ;;
  deploy)
    deploy_phase ;;
  terminal)
    terminal_phase
    if [[ -n "$AI_TOOLS_SPEC" && "$AI_TOOLS_SPEC" != "none" ]]; then
      ai_tools_phase
    fi
    ;;
  validate)
    validate_phase ;;
  harden)
    harden_phase ;;
  unharden)
    unharden_phase ;;
  baseline)
    security_baseline_phase ;;
  status)
    status_phase
    exit 0 ;;
  show-overrides)
    # Read-only — no sudo, no apt, no rsync.  Exits straight after.
    show_overrides
    exit 0 ;;
  setup)
    # Print mode banner so the user knows which path they're on, and pre-
    # authenticate sudo once.  Both modes go through ensure_sudo here so
    # the user's password is requested at most a single time, even though
    # downstream phases each invoke `sudo` many times.
    if [[ "$INTERACTIVE" == 1 ]]; then
      log "Interactive mode — you'll be asked before each stage runs."
      log "(use --bypass to install everything without per-stage prompts)"
    else
      log "Bypass mode — installing without further prompts."
      log "(authentication happens once now; everything else is unattended)"
    fi
    ensure_sudo

    # A re-run on an already-baselined box is supported (stage 6 sweeps
    # and skips what is in place) but degraded: the install-mode NOPASSWD
    # grants are gone, so the ensure_sudo keepalive exits on its first
    # probe and any stage running longer than the sudo timestamp timeout
    # (15 min default) re-prompts for a password mid-run.  Say so up
    # front; prefer the single actions on an installed system.
    if [[ -f /etc/dotfiles-hardened ]]; then
      log "Hardened mode active (/etc/dotfiles-hardened present) — bounded sudo keepalive enabled for this run."
    fi

    run_stage 1 6 install   install_phase
    run_stage 2 6 deploy    deploy_phase
    if [[ "$WANT_APPS" -eq 1 ]]; then
      run_stage 3 6 apps    apps_install_phase
    else
      log "(apps skipped — --no-apps)"
    fi
    run_stage 4 6 terminal  terminal_phase
    if [[ -n "$AI_TOOLS_SPEC" && "$AI_TOOLS_SPEC" != "none" ]]; then
      # Revoke cached sudo ticket before invoking unprivileged vendor installers.
      drop_sudo_ticket
      ai_tools_phase
      ensure_sudo
    fi
    # validate is read-only; failures shouldn't abort the pipeline.
    run_stage 5 6 validate  validate_phase || true

    # Auto-wifi-takeover runs AFTER all stages — by this point all
    # apt downloads, git clones, oh-my-zsh fetch, nvim plugin sync, etc.
    # are done, so a brief network reconfiguration is safe.  Skipped
    # unless wifi is `unmanaged` AND creds are recoverable.  See
    # auto_wifi_takeover() for the safety conditions.
    auto_wifi_takeover || true

    # Security baseline runs DEAD LAST: it narrows sudoers and arms
    # ufw/unattended-upgrades/auditd/DoT — every stage above (and the
    # wifi takeover's nmcli) still had install-mode sudo when it ran.
    run_stage 6 6 security  security_baseline_phase

    echo
    ok "Local setup complete."
    if [[ "$GPU_VENDOR" == "nvidia" ]]; then
      warn "NVIDIA driver installed — reboot before starting an X session."
    fi
    ;;
esac
