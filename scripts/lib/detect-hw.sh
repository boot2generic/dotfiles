#!/usr/bin/env bash
# scripts/lib/detect-hw.sh
# Sourced by local_setup.sh — virtualization, GPU, CPU, and chassis detection.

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
      { sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
          pciutils dmidecode; } >"${LOG_DIR}/apt_detection_tools.log" 2>&1 || \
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

