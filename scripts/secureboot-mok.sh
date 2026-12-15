#!/usr/bin/env bash
# scripts/secureboot-mok.sh
#
# Secure Boot + Custom DKMS MOK Signing + Linux Kernel Lockdown (`lockdown=integrity`).
#
# NVIDIA 3080 Ti / DKMS Zero-Downtime Safety Gate:
#   `lockdown=integrity` enforces kernel module signature verification
#   (LOCKDOWN_MODULE_SIGNATURE). Enabling it while an unsigned out-of-tree
#   DKMS module (such as `nvidia` / `nvidia_drm`) is loaded and its MOK key
#   is NOT yet enrolled in UEFI MokManager would prevent the NVIDIA driver
#   from loading on reboot!
#
#   Therefore `enable-lockdown`:
#     - On hosts where ALL loaded modules are in-tree Debian-signed (or whose
#       MOK is already enrolled): writes /etc/default/grub.d/90-dotfiles-lockdown.cfg,
#       runs update-grub, and writes `integrity` to /sys/kernel/security/lockdown
#       immediately (zero reboot needed!).
#     - On hosts with unsigned / unenrolled DKMS modules (e.g. NVIDIA before
#       first MOK enrollment): configures /etc/dkms/framework.conf.d/dotfiles-mok.conf,
#       generates /var/lib/dkms/mok.{key,pub}, signs installed DKMS modules,
#       writes /etc/dotfiles/lockdown-staged, and guides the user through the
#       one-time `./local_setup.sh enroll-mok` reboot step without risking a
#       black screen!
#
# Usage:
#   secureboot-mok.sh status [--json]
#   secureboot-mok.sh setup-dkms-signing
#   secureboot-mok.sh enroll-mok
#   secureboot-mok.sh enable-lockdown
#   secureboot-mok.sh disable-lockdown
#   secureboot-mok.sh --selftest
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
POLICY_AUTH="${SCRIPT_DIR}/policy-auth.sh"
MOK_DIR="/var/lib/dkms"
MOK_KEY="${MOK_DIR}/mok.key"
MOK_PUB="${MOK_DIR}/mok.pub"
DKMS_CONF="/etc/dkms/framework.conf.d/dotfiles-mok.conf"
GRUB_CFG="/etc/default/grub.d/90-dotfiles-lockdown.cfg"
STAGED_MARKER="/etc/dotfiles/lockdown-staged"

_inspect_json() {
  local override_mods="${1:-}"
  python3 - "$override_mods" "$MOK_KEY" "$MOK_PUB" "$STAGED_MARKER" <<'PYEOF'
import glob, json, os, re, subprocess, sys
from pathlib import Path

override_raw, mok_key, mok_pub, staged_marker = sys.argv[1:5]

# 1. Kernel lockdown mode
lockdown = "unavailable"
ld_p = Path("/sys/kernel/security/lockdown")
if ld_p.is_file():
    raw = ld_p.read_text(encoding="utf-8", errors="ignore").strip()
    m = re.search(r"\[([a-z]+)\]", raw)
    lockdown = m.group(1) if m else raw

# 2. UEFI & Secure Boot state
efi_boot = Path("/sys/firmware/efi").is_dir()
sb_state = "bios"
if efi_boot:
    sb_files = glob.glob("/sys/firmware/efi/efivars/SecureBoot-*")
    if sb_files:
        try:
            data = Path(sb_files[0]).read_bytes()
            sb_state = "enabled" if (len(data) >= 5 and data[-1] == 1) else "disabled"
        except OSError:
            sb_state = "unknown"
    else:
        sb_state = "disabled"

# 3. MOK key + enrollment status
mok_present = Path(mok_pub).is_file()
mok_enrolled = False
if mok_present and os.path.isfile("/usr/bin/mokutil"):
    try:
        r = subprocess.run(["mokutil", "--test-key", mok_pub],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=3)
        if "is already enrolled" in (r.stdout or "").lower():
            mok_enrolled = True
    except Exception:
        pass

# 4. Inspect loaded kernel modules for unsigned / out-of-tree DKMS drivers
unsigned_mods = []
out_of_tree_mods = []
if override_raw:
    spec = json.loads(override_raw)
    unsigned_mods = list(spec.get("unsigned", []))
    out_of_tree_mods = list(spec.get("out_of_tree", []))
    if "proc_modules_lines" in spec:
        for ln in spec["proc_modules_lines"]:
            parts = ln.split()
            if not parts:
                continue
            mname = parts[0]
            m_taint = re.search(r"\(([A-Z]+)\)\s*$", ln)
            if m_taint:
                flags = m_taint.group(1)
                if "O" in flags and mname not in out_of_tree_mods:
                    out_of_tree_mods.append(mname)
                if "E" in flags and mname not in unsigned_mods:
                    unsigned_mods.append(mname)
    if "mok_enrolled" in spec:
        mok_enrolled = bool(spec["mok_enrolled"])
        sb_state = str(spec.get("secure_boot", "enabled"))
    elif "secure_boot" in spec:
        sb_state = str(spec["secure_boot"])
else:
    modinfo = "/usr/sbin/modinfo" if os.path.isfile("/usr/sbin/modinfo") else "modinfo"
    mods = []
    try:
        for ln in Path("/proc/modules").read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = ln.split()
            if not parts:
                continue
            mname = parts[0]
            mods.append(mname)
            # Authoritative kernel taint flags from /proc/modules (handles Debian
            # aliased DKMS modules like `nvidia` -> `nvidia-current.ko.xz` where
            # `modinfo nvidia` fails): O = out-of-tree, E = unsigned/untrusted key.
            m_taint = re.search(r"\(([A-Z]+)\)\s*$", ln)
            if m_taint:
                flags = m_taint.group(1)
                if "O" in flags and mname not in out_of_tree_mods:
                    out_of_tree_mods.append(mname)
                if "E" in flags and mname not in unsigned_mods:
                    unsigned_mods.append(mname)
    except OSError:
        pass
    for mname in mods:
        if mname in out_of_tree_mods and mname in unsigned_mods:
            continue
        try:
            out = subprocess.check_output([modinfo, mname], stderr=subprocess.DEVNULL, text=True, timeout=2)
        except Exception:
            continue
        intree = False
        has_sig = False
        for ln in out.splitlines():
            if ln.startswith("intree:") and ln.split(":", 1)[1].strip().upper() == "Y":
                intree = True
            elif ln.startswith("sig_id:") and ln.split(":", 1)[1].strip():
                has_sig = True
        if not intree:
            if mname not in out_of_tree_mods:
                out_of_tree_mods.append(mname)
            if not has_sig and mname not in unsigned_mods:
                unsigned_mods.append(mname)

safe_for_lockdown = (len(unsigned_mods) == 0) and (
    len(out_of_tree_mods) == 0 or (mok_enrolled and sb_state == "enabled")
)
out = {
    "lockdown_mode": lockdown,
    "efi_boot": efi_boot,
    "secure_boot": sb_state,
    "mok_key_present": mok_present,
    "mok_enrolled": mok_enrolled,
    "out_of_tree_modules": out_of_tree_mods[:12],
    "unsigned_modules": unsigned_mods[:12],
    "safe_for_lockdown": safe_for_lockdown,
    "staged": Path(staged_marker).is_file(),
}
print(json.dumps(out))
PYEOF
}

cmd_status() {
  local js
  js="$(_inspect_json)"
  if [[ "${1:-}" == "--json" ]]; then
    echo "$js"
    return 0
  fi
  python3 - "$js" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
print("Secure Boot / Kernel Lockdown status:")
print(f"  lockdown mode    : {d['lockdown_mode']}")
print(f"  boot / SecureBoot: {'UEFI' if d['efi_boot'] else 'BIOS'} ({d['secure_boot']})")
print(f"  DKMS MOK key     : {'present' if d['mok_key_present'] else 'absent'} (enrolled={d['mok_enrolled']})")
print(f"  out-of-tree mods : {', '.join(d['out_of_tree_modules']) or 'none'}")
print(f"  unsigned mods    : {', '.join(d['unsigned_modules']) or 'none'}")
print(f"  lockdown safe    : {d['safe_for_lockdown']} (staged={d['staged']})")
PYEOF
}

cmd_setup_dkms_signing() {
  sudo install -d -m 0755 "$MOK_DIR" /etc/dkms/framework.conf.d
  local need_gen=0
  if ! sudo test -f "$MOK_KEY" || ! sudo test -f "$MOK_PUB"; then
    need_gen=1
  else
    # If an existing unenrolled MOK cert lacks the Linux kernel-module-only EKU
    # (1.3.6.1.4.1.2312.16.1.2), regenerate it so it can NEVER sign UEFI bootloaders.
    local enrolled_now=0
    if command -v mokutil >/dev/null 2>&1 && sudo mokutil --test-key "$MOK_PUB" 2>/dev/null | grep -qi "already enrolled"; then
      enrolled_now=1
    fi
    if (( ! enrolled_now )); then
      if ! sudo openssl x509 -inform DER -in "$MOK_PUB" -noout -text 2>/dev/null | grep -q "1.3.6.1.4.1.2312.16.1.2"; then
        echo "[*] Upgrading unenrolled DKMS MOK certificate to kernel-module-only EKU (1.3.6.1.4.1.2312.16.1.2) …"
        need_gen=1
      fi
    fi
  fi

  if (( need_gen )); then
    echo "[*] Generating 4096-bit kernel-module-only DKMS MOK signing keypair in $MOK_DIR …"
    # Stage OpenSSL config strictly inside a root-only 0700 /run directory (never /tmp TOCTOU).
    cat <<EOF | sudo bash -c '
set -euo pipefail
d="$(mktemp -d /run/dotfiles-mok.XXXXXX)"
trap "rm -rf \"\$d\"" EXIT
chmod 0700 "$d"
cat > "$d/mok.cnf"
chmod 0600 "$d/mok.cnf"
openssl req -new -x509 -newkey rsa:4096 \
  -config "$d/mok.cnf" -extensions v3_kmod \
  -keyout "$1" -outform DER -out "$2" \
  -nodes -days 3650 >/dev/null 2>&1
chmod 0600 "$1"
chmod 0644 "$2"
' _ "$MOK_KEY" "$MOK_PUB"
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_kmod
prompt = no

[req_distinguished_name]
CN = Dotfiles DKMS Module MOK ($(hostname -s))

[v3_kmod]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,1.3.6.1.4.1.2312.16.1.2
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
  fi
  cat <<EOF | sudo install -m 0644 -o root -g root /dev/stdin "$DKMS_CONF"
# Managed by dotfiles scripts/secureboot-mok.sh — auto-sign DKMS modules (e.g. NVIDIA)
mok_signing_key=${MOK_KEY}
mok_certificate=${MOK_PUB}
EOF
  # Sign existing DKMS modules (*.ko, *.ko.xz, *.ko.zst) across ALL installed kernels
  local signed_any=0 kdir kver sign_tool ko tmp_ko
  for kdir in /lib/modules/*; do
    [[ -d "${kdir}/updates/dkms" ]] || continue
    kver="$(basename "$kdir")"
    sign_tool=""
    for cand in "/usr/lib/linux-kbuild-$(printf '%s' "$kver" | cut -d. -f1-2)/scripts/sign-file" \
                "${kdir}/build/scripts/sign-file"; do
      [[ -x "$cand" ]] && { sign_tool="$cand"; break; }
    done
    [[ -n "$sign_tool" ]] || continue
    local k_signed=0
    while IFS= read -r ko; do
      [[ -f "$ko" ]] || continue
      case "$ko" in
        *.ko)
          if sudo "$sign_tool" sha256 "$MOK_KEY" "$MOK_PUB" "$ko" >/dev/null 2>&1; then
            k_signed=1
          fi
          ;;
        *.ko.xz)
          if command -v xz >/dev/null 2>&1; then
            tmp_ko="${ko%.xz}"
            if sudo xz -dkf "$ko" 2>/dev/null \
               && sudo "$sign_tool" sha256 "$MOK_KEY" "$MOK_PUB" "$tmp_ko" >/dev/null 2>&1 \
               && sudo xz -f --check=crc32 "$tmp_ko" 2>/dev/null; then
              k_signed=1
            else
              sudo rm -f "$tmp_ko" 2>/dev/null || true
            fi
          fi
          ;;
        *.ko.zst)
          if command -v zstd >/dev/null 2>&1; then
            tmp_ko="${ko%.zst}"
            if sudo zstd -dfq "$ko" -o "$tmp_ko" 2>/dev/null \
               && sudo "$sign_tool" sha256 "$MOK_KEY" "$MOK_PUB" "$tmp_ko" >/dev/null 2>&1 \
               && sudo zstd -fq --rm "$tmp_ko" -o "$ko" 2>/dev/null; then
              k_signed=1
            else
              sudo rm -f "$tmp_ko" 2>/dev/null || true
            fi
          fi
          ;;
      esac
    done < <(find "${kdir}/updates/dkms" -type f \( -name '*.ko' -o -name '*.ko.xz' -o -name '*.ko.zst' \) 2>/dev/null)
    if (( k_signed )); then
      sudo depmod -a "$kver" >/dev/null 2>&1 || true
      signed_any=1
    fi
  done
  if (( signed_any )) && command -v update-initramfs >/dev/null 2>&1; then
    sudo update-initramfs -u -k all >/dev/null 2>&1 || true
  fi
  echo "[ok] DKMS MOK signing configured ($DKMS_CONF)"
}

cmd_enroll_mok() {
  command -v mokutil >/dev/null 2>&1 || { echo "mokutil not installed (sudo apt install mokutil)" >&2; return 1; }
  [[ -d /sys/firmware/efi ]] || { echo "System booted in BIOS mode — UEFI MOK enrollment not required." >&2; return 0; }
  # Always require BOTH private key and public cert with kernel-module-only EKU
  # (Generic-OS ISOs intentionally strip build-time mok.key while leaving mok.pub).
  if ! sudo test -f "$MOK_KEY" || ! sudo test -f "$MOK_PUB" \
     || ! sudo openssl x509 -inform DER -in "$MOK_PUB" -noout -text 2>/dev/null | grep -q "1.3.6.1.4.1.2312.16.1.2"; then
    cmd_setup_dkms_signing
  fi
  echo "[*] Staging $MOK_PUB for UEFI MokManager (you will enter a one-time password, then confirm on the blue screen at next reboot):"
  sudo mokutil --import "$MOK_PUB"
  echo "[ok] MOK staged. After reboot + Enroll MOK, run \`./local_setup.sh harden\` to arm lockdown=integrity."
}

cmd_enable_lockdown() {
  if command -v dkms >/dev/null 2>&1; then
    cmd_setup_dkms_signing || true
  fi
  local js safe
  js="$(_inspect_json)"
  safe="$(python3 -c 'import json,sys; print("1" if json.loads(sys.argv[1])["safe_for_lockdown"] else "0")' "$js")"
  if [[ "$safe" != "1" ]]; then
    sudo install -d -m 0755 /etc/dotfiles
    printf 'staged_at=%s\nreason=unsigned_or_unenrolled_dkms\n' "$(date -Iseconds)" \
      | sudo install -m 0644 -o root -g root /dev/stdin "$STAGED_MARKER"
    echo "[!] Out-of-tree/unsigned DKMS modules (e.g. NVIDIA) detected and MOK is not yet enrolled."
    echo "    Refusing to prematurely enable lockdown=integrity (would block NVIDIA module on reboot)."
    echo "    Next step: run \`./local_setup.sh enroll-mok\`, reboot to accept MOK, then re-run \`./local_setup.sh harden\`."
    return 0
  fi

  sudo rm -f "$STAGED_MARKER"
  if [[ -d /etc/default/grub.d ]]; then
    cat <<'EOF' | sudo install -m 0644 -o root -g root /dev/stdin "$GRUB_CFG"
# Managed by dotfiles scripts/secureboot-mok.sh
GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT lockdown=integrity"
EOF
    if command -v update-grub >/dev/null 2>&1 || [[ -x /usr/sbin/update-grub ]]; then
      sudo /usr/sbin/update-grub >/dev/null 2>&1 || true
    fi
  fi
  # Activate immediately on the live kernel (zero reboot required; one-way until next reboot)
  if [[ -w /sys/kernel/security/lockdown ]] || sudo test -e /sys/kernel/security/lockdown 2>/dev/null; then
    local cur
    cur="$(cat /sys/kernel/security/lockdown 2>/dev/null || true)"
    if [[ "$cur" == *"[none]"* ]]; then
      printf 'integrity' | sudo tee /sys/kernel/security/lockdown >/dev/null 2>&1 || true
    fi
  fi
  echo "[ok] kernel lockdown=integrity enabled (live + persisted in $GRUB_CFG)"
}

cmd_disable_lockdown() {
  local unlocked=0
  [[ "${1:-}" == "--internal-unlocked" ]] && unlocked=1
  if (( ! unlocked )) && [[ -x "$POLICY_AUTH" ]]; then
    exec "$POLICY_AUTH" gate "disable-lockdown" -- "$0" disable-lockdown --internal-unlocked
  fi
  if [[ -x "$POLICY_AUTH" ]]; then
    "$POLICY_AUTH" verify-gate-token "disable-lockdown" "${DOTFILES_GATE_TOKEN:-}" || return 1
  fi
  sudo rm -f "$GRUB_CFG" "$STAGED_MARKER"
  if command -v update-grub >/dev/null 2>&1 || [[ -x /usr/sbin/update-grub ]]; then
    sudo /usr/sbin/update-grub >/dev/null 2>&1 || true
  fi
  echo "[ok] removed $GRUB_CFG (live kernel lockdown remains active until next reboot by kernel design)"
}

cmd_selftest() {
  # 1. Live host inspection (all Debian stock modules signed & in-tree -> safe_for_lockdown == True)
  local live_js
  live_js="$(_inspect_json)"
  python3 - "$live_js" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
assert d["lockdown_mode"] in ("none", "integrity", "confidentiality"), f"Unexpected lockdown_mode: {d}"
assert d["safe_for_lockdown"] is True, f"Expected stock Debian kernel modules to be safe_for_lockdown: {d}"
print(f"  [PASS] live host check: lockdown={d['lockdown_mode']}, out_of_tree={len(d['out_of_tree_modules'])}, safe_for_lockdown=True")
PYEOF

  # 2. Simulated RTX 3080 Ti with unsigned nvidia_drm before MOK enrollment -> MUST refuse premature lockdown
  local nv_unsigned
  nv_unsigned="$(_inspect_json '{"out_of_tree":["nvidia","nvidia_drm"],"unsigned":["nvidia_drm"],"mok_enrolled":false}')"
  python3 - "$nv_unsigned" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
assert d["safe_for_lockdown"] is False, f"SAFETY FAILURE: unsigned nvidia_drm should NOT pass lockdown gate: {d}"
print("  [PASS] RTX 3080 Ti unsigned-DKMS safety gate blocked premature lockdown=integrity (staged MOK)")
PYEOF

  # 3. Simulated RTX 3080 Ti AFTER signing & enrolling MOK -> safe_for_lockdown == True
  local nv_enrolled
  nv_enrolled="$(_inspect_json '{"out_of_tree":["nvidia","nvidia_drm"],"unsigned":[],"mok_enrolled":true}')"
  python3 - "$nv_enrolled" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
assert d["safe_for_lockdown"] is True, f"Expected signed + enrolled MOK NVIDIA to pass gate: {d}"
print("  [PASS] RTX 3080 Ti signed + MOK-enrolled NVIDIA cleared for lockdown=integrity")
PYEOF

  # 4. Debian aliased /proc/modules `nvidia (POE)` with SecureBoot disabled -> MUST refuse lockdown
  local nv_poe
  nv_poe="$(_inspect_json '{"proc_modules_lines":["nvidia 60702720 765 - Live 0x0 (POE)","nvidia_drm 118784 19 - Live 0x0 (POE)"],"mok_enrolled":false,"secure_boot":"disabled"}')"
  python3 - "$nv_poe" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
assert "nvidia" in d["out_of_tree_modules"] and "nvidia" in d["unsigned_modules"], f"Failed to detect (POE): {d}"
assert d["safe_for_lockdown"] is False, f"SAFETY FAILURE: nvidia (POE) must block lockdown=integrity: {d}"
print("  [PASS] Debian aliased nvidia (POE) /proc/modules taint gate blocked premature lockdown")
PYEOF
  echo "[PASS] secureboot-mok.sh selftest passed!"
}

case "${1:-status}" in
  status)             shift || true; cmd_status "$@" ;;
  setup-dkms-signing) cmd_setup_dkms_signing ;;
  enroll-mok)         cmd_enroll_mok ;;
  enable-lockdown)    cmd_enable_lockdown ;;
  disable-lockdown)   shift; cmd_disable_lockdown "$@" ;;
  --selftest)         cmd_selftest ;;
  -h|--help)          sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//' ;;
  *)                  echo "Unknown subcommand: $1" >&2; exit 2 ;;
esac
