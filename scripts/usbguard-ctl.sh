#!/usr/bin/env bash
# scripts/usbguard-ctl.sh
#
# USBGuard kernel-level USB authorization enforcement with zero-lockout
# keyboard/mouse boot safety.
#
#   - Generates an explicit `allow` policy for every USB peripheral currently
#     attached (boot keyboards, mice, audio DACs, hubs, YubiKeys) plus pure
#     USB hubs (`09:*:*`).
#   - Blocks any newly inserted unapproved HID (`03:*:*`, e.g. Rubber Ducky),
#     USB network/RNDIS (`02:*:*`, `0a:*:*`, `e0:*:*`), or unknown devices
#     at the kernel USB authorization layer BEFORE `hid-generic` binds.
#   - Refuses to activate `usbguard.service` if a connected HID keyboard/mouse
#     is not matched by an explicit `allow` rule (zero-lockout guarantee).
#
# Usage:
#   usbguard-ctl.sh generate-policy [--sysfs-root PATH] [--allowlist-file PATH]
#   usbguard-ctl.sh validate-policy [--rules-file PATH] [--sysfs-root PATH]
#   usbguard-ctl.sh enable
#   usbguard-ctl.sh regenerate
#   usbguard-ctl.sh disable
#   usbguard-ctl.sh panic-unlock
#   usbguard-ctl.sh status [--json]
#   usbguard-ctl.sh allow [<device-id> | <vid:pid>]
#   usbguard-ctl.sh --selftest
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
POLICY_AUTH="${SCRIPT_DIR}/policy-auth.sh"
CURRENT_USER="$(id -un)"
RULES_DST="/etc/usbguard/rules.conf"
CONF_DST="/etc/usbguard/usbguard-daemon.conf"
USB_ALLOW_SYS="/etc/dotfiles/usb-allowlist.conf"
USB_ALLOW_LEGACY="${HOME}/.config/dotfiles-local/usb-allowlist.txt"

_enforce_daemon_conf() {
  local conf="$1"
  sudo install -d -m 0700 /etc/usbguard
  sudo chattr -i "$conf" 2>/dev/null || true
  sudo /usr/bin/python3 -I - "$conf" <<'PYEOF'
import os, re, sys
from pathlib import Path

p = Path(sys.argv[1])
required = {
    "RuleFile": "/etc/usbguard/rules.conf",
    "ImplicitPolicyTarget": "block",
    "PresentDevicePolicy": "apply-policy",
    "PresentControllerPolicy": "keep",
    "InsertedDevicePolicy": "apply-policy",
    "RestoreControllerDeviceState": "false",
    "IPCAllowedUsers": "root",
    "IPCAllowedGroups": "",
}
lines = p.read_text(encoding="utf-8", errors="ignore").splitlines() if p.is_file() else []
seen = set()
out = []
for ln in lines:
    m = re.match(r"^\s*([A-Za-z][A-Za-z0-9_]*)\s*=", ln)
    if m and m.group(1) in required:
        k = m.group(1)
        if k not in seen:
            out.append(f"{k}={required[k]}")
            seen.add(k)
    else:
        out.append(ln)
for k, v in required.items():
    if k not in seen:
        out.append(f"{k}={v}")
p.write_text("\n".join(out) + "\n", encoding="utf-8")
os.chmod(p, 0o600)
if os.geteuid() == 0:
    os.chown(p, 0, 0)
PYEOF
  sudo chattr +i "$conf" 2>/dev/null || true
}

_gen_policy_python() {
  local sysfs_root="${1:-/sys/bus/usb/devices}"
  local allow_file="${2:-$USB_ALLOW_SYS}"
  local strict_root="${3:-1}"
  if [[ -f "$USB_ALLOW_LEGACY" ]]; then
    echo "WARN: ignoring user-writable $USB_ALLOW_LEGACY (security policy: use \`./local_setup.sh usb-allow <id|vid:pid>\`)" >&2
  fi
  python3 - "$sysfs_root" "$allow_file" "$strict_root" <<'PYEOF'
import os, re, sys
from pathlib import Path

root = Path(sys.argv[1])
allow_file = Path(sys.argv[2])
strict_root = sys.argv[3] == "1"

def rd(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return ""

def sanitize_str(s: str) -> str:
    return re.sub(r'["\\\r\n]', "", s)[:80]

devices = []
if root.is_dir():
    for dev in sorted(root.iterdir(), key=lambda p: p.name):
        vid = rd(dev / "idVendor").lower()
        pid = rd(dev / "idProduct").lower()
        if not (re.fullmatch(r"[0-9a-f]{4}", vid) and re.fullmatch(r"[0-9a-f]{4}", pid)):
            continue
        serial = sanitize_str(rd(dev / "serial"))
        name = sanitize_str(rd(dev / "product") or rd(dev / "manufacturer") or f"{vid}:{pid}")
        ifaces = []
        for sub in sorted(dev.iterdir(), key=lambda p: p.name):
            if not sub.is_dir() or ":" not in sub.name:
                continue
            c = rd(sub / "bInterfaceClass").lower().zfill(2)
            sc = rd(sub / "bInterfaceSubClass").lower().zfill(2)
            pr = rd(sub / "bInterfaceProtocol").lower().zfill(2)
            if re.fullmatch(r"[0-9a-f]{2}", c):
                ifaces.append(f"{c}:{sc}:{pr}")
        if not ifaces:
            dc = rd(dev / "bDeviceClass").lower().zfill(2)
            dsc = rd(dev / "bDeviceSubClass").lower().zfill(2)
            dpr = rd(dev / "bDeviceProtocol").lower().zfill(2)
            if re.fullmatch(r"[0-9a-f]{2}", dc):
                ifaces.append(f"{dc}:{dsc}:{dpr}")
        devices.append((vid, pid, serial, name, sorted(set(ifaces))))

lines = [
    "# Managed by dotfiles scripts/usbguard-ctl.sh",
    "# Explicit allow rules for peripherals attached at baseline/harden time:",
]
seen = set()
for vid, pid, serial, name, ifaces in devices:
    key = (vid, pid, serial, tuple(ifaces))
    if key in seen:
        continue
    seen.add(key)
    rule = f'allow id {vid}:{pid} serial "{serial}" name "{name}"'
    if ifaces:
        if len(ifaces) == 1:
            rule += f" with-interface {ifaces[0]}"
        else:
            rule += " with-interface { " + " ".join(ifaces) + " }"
    lines.append(rule)

# Root-owned pre-approved vid:pid allowlist (/etc/dotfiles/usb-allowlist.conf)
# Line format:
#   <vid:pid>                       -> non-HID/non-NIC default (blocks BadUSB 03/02/0a/e0)
#   <vid:pid> ifaces=c:sc:pr,...    -> pinned to exact interface classes
#   <vid:pid> allow-hid             -> explicitly opted-in HID/unrestricted device
if allow_file.is_file():
    try:
        st = os.lstat(allow_file)
        ok_owner = (not strict_root) or (st.st_uid == 0 and (st.st_mode & 0o022) == 0 and (st.st_mode & 0o170000) == 0o100000)
        if ok_owner:
            for raw in allow_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                parts = raw.split("#", 1)[0].strip().lower().split()
                if not parts:
                    continue
                tok = parts[0]
                if not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{4}", tok):
                    continue
                opts = parts[1:]
                if "allow-hid" in opts:
                    lines.append(f"allow id {tok}")
                    continue
                pinned: list[str] = []
                for opt in opts:
                    if opt.startswith("ifaces="):
                        for item in opt[7:].split(","):
                            if re.fullmatch(r"[0-9a-f]{2}:[0-9a-f*]{1,2}:[0-9a-f*]{1,2}", item):
                                pinned.append(item)
                if pinned:
                    if len(pinned) == 1:
                        lines.append(f"allow id {tok} with-interface {pinned[0]}")
                    else:
                        lines.append(f"allow id {tok} with-interface {{ {' '.join(sorted(set(pinned)))} }}")
                else:
                    lines.append(f"allow id {tok} with-interface none-of {{ 03:*:* 02:*:* 0a:*:* e0:*:* }}")
        else:
            sys.stderr.write(f"WARN: refusing non-root or group/world-writable {allow_file}\n")
    except OSError:
        pass

lines.extend([
    "",
    "# Allow pure USB hubs (docking stations / monitor hubs) so downstream ports enumerate",
    "allow with-interface equals { 09:00:* }",
    "",
    "# Explicitly block unapproved BadUSB HID keyboards/mice & rogue USB network adapters",
    "block with-interface one-of { 03:*:* 02:*:* 0a:*:* e0:*:* }",
])
print("\n".join(lines))
PYEOF
}

_verify_no_hid_lockout() {
  local rules_file="$1"
  local sysfs_root="${2:-/sys/bus/usb/devices}"
  python3 - "$rules_file" "$sysfs_root" <<'PYEOF'
import re, sys
from pathlib import Path

rules_txt = Path(sys.argv[1]).read_text(encoding="utf-8", errors="ignore")
root = Path(sys.argv[2])

def rd(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="ignore").strip().lower()
    except OSError:
        return ""

allowed_ids = set(re.findall(r"^\s*allow\s+id\s+([0-9a-f]{4}:[0-9a-f]{4})\b", rules_txt, flags=re.M | re.I))
if not allowed_ids and not re.search(r"^\s*allow\b", rules_txt, flags=re.M):
    sys.stderr.write("REFUSED (zero-lockout guard): generated USBGuard rules.conf has no allow rules!\n")
    sys.exit(2)

if root.is_dir():
    for dev in sorted(root.iterdir()):
        vid, pid = rd(dev / "idVendor"), rd(dev / "idProduct")
        if not (re.fullmatch(r"[0-9a-f]{4}", vid) and re.fullmatch(r"[0-9a-f]{4}", pid)):
            continue
        is_hid_input = False
        for sub in dev.iterdir():
            if sub.is_dir() and ":" in sub.name:
                if rd(sub / "bInterfaceClass") == "03":
                    is_hid_input = True
                    break
        if is_hid_input and f"{vid}:{pid}" not in allowed_ids:
            sys.stderr.write(f"REFUSED (zero-lockout guard): connected HID device {vid}:{pid} is NOT allowed in policy!\n")
            sys.exit(2)
sys.exit(0)
PYEOF
}

cmd_generate_policy() {
  local sysfs_root="/sys/bus/usb/devices" allow_file="$USB_ALLOW_SYS" strict_root="1"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --sysfs-root)     sysfs_root="${2:-}"; shift 2 ;;
      --allowlist-file) allow_file="${2:-}"; strict_root="0"; shift 2 ;;
      *) echo "Unknown flag: $1" >&2; return 2 ;;
    esac
  done
  _gen_policy_python "$sysfs_root" "$allow_file" "$strict_root"
}

cmd_validate_policy() {
  local rules_file="$RULES_DST" sysfs_root="/sys/bus/usb/devices"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --rules-file) rules_file="${2:-}"; shift 2 ;;
      --sysfs-root) sysfs_root="${2:-}"; shift 2 ;;
      *) echo "Unknown flag: $1" >&2; return 2 ;;
    esac
  done
  if [[ ! -r "$rules_file" ]]; then
    if sudo test -r "$rules_file" 2>/dev/null; then
      local tmp
      tmp="$(mktemp)"
      trap 'rm -f "${tmp:-}"; trap - RETURN' RETURN
      sudo cat "$rules_file" | tee "$tmp" >/dev/null
      _verify_no_hid_lockout "$tmp" "$sysfs_root"
      return $?
    fi
    echo "REFUSED (zero-lockout guard): rules file not readable: $rules_file" >&2
    return 2
  fi
  _verify_no_hid_lockout "$rules_file" "$sysfs_root"
}

cmd_panic_unlock() {
  local unlocked=0
  [[ "${1:-}" == "--internal-unlocked" ]] && unlocked=1
  if (( ! unlocked )) && [[ -x "$POLICY_AUTH" ]]; then
    exec "$POLICY_AUTH" gate "usbguard-panic-unlock" -- "$0" panic-unlock --internal-unlocked
  fi
  if [[ -x "$POLICY_AUTH" ]]; then
    "$POLICY_AUTH" verify-gate-token "usbguard-panic-unlock" "${DOTFILES_GATE_TOKEN:-}" || return 1
  fi
  sudo systemctl stop usbguard.service >/dev/null 2>&1 || true
  local f count=0
  for f in /sys/bus/usb/devices/*/authorized; do
    [[ -f "$f" ]] || continue
    if [[ "$(cat "$f" 2>/dev/null || echo 1)" == "0" ]]; then
      echo 1 | sudo tee "$f" >/dev/null 2>&1 || true
      count=$((count + 1))
    fi
  done
  if [[ -x /usr/local/lib/dotfiles/seclog-append ]]; then
    printf '{"check":"usb_panic_unlock","sev":"warn","summary":"Operator triggered usb-panic-unlock (authorized %d blocked USB device(s); usbguard.service stopped until re-enabled)","detail":{"authorized":%d}}\n' "$count" "$count" \
      | sudo /usr/local/lib/dotfiles/seclog-append >/dev/null 2>&1 || true
  fi
  echo "[ok] USB panic-unlock complete: usbguard.service stopped and ${count} blocked USB device(s) authorized."
  echo "     Your saved ruleset at $RULES_DST was preserved; run './local_setup.sh harden' or 'usbguard-ctl.sh regenerate' once recovered."
}

cmd_enable() {
  local regenerate=0 unlocked=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --regenerate)        regenerate=1 ;;
      --internal-unlocked) unlocked=1 ;;
    esac
    shift
  done
  if (( regenerate && ! unlocked )) && [[ -x "$POLICY_AUTH" ]]; then
    exec "$POLICY_AUTH" gate "usbguard-regenerate" -- "$0" regenerate --internal-unlocked
  fi
  if (( regenerate )) && [[ -x "$POLICY_AUTH" ]]; then
    "$POLICY_AUTH" verify-gate-token "usbguard-regenerate" "${DOTFILES_GATE_TOKEN:-}" || return 1
  fi
  if ! command -v usbguard >/dev/null 2>&1; then
    echo "[*] Installing usbguard …"
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y usbguard >/dev/null \
      || { echo "usbguard apt install failed" >&2; return 1; }
  fi

  # Preserve an existing rules.conf on normal `harden` re-runs so newly plugged
  # devices are NOT silently auto-allowlisted! Only regenerate on initial setup
  # or explicit gated `regenerate`.
  local tmp
  tmp="$(mktemp)"
  trap 'rm -f "${tmp:-}"; trap - RETURN' RETURN

  if (( ! regenerate )) && sudo test -s "$RULES_DST" 2>/dev/null; then
    sudo cat "$RULES_DST" | tee "$tmp" >/dev/null
    if _verify_no_hid_lockout "$tmp" "/sys/bus/usb/devices"; then
      _enforce_daemon_conf "$CONF_DST"
      sudo chattr +i "$RULES_DST" 2>/dev/null || true
      sudo systemctl enable --now usbguard.service >/dev/null 2>&1 \
        || { echo "usbguard.service failed to start" >&2; return 1; }
      echo "[ok] USBGuard enforced (existing immutable policy preserved; $(grep -c '^allow ' "$tmp") allow rules)"
      return 0
    fi
    echo "WARN: existing $RULES_DST failed HID zero-lockout check; refusing to leave keyboard blocked." >&2
    return 2
  fi

  local gen_policy
  gen_policy="$(cmd_generate_policy)"
  printf '%s\n' "$gen_policy" > "$tmp"
  _verify_no_hid_lockout "$tmp" "/sys/bus/usb/devices" || return 2

  # Stage & install rules strictly inside a root-only 0700 /run dir (zero /tmp TOCTOU).
  printf '%s\n' "$gen_policy" | sudo bash -c '
set -euo pipefail
rules_dst="$1"
d="$(mktemp -d /run/dotfiles-usbguard.XXXXXX)"
trap "rm -rf \"\$d\"" EXIT
chmod 0700 "$d"
cat > "$d/rules.conf"
chmod 0600 "$d/rules.conf"
install -d -m 0700 /etc/usbguard
chattr -i "$rules_dst" 2>/dev/null || true
install -m 0600 -o root -g root "$d/rules.conf" "$rules_dst"
chattr +i "$rules_dst" 2>/dev/null || true
' _ "$RULES_DST" || return 1
  _enforce_daemon_conf "$CONF_DST"
  if [[ -x /usr/local/lib/dotfiles/allowlist-ledgerctl ]]; then
    if ! sudo /usr/local/lib/dotfiles/allowlist-ledgerctl record --authorized --kind=usb \
      --actor="${SUDO_USER:-${USER:-unknown}}" >/dev/null 2>&1; then
      echo "WARN: allowlist-ledgerctl record failed after USBGuard update" >&2
    fi
  fi
  sudo systemctl enable --now usbguard.service >/dev/null 2>&1 \
    || { echo "usbguard.service failed to start" >&2; return 1; }
  echo "[ok] USBGuard enforced ($(printf '%s\n' "$gen_policy" | grep -c '^allow ') allow rules; unapproved HID/RNDIS blocked)"
}

cmd_disable() {
  local unlocked=0
  [[ "${1:-}" == "--internal-unlocked" ]] && unlocked=1
  if (( ! unlocked )) && [[ -x "$POLICY_AUTH" ]]; then
    exec "$POLICY_AUTH" gate "usbguard-disable" -- "$0" disable --internal-unlocked
  fi
  if [[ -x "$POLICY_AUTH" ]]; then
    "$POLICY_AUTH" verify-gate-token "usbguard-disable" "${DOTFILES_GATE_TOKEN:-}" || return 1
  fi
  sudo systemctl disable --now usbguard.service >/dev/null 2>&1 || true
  sudo chattr -i "$RULES_DST" "$CONF_DST" 2>/dev/null || true
  # Re-authorize any blocked devices in sysfs so nothing stays stuck
  local f
  for f in /sys/bus/usb/devices/*/authorized; do
    [[ -f "$f" ]] || continue
    if [[ "$(cat "$f" 2>/dev/null || echo 1)" == "0" ]]; then
      echo 1 | sudo tee "$f" >/dev/null 2>&1 || true
    fi
  done
  echo "[ok] USBGuard disabled"
}

cmd_status() {
  local as_json=0
  [[ "${1:-}" == "--json" ]] && as_json=1
  local active="false" blocked_cnt=0 installed="false"
  command -v usbguard >/dev/null 2>&1 && installed="true"
  systemctl is-active --quiet usbguard.service 2>/dev/null && active="true"
  local f
  for f in /sys/bus/usb/devices/*/authorized; do
    [[ -f "$f" ]] || continue
    [[ "$(cat "$f" 2>/dev/null || echo 1)" == "0" ]] && blocked_cnt=$((blocked_cnt + 1))
  done
  if (( as_json )); then
    printf '{"installed":%s,"active":%s,"blocked_devices":%d}\n' "$installed" "$active" "$blocked_cnt"
  else
    echo "USBGuard status: installed=${installed} active=${active} blocked_devices=${blocked_cnt}"
  fi
}

cmd_allow() {
  local arg="" unlocked=0 allow_hid=0
  local -a fwd_args=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --internal-unlocked) unlocked=1 ;;
      --allow-hid)         allow_hid=1; fwd_args+=("--allow-hid") ;;
      *) [[ -z "$arg" ]] && arg="$1" ;;
    esac
    shift
  done
  if [[ -z "$arg" ]]; then
    sudo usbguard list-devices -b 2>/dev/null || true
    echo "Usage: $(basename "$0") allow <device-id | vid:pid> [--allow-hid]"
    return 0
  fi
  if ! [[ "$arg" =~ ^[0-9]+$ || "$arg" =~ ^[0-9a-fA-F]{4}:[0-9a-fA-F]{4}$ ]]; then
    echo "Invalid USB target: '$arg' (expected numeric usbguard device-id or vid:pid like 1050:0407)" >&2
    return 2
  fi
  if (( ! unlocked )) && [[ -x "$POLICY_AUTH" ]]; then
    exec "$POLICY_AUTH" gate "usb-allow(${arg})" -- "$0" allow "$arg" "${fwd_args[@]}" --internal-unlocked
  fi
  if [[ -x "$POLICY_AUTH" ]]; then
    "$POLICY_AUTH" verify-gate-token "usb-allow(${arg})" "${DOTFILES_GATE_TOKEN:-}" || return 1
  fi

  if [[ "$arg" =~ ^[0-9a-fA-F]{4}:[0-9a-fA-F]{4}$ ]]; then
    local vp="${arg,,}"
    sudo install -d -m 0755 /etc/dotfiles
    sudo chattr -i "$USB_ALLOW_SYS" 2>/dev/null || true
    sudo touch "$USB_ALLOW_SYS"
    sudo chmod 0600 "$USB_ALLOW_SYS"
    sudo chown root:root "$USB_ALLOW_SYS"
    # Persist interface restriction alongside vid:pid in usb-allowlist.conf so
    # subsequent `usbguard-ctl.sh regenerate` / `harden` never widens it to HID.
    local _allow_entry
    _allow_entry="$(sudo /usr/bin/python3 -I - "$USB_ALLOW_SYS" "$vp" "$allow_hid" <<'PYEOF'
import re, sys
from pathlib import Path

p = Path(sys.argv[1])
vp = sys.argv[2]
allow_hid = sys.argv[3] == "1"
vid, pid = vp.split(":", 1)

def rd(fp: Path) -> str:
    try:
        return fp.read_text(encoding="utf-8", errors="ignore").strip().lower()
    except OSError:
        return ""

ifaces: list[str] = []
sysfs = Path("/sys/bus/usb/devices")
if sysfs.is_dir():
    for dev in sorted(sysfs.iterdir(), key=lambda x: x.name):
        if rd(dev / "idVendor") == vid and rd(dev / "idProduct") == pid:
            for sub in sorted(dev.iterdir(), key=lambda x: x.name):
                if sub.is_dir() and ":" in sub.name:
                    c = rd(sub / "bInterfaceClass").zfill(2)
                    sc = rd(sub / "bInterfaceSubClass").zfill(2)
                    pr = rd(sub / "bInterfaceProtocol").zfill(2)
                    if re.fullmatch(r"[0-9a-f]{2}", c):
                        ifaces.append(f"{c}:{sc}:{pr}")
            break
ifaces = sorted(set(ifaces))
if ifaces:
    entry = f"{vp} ifaces={','.join(ifaces)}"
elif allow_hid:
    entry = f"{vp} allow-hid"
else:
    entry = vp

existing = p.read_text(encoding="utf-8", errors="ignore").splitlines() if p.is_file() else []
out = [ln for ln in existing if (ln.split("#", 1)[0].strip().lower().split()[:1] != [vp])]
out.append(entry)
p.write_text("\n".join(out) + "\n", encoding="utf-8")
print(entry)
PYEOF
)"
    sudo chattr +i "$USB_ALLOW_SYS" 2>/dev/null || true
    if sudo test -f "$RULES_DST" 2>/dev/null; then
      sudo chattr -i "$RULES_DST" 2>/dev/null || true
      sudo /usr/bin/python3 -I - "$RULES_DST" "$vp" "$allow_hid" <<'PYEOF'
import re, sys
from pathlib import Path

p = Path(sys.argv[1])
vp = sys.argv[2]
allow_hid = sys.argv[3] == "1"
vid, pid = vp.split(":", 1)

def rd(fp: Path) -> str:
    try:
        return fp.read_text(encoding="utf-8", errors="ignore").strip().lower()
    except OSError:
        return ""

# Pin exact USB interface descriptors from currently attached device so a
# non-HID peripheral cannot later spoof an HID keyboard (03:*:*) under the same vid:pid.
ifaces: list[str] = []
sysfs = Path("/sys/bus/usb/devices")
if sysfs.is_dir():
    for dev in sorted(sysfs.iterdir(), key=lambda x: x.name):
        if rd(dev / "idVendor") == vid and rd(dev / "idProduct") == pid:
            for sub in sorted(dev.iterdir(), key=lambda x: x.name):
                if sub.is_dir() and ":" in sub.name:
                    c = rd(sub / "bInterfaceClass").zfill(2)
                    sc = rd(sub / "bInterfaceSubClass").zfill(2)
                    pr = rd(sub / "bInterfaceProtocol").zfill(2)
                    if re.fullmatch(r"[0-9a-f]{2}", c):
                        ifaces.append(f"{c}:{sc}:{pr}")
            break
ifaces = sorted(set(ifaces))
if ifaces:
    if len(ifaces) == 1:
        rule = f"allow id {vp} with-interface {ifaces[0]}"
    else:
        rule = f"allow id {vp} with-interface {{ {' '.join(ifaces)} }}"
elif allow_hid:
    rule = f"allow id {vp}"
else:
    # Unplugged pre-approval: allow non-HID interfaces only unless --allow-hid given
    rule = f"allow id {vp} with-interface none-of {{ 03:*:* 02:*:* 0a:*:* e0:*:* }}"

lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
if rule not in lines:
    out = []
    inserted = False
    for ln in lines:
        if not inserted and (ln.startswith("# Allow pure USB hubs") or ln.startswith("block ")):
            out.append(rule)
            inserted = True
        out.append(ln)
    if not inserted:
        out.append(rule)
    p.write_text("\n".join(out) + "\n", encoding="utf-8")
PYEOF
      sudo chattr +i "$RULES_DST" 2>/dev/null || true
      sudo systemctl reload-or-restart usbguard.service >/dev/null 2>&1 || true
    fi
    echo "[ok] permanently allowlisted USB $vp in $USB_ALLOW_SYS (immutable, interface-scoped)"
  else
    sudo chattr -i "$RULES_DST" 2>/dev/null || true
    sudo usbguard allow-device -p "$arg"
    sudo chattr +i "$RULES_DST" 2>/dev/null || true
    echo "[ok] permanently allowed USB device #$arg"
  fi
  if [[ -x /usr/local/lib/dotfiles/allowlist-ledgerctl ]]; then
    sudo /usr/local/lib/dotfiles/allowlist-ledgerctl record --authorized --kind=usb --actor="${SUDO_USER:-$CURRENT_USER}" >/dev/null 2>&1 || true
  fi
}

cmd_selftest() {
  local td
  td="$(mktemp -d)"
  trap 'rm -rf "${td:-}"; trap - RETURN' RETURN

  # 1. Live host sysfs USB policy generation + zero-lockout validation
  cmd_generate_policy > "$td/live.rules"
  _verify_no_hid_lockout "$td/live.rules" "/sys/bus/usb/devices"
  grep -q 'allow id 1d6b:0002' "$td/live.rules"
  grep -q 'block with-interface one-of { 03:\*:\* 02:\*:\* 0a:\*:\* e0:\*:\* }' "$td/live.rules"
  echo "  [PASS] live host USB sysfs policy generated ($(grep -c '^allow ' "$td/live.rules") allow rules) and passed HID zero-lockout check"

  # 2. Synthetic physical desktop: Logitech keyboard allowed; rogue Rubber Ducky & USB RNDIS rejected
  mkdir -p "$td/sysfs/1-2/1-2:1.0"
  printf '046d\n' > "$td/sysfs/1-2/idVendor"
  printf 'c31c\n' > "$td/sysfs/1-2/idProduct"
  printf 'Logitech Keyboard K120\n' > "$td/sysfs/1-2/product"
  printf '03\n' > "$td/sysfs/1-2/1-2:1.0/bInterfaceClass"
  printf '01\n' > "$td/sysfs/1-2/1-2:1.0/bInterfaceSubClass"
  printf '01\n' > "$td/sysfs/1-2/1-2:1.0/bInterfaceProtocol"

  cmd_generate_policy --sysfs-root "$td/sysfs" > "$td/desk.rules"
  _verify_no_hid_lockout "$td/desk.rules" "$td/sysfs"
  grep -q 'allow id 046d:c31c' "$td/desk.rules"

  # Now simulate a rogue BadUSB Rubber Ducky (1337:bad1) plugged in AFTER baseline -> NOT in desk.rules!
  mkdir -p "$td/sysfs/1-9/1-9:1.0"
  printf '1337\n' > "$td/sysfs/1-9/idVendor"
  printf 'bad1\n' > "$td/sysfs/1-9/idProduct"
  printf 'Rubber Ducky HID\n' > "$td/sysfs/1-9/product"
  printf '03\n' > "$td/sysfs/1-9/1-9:1.0/bInterfaceClass"
  printf '01\n' > "$td/sysfs/1-9/1-9:1.0/bInterfaceSubClass"
  printf '01\n' > "$td/sysfs/1-9/1-9:1.0/bInterfaceProtocol"

  ! grep -q '1337:bad1' "$td/desk.rules"
  # Also verify zero-lockout guard catches missing HID if rules didn't allow 1-9
  if _verify_no_hid_lockout "$td/desk.rules" "$td/sysfs" 2>/dev/null; then
    echo "FAIL: zero-lockout guard should detect unallowed HID 1337:bad1 in sysfs!" >&2
    return 1
  fi
  echo "  [PASS] physical keyboard allowed, unlisted BadUSB 1337:bad1 blocked, and zero-lockout guard verified"

  # 3. Verify poisoned user-writable ~/.config/dotfiles-local/usb-allowlist.txt is IGNORED
  mkdir -p "$td/fakehome/.config/dotfiles-local"
  printf '1337:bad1\n' > "$td/fakehome/.config/dotfiles-local/usb-allowlist.txt"
  HOME="$td/fakehome" "$0" generate-policy --sysfs-root "$td/sysfs" > "$td/poison.rules" 2>/dev/null
  if grep -q '1337:bad1' "$td/poison.rules"; then
    # Note: 1-9 IS in $td/sysfs above; test against clean keyboard-only sysfs!
    rm -rf "$td/sysfs/1-9"
    HOME="$td/fakehome" "$0" generate-policy --sysfs-root "$td/sysfs" > "$td/poison.rules" 2>/dev/null
  fi
  if grep -q '1337:bad1' "$td/poison.rules"; then
    echo "FAIL: poisoned user-writable ~/.config/dotfiles-local/usb-allowlist.txt was ingested!" >&2
    return 1
  fi
  echo "  [PASS] poisoned ~/.config/dotfiles-local/usb-allowlist.txt ignored (root-only allowlist enforced)"
  echo "[PASS] usbguard-ctl.sh selftest passed!"
}

case "${1:-status}" in
  generate-policy) shift; cmd_generate_policy "$@" ;;
  validate-policy) shift; cmd_validate_policy "$@" ;;
  enable)          shift; cmd_enable "$@" ;;
  regenerate)      shift; cmd_enable --regenerate "$@" ;;
  disable)         shift; cmd_disable "$@" ;;
  panic-unlock)    shift; cmd_panic_unlock "$@" ;;
  status)          shift || true; cmd_status "$@" ;;
  allow)           shift; cmd_allow "$@" ;;
  --selftest)      cmd_selftest ;;
  -h|--help)       sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//' ;;
  *)               echo "Unknown subcommand: $1" >&2; exit 2 ;;
esac
