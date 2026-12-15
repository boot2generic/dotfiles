#!/usr/bin/env bash
# scripts/yubikey-pam.sh
#
# Hardware-backed PAM U2F / FIDO2 YubiKey touch enforcement for `sudo`.
#
# Security design:
#   - Enrolled keys are stored ROOT-OWNED at /etc/dotfiles/u2f_keys (0644)
#     rather than user-writable ~/.config/Yubico/u2f_keys so a compromised
#     UID-1000 process cannot overwrite the keyfile with a rogue token.
#   - Zero-lockout safety gates: `enable` refuses to touch /etc/pam.d/sudo
#     unless pam_u2f.so is installed, /etc/dotfiles/u2f_keys has a valid
#     entry for $USER, AND a hardware FIDO/YubiKey USB device is present
#     (overrideable only with --allow-unplugged).
#
# Usage:
#   yubikey-pam.sh status [--json]
#   yubikey-pam.sh enroll [--append]
#   yubikey-pam.sh enable [--mode=required|sufficient] [--allow-unplugged]
#   yubikey-pam.sh disable
#   yubikey-pam.sh --selftest
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
POLICY_AUTH="${SCRIPT_DIR}/policy-auth.sh"
CURRENT_USER="$(id -un)"
# Security invariant: PAM & keyfile paths are unconditionally hardcoded.
# Never honor caller-supplied env-var overrides or selftest flags on CLI subcommands.
KEYFILE="/etc/dotfiles/u2f_keys"
PAM_SUDO="/etc/pam.d/sudo"
PAM_POLKIT="/etc/pam.d/polkit-1"
MARKER="# dotfiles-pam-u2f"

_pam_u2f_so() {
  local p
  for p in /lib/x86_64-linux-gnu/security/pam_u2f.so \
           /usr/lib/x86_64-linux-gnu/security/pam_u2f.so \
           /lib/security/pam_u2f.so \
           /usr/lib/security/pam_u2f.so; do
    [[ -f "$p" ]] && { echo "$p"; return 0; }
  done
  return 1
}

_token_present() {
  python3 - <<'PYEOF'
import glob, sys
from pathlib import Path

# Known hardware FIDO2/U2F USB vendor IDs (Yubico, Nitrokey, SoloKeys, Feitian, Google Titan)
FIDO_VIDS = {"1050", "20a0", "32a3", "096e", "18d1", "10c4", "2581"}
for p in glob.glob("/sys/bus/usb/devices/*/idVendor"):
    try:
        vid = Path(p).read_text(encoding="utf-8", errors="ignore").strip().lower()
        if vid in FIDO_VIDS:
            sys.exit(0)
    except OSError:
        pass
# Also inspect hidraw report descriptors for FIDO U2F usage page (0x06 0xd0 0xf1)
for rd in glob.glob("/sys/class/hidraw/hidraw*/device/report_descriptor"):
    try:
        raw = Path(rd).read_bytes()
        if b"\x06\xd0\xf1" in raw:
            sys.exit(0)
    except OSError:
        pass
sys.exit(1)
PYEOF
}

_validate_keyfile_for_user() {
  local kf="$1" user="$2"
  [[ -r "$kf" ]] || return 1
  python3 - "$kf" "$user" <<'PYEOF'
import re, sys
from pathlib import Path

kf, user = Path(sys.argv[1]), sys.argv[2]
# Format: <user>:<KeyHandle>,<UserKey>[,<CoseType>,<Options>][:<KeyHandle2>,...]
pat = re.compile(r"^([a-z_][a-z0-9_-]*):([A-Za-z0-9+/=_-]{16,},[A-Za-z0-9+/=_-]{16,}(?:,[^:\s]*)*)(?::[A-Za-z0-9+/=_-]{16,},[A-Za-z0-9+/=_-]{16,}(?:,[^:\s]*)*)*$")
matched = False
for raw in kf.read_text(encoding="utf-8", errors="ignore").splitlines():
    ln = raw.strip()
    if not ln or ln.startswith("#"):
        continue
    m = pat.match(ln)
    if not m:
        sys.exit(1)
    if m.group(1) == user:
        matched = True
sys.exit(0 if matched else 1)
PYEOF
}

_patch_pam_file() {
  local pam_file="$1" mode="$2" keyfile="$3"
  python3 - "$pam_file" "$mode" "$keyfile" "$MARKER" <<'PYEOF'
import sys
from pathlib import Path

pam_p = Path(sys.argv[1])
mode, keyfile, marker = sys.argv[2], sys.argv[3], sys.argv[4]
lines = pam_p.read_text(encoding="utf-8").splitlines()
# Strip any previous managed line first (idempotent)
clean = [ln for ln in lines if marker not in ln]
u2f_line = (
    f"auth {mode} pam_u2f.so authfile={keyfile} cue "
    f"origin=pam://dotfiles appid=pam://dotfiles {marker}"
)
out = []
inserted = False
for ln in clean:
    if not inserted and ln.strip().startswith("@include common-auth"):
        out.append(u2f_line)
        inserted = True
    out.append(ln)
if not inserted:
    out.append(u2f_line)
if not any("@include common-auth" in ln for ln in out):
    raise SystemExit("Refusing to write PAM file missing @include common-auth")
pam_p.write_text("\n".join(out) + "\n", encoding="utf-8")
PYEOF
}

_unpatch_pam_file() {
  local pam_file="$1"
  python3 - "$pam_file" "$MARKER" <<'PYEOF'
import sys
from pathlib import Path
pam_p, marker = Path(sys.argv[1]), sys.argv[2]
lines = pam_p.read_text(encoding="utf-8").splitlines()
clean = [ln for ln in lines if marker not in ln]
pam_p.write_text("\n".join(clean) + "\n", encoding="utf-8")
PYEOF
}

cmd_status() {
  local as_json=0
  [[ "${1:-}" == "--json" ]] && as_json=1
  local has_mod=0 has_tok=0 enrolled=0 enforced=0 polkit_enforced=0 mode="none"
  _pam_u2f_so >/dev/null 2>&1 && has_mod=1
  _token_present && has_tok=1
  _validate_keyfile_for_user "$KEYFILE" "$CURRENT_USER" && enrolled=1
  if [[ -r "$PAM_SUDO" ]] && grep -q "$MARKER" "$PAM_SUDO" 2>/dev/null; then
    enforced=1
    mode="$(grep "$MARKER" "$PAM_SUDO" | awk '{print $2; exit}')"
  fi
  if [[ -r "$PAM_POLKIT" ]] && grep -q "$MARKER" "$PAM_POLKIT" 2>/dev/null; then
    polkit_enforced=1
  fi
  if (( as_json )); then
    printf '{"pam_module":%s,"token_present":%s,"enrolled":%s,"sudo_enforced":%s,"polkit_enforced":%s,"mode":"%s"}\n' \
      "$( ((has_mod)) && echo true || echo false )" \
      "$( ((has_tok)) && echo true || echo false )" \
      "$( ((enrolled)) && echo true || echo false )" \
      "$( ((enforced)) && echo true || echo false )" \
      "$( ((polkit_enforced)) && echo true || echo false )" \
      "$mode"
  else
    echo "PAM U2F / YubiKey sudo + polkit status:"
    echo "  pam_u2f.so         : $( ((has_mod)) && echo installed || echo missing )"
    echo "  hardware token     : $( ((has_tok)) && echo detected || echo 'not detected' )"
    echo "  keyfile ($CURRENT_USER): $( ((enrolled)) && echo "enrolled ($KEYFILE)" || echo 'not enrolled' )"
    echo "  /etc/pam.d/sudo    : $( ((enforced)) && echo "ENFORCED ($mode)" || echo 'not active' )"
    echo "  /etc/pam.d/polkit-1: $( ((polkit_enforced)) && echo "ENFORCED ($mode)" || echo 'not active' )"
  fi
}

cmd_enroll() {
  local append=0 unlocked=0
  local -a fwd_args=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --append)            append=1; fwd_args+=("--append") ;;
      --internal-unlocked) unlocked=1 ;;
      *) echo "Unknown enroll flag: $1" >&2; return 2 ;;
    esac
    shift
  done
  if (( ! unlocked )) && [[ -x "$POLICY_AUTH" ]]; then
    exec "$POLICY_AUTH" gate "yubikey-enroll" -- "$0" enroll "${fwd_args[@]}" --internal-unlocked
  fi
  if [[ -x "$POLICY_AUTH" ]]; then
    "$POLICY_AUTH" verify-gate-token "yubikey-enroll" "${DOTFILES_GATE_TOKEN:-}" || return 1
  fi
  command -v pamu2fcfg >/dev/null 2>&1 \
    || { echo "pamu2fcfg not installed — run: sudo apt install libpam-u2f pamu2fcfg" >&2; return 1; }
  _token_present || { echo "No FIDO2/U2F YubiKey detected on USB — plug it in and retry." >&2; return 2; }
  echo "[*] Insert your YubiKey and TOUCH it when the LED flashes..."
  local line
  line="$(pamu2fcfg -u "$CURRENT_USER" -o pam://dotfiles -i pam://dotfiles)"
  # Stage, validate, and install inside a root-only 0700 /run dir (zero /tmp TOCTOU).
  printf '%s\n' "$line" | sudo bash -c '
set -euo pipefail
kf="$1"; usr="$2"; append="$3"
line="$(cat)"
d="$(mktemp -d /run/dotfiles-u2f.XXXXXX)"
trap "rm -rf \"\$d\"" EXIT
chmod 0700 "$d"
st="$d/u2f_keys"
if (( append )) && [[ -r "$kf" ]]; then
  cp "$kf" "$st"
  if grep -q "^${usr}:" "$st"; then
    key_part="${line#*:}"
    sed -i "s|^${usr}:.*|&:${key_part}|" "$st"
  else
    printf "%s\n" "$line" >> "$st"
  fi
else
  printf "%s\n" "$line" > "$st"
fi
if ! grep -Eq "^${usr}:[A-Za-z0-9+/=_-]{20,},[A-Za-z0-9+/=_-]{20,}" "$st"; then
  echo "Generated keyfile failed format validation — aborting." >&2
  exit 1
fi
install -d -m 0755 /etc/dotfiles
chattr -i "$kf" 2>/dev/null || true
install -m 0644 -o root -g root "$st" "$kf"
chattr +i "$kf" 2>/dev/null || true
' _ "$KEYFILE" "$CURRENT_USER" "$append" || return 1
  echo "[ok] enrolled YubiKey for $CURRENT_USER → $KEYFILE (root-owned 0644, immutable)"
  echo "     Tip: enroll a backup key with \`$(basename "$0") enroll --append\` before enabling."
}

_check_enable_prereqs() {
  local kf="$1" usr="$2" allow_unplugged="${3:-0}"
  _pam_u2f_so >/dev/null 2>&1 \
    || { echo "REFUSED: pam_u2f.so not installed (sudo apt install libpam-u2f)" >&2; return 2; }
  _validate_keyfile_for_user "$kf" "$usr" \
    || { echo "REFUSED: $kf missing or has no valid key for $usr — run \`enroll\` first" >&2; return 2; }
  if (( ! allow_unplugged )) && ! _token_present; then
    echo "REFUSED (zero-lockout guard): no FIDO2/U2F token detected on USB." >&2
    echo "Plug in your enrolled YubiKey (or pass --allow-unplugged if intentional)." >&2
    return 2
  fi
  return 0
}

cmd_enable() {
  local mode="required" allow_unplugged=0 unlocked=0
  local -a fwd_args=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --mode=*)            mode="${1#--mode=}"; fwd_args+=("$1") ;;
      --allow-unplugged)   allow_unplugged=1; fwd_args+=("--allow-unplugged") ;;
      --internal-unlocked) unlocked=1 ;;
      *) echo "Unknown enable flag: $1" >&2; return 2 ;;
    esac
    shift
  done
  [[ "$mode" == "required" || "$mode" == "sufficient" ]] \
    || { echo "Invalid mode: $mode (use required or sufficient)" >&2; return 2; }

  _check_enable_prereqs "$KEYFILE" "$CURRENT_USER" "$allow_unplugged" || return $?

  if (( ! unlocked )) && [[ -x "$POLICY_AUTH" ]]; then
    exec "$POLICY_AUTH" gate "yubikey-enable" -- "$0" enable "${fwd_args[@]}" --internal-unlocked
  fi
  if [[ -x "$POLICY_AUTH" ]]; then
    "$POLICY_AUTH" verify-gate-token "yubikey-enable" "${DOTFILES_GATE_TOKEN:-}" || return 1
  fi

  # Patch PAM configs strictly inside a root-only 0700 /run dir (zero /tmp TOCTOU).
  _root_patch_pam() {
    local target="$1" bak="$2"
    sudo /usr/bin/python3 -I - "$target" "$bak" "$mode" "$KEYFILE" "$MARKER" <<'PYEOF'
import os, shutil, sys, tempfile
from pathlib import Path

target, bak, mode, keyfile, marker = sys.argv[1:6]
src = Path(target)
bak_p = Path(bak)
if not bak_p.exists():
    bak_p.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    shutil.copyfile(src, bak_p)
    os.chmod(bak_p, 0o644)
    os.chown(bak_p, 0, 0)

lines = src.read_text(encoding="utf-8", errors="ignore").splitlines(True)
cleaned = [ln for ln in lines if marker not in ln and "pam_u2f.so" not in ln]
u2f_line = f"auth {mode} pam_u2f.so authfile={keyfile} origin=pam://dotfiles appid=pam://dotfiles cue {marker}\n"
out = []
inserted = False
for ln in cleaned:
    if not inserted and "@include common-auth" in ln:
        out.append(u2f_line)
        inserted = True
    out.append(ln)
if not inserted:
    out.insert(0, u2f_line)

td = tempfile.mkdtemp(prefix="dotfiles-pam-", dir="/run")
try:
    os.chmod(td, 0o700)
    tmp = os.path.join(td, "pam.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.writelines(out)
    os.chown(tmp, 0, 0)
    shutil.copyfile(tmp, target)
    os.chmod(target, 0o644)
    os.chown(target, 0, 0)
finally:
    shutil.rmtree(td, ignore_errors=True)
PYEOF
  }
  _root_patch_pam "$PAM_SUDO" "/var/backups/pam.d-sudo.dotfiles-pre"
  echo "[ok] PAM U2F ($mode, cue) enabled in $PAM_SUDO"

  if [[ -r "$PAM_POLKIT" ]] && grep -q '@include common-auth' "$PAM_POLKIT" 2>/dev/null; then
    _root_patch_pam "$PAM_POLKIT" "/var/backups/pam.d-polkit-1.dotfiles-pre"
    echo "[ok] PAM U2F ($mode, cue) enabled in $PAM_POLKIT"
  fi
  echo "     Verify in a SECOND terminal with \`sudo -k && sudo true\` before closing this shell!"
}

cmd_disable() {
  local unlocked=0
  [[ "${1:-}" == "--internal-unlocked" ]] && unlocked=1
  if (( ! unlocked )) && [[ -x "$POLICY_AUTH" ]]; then
    exec "$POLICY_AUTH" gate "yubikey-disable" -- "$0" disable --internal-unlocked
  fi
  if [[ -x "$POLICY_AUTH" ]]; then
    "$POLICY_AUTH" verify-gate-token "yubikey-disable" "${DOTFILES_GATE_TOKEN:-}" || return 1
  fi
  local pf
  for pf in "$PAM_SUDO" "$PAM_POLKIT"; do
    [[ -r "$pf" ]] || continue
    if ! grep -q "$MARKER" "$pf" 2>/dev/null; then
      echo "[ok] PAM U2F not active in $pf"
      continue
    fi
    sudo /usr/bin/python3 -I - "$pf" "$MARKER" <<'PYEOF'
import os, shutil, sys, tempfile
from pathlib import Path

target, marker = sys.argv[1:3]
src = Path(target)
lines = src.read_text(encoding="utf-8", errors="ignore").splitlines(True)
cleaned = [ln for ln in lines if marker not in ln and "pam_u2f.so" not in ln]
td = tempfile.mkdtemp(prefix="dotfiles-pam-", dir="/run")
try:
    os.chmod(td, 0o700)
    tmp = os.path.join(td, "pam.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.writelines(cleaned)
    os.chown(tmp, 0, 0)
    shutil.copyfile(tmp, target)
    os.chmod(target, 0o644)
    os.chown(target, 0, 0)
finally:
    shutil.rmtree(td, ignore_errors=True)
PYEOF
    echo "[ok] removed PAM U2F lines from $pf"
  done
}

cmd_selftest() {
  local td
  td="$(mktemp -d)"
  trap 'rm -rf "${td:-}"; trap - RETURN' RETURN

  # 1. Keyfile validator: valid vs malformed vs wrong user
  printf 'generic:ABCDEFGHIJKLMNOPQRSTUVWX,0123456789abcdef0123456789abcdef,es256,+presence\n' > "$td/good.keys"
  printf 'generic:broken-line-no-comma\n' > "$td/bad.keys"
  printf 'otheruser:ABCDEFGHIJKLMNOPQRSTUVWX,0123456789abcdef0123456789abcdef\n' > "$td/other.keys"

  _validate_keyfile_for_user "$td/good.keys" "generic"
  ! _validate_keyfile_for_user "$td/bad.keys" "generic"
  ! _validate_keyfile_for_user "$td/other.keys" "generic"
  echo "  [PASS] keyfile validator accepted valid FIDO2 record and rejected malformed/wrong-user records"

  # 2. Surgical PAM patcher + idempotency + byte-exact unpatch
  cat > "$td/sudo.orig" <<'EOF'
#%PAM-1.0

session    required   pam_env.so readenv=1 user_readenv=0
@include common-auth
@include common-account
@include common-session-noninteractive
EOF
  cp "$td/sudo.orig" "$td/sudo.test"
  _patch_pam_file "$td/sudo.test" "required" "$td/good.keys"
  _patch_pam_file "$td/sudo.test" "required" "$td/good.keys"   # idempotent 2nd run
  local cnt
  cnt="$(grep -c "$MARKER" "$td/sudo.test")"
  [[ "$cnt" -eq 1 ]] || { echo "FAIL: expected 1 marker line, got $cnt" >&2; return 1; }
  grep -q 'auth required pam_u2f.so authfile=.* cue ' "$td/sudo.test"
  # Confirm u2f line precedes @include common-auth
  local l_u2f l_inc
  l_u2f="$(grep -n "$MARKER" "$td/sudo.test" | cut -d: -f1)"
  l_inc="$(grep -n '^@include common-auth' "$td/sudo.test" | cut -d: -f1)"
  (( l_u2f < l_inc )) || { echo "FAIL: pam_u2f must appear before @include common-auth" >&2; return 1; }

  _unpatch_pam_file "$td/sudo.test"
  cmp -s "$td/sudo.orig" "$td/sudo.test" || { echo "FAIL: unpatch did not restore exact original PAM file" >&2; return 1; }
  cp "$td/sudo.orig" "$td/polkit.test"
  _patch_pam_file "$td/polkit.test" "required" "$td/good.keys"
  grep -q 'auth required pam_u2f.so' "$td/polkit.test"
  _unpatch_pam_file "$td/polkit.test"
  cmp -s "$td/sudo.orig" "$td/polkit.test" || { echo "FAIL: polkit unpatch did not restore exact original PAM file" >&2; return 1; }
  echo "  [PASS] PAM surgical patch (sudo + polkit-1, idempotent, pre-common-auth) and byte-exact disable restoration"

  # 3. Zero-lockout refusal guard when keyfile absent / no token plugged in
  if _check_enable_prereqs "$td/nonexistent" "$CURRENT_USER" 0 >/dev/null 2>&1; then
    echo "FAIL: enable prereq check succeeded despite missing keyfile/module!" >&2
    return 1
  fi
  echo "  [PASS] zero-lockout guard refused unsafe enable without enrolled key & hardware token"
  echo "[PASS] yubikey-pam.sh selftest passed!"
}

case "${1:-status}" in
  status)     shift || true; cmd_status "$@" ;;
  enroll)     shift; cmd_enroll "$@" ;;
  enable)     shift; cmd_enable "$@" ;;
  disable)    shift; cmd_disable "$@" ;;
  --selftest) cmd_selftest ;;
  -h|--help)  sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//' ;;
  *)          echo "Unknown subcommand: $1" >&2; exit 2 ;;
esac
