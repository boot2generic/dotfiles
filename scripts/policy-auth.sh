#!/usr/bin/env bash
# scripts/policy-auth.sh
#
# Step-up interactive authorization gate, offline-passphrase Ed25519 policy seal,
# and ext4 immutable (`chattr +i`) file guard for security-relaxing dotfiles
# operations (`lan-allow`, `usb-allow`, `unharden`, `yubikey-disable`, etc.).
#
# Threat-model protections:
#   1. Requires an interactive controlling terminal (/dev/tty) — blocks headless,
#      background, cron, daemon, and agent RCE from invoking policy relaxations.
#   2. Destroys cached sudo tickets (`sudo -k`) before AND after execution.
#   3. Directly invokes libpam.so.0 (`pam_start("sudo", owner_user)`) over
#      /dev/tty when EUID == 0 (root) or when broad NOPASSWD is active — because
#      /etc/pam.d/sudo has NO pam_rootok.so, even root (uid=0) must provide the
#      owner's password AND physical YubiKey touch (pam_u2f.so when enrolled).
#      Honest threat-model note: a kernel-level rootkit or full root process with
#      access to the user's live TTY could still attempt to hijack/patch local
#      verification; real defense-in-depth combines this gate with Secure Boot +
#      lockdown=integrity, hardware FIDO2/U2F, and off-box log/key verification.
#   4. Optional offline-passphrase Ed25519 Policy Key (`enroll-key`): encrypts
#      the Ed25519 private key at /etc/dotfiles/policy.key.enc (PKCS#8 AES-256-CBC
#      with scrypt KDF via OpenSSL fd pipe, never on argv or decrypted on disk)
#      and signs a canonical 15-entry SHA-256 manifest into /etc/dotfiles/policy.sig.
#      Unauthenticated root cannot forge policy.sig without knowing the offline
#      Policy Passphrase, and health.py verifies the signature against live
#      critfile-hashes every 5s.
#   5. Applies `chattr +i` to /etc/dotfiles/*, /etc/nftables.d/dotfiles-egress.nft,
#      /etc/sysctl.d/90-dotfiles-hardening.conf, and /etc/usbguard/*.conf to block
#      capability-bounded root edits. Package-managed /etc/pam.d/*, /etc/sudoers,
#      and /etc/audit/rules.d/dotfiles.rules are NOT set +i so apt/dpkg security
#      upgrades never fail; they remain sealed by policy.sig, critfile-hashes, and
#      auditd -k policy_tamper.
#   6. One-time root-owned gate token (/run/dotfiles-gate/token.<rand>): child
#      policy tools refuse raw `--internal-unlocked` unless verified via
#      `policy-auth.sh verify-gate-token <action> <token>`.
#
# Usage:
#   policy-auth.sh gate <action> -- <command...>
#   policy-auth.sh verify-gate-token <action> <token>
#   policy-auth.sh enroll-key
#   policy-auth.sh reseal
#   policy-auth.sh verify-seal [--json]
#   policy-auth.sh disable-key
#   policy-auth.sh lock-files
#   policy-auth.sh unlock-files
#   policy-auth.sh status [--json]
#   policy-auth.sh --selftest
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# Security invariant: production paths are unconditionally hardcoded.
# Never honor caller-supplied env-var overrides for POLICY_DIR, SEAL_ROOT,
# GATE_TOKEN_DIR, or HARDENED_MARKER on production subcommands.
POLICY_DIR="/etc/dotfiles"
HARDENED_MARKER="/etc/dotfiles-hardened"
SEAL_ROOT=""
GATE_TOKEN_DIR="/run/dotfiles-gate"
PRIV_KEY="${POLICY_DIR}/policy.key.enc"
PUB_KEY="${POLICY_DIR}/policy.pub"
SIG_FILE="${POLICY_DIR}/policy.sig"
FPR_FILE="${HOME}/.local/state/dotfiles/policy-pubkey.fpr"

# Exact canonical 18-entry list (sorted lexicographically; MUST match health.py
# and /usr/local/lib/dotfiles/critfile-hashes).
SEALED_POLICY_FILES=(
  "/etc/apparmor.d/dotfiles-sandboxed-viewers"
  "/etc/audit/rules.d/dotfiles.rules"
  "/etc/dotfiles/allowlist-anchor.state"
  "/etc/dotfiles/collector-hashes.sha256"
  "/etc/dotfiles/ebpf-guard.env"
  "/etc/dotfiles/trusted-lan.conf"
  "/etc/dotfiles/u2f_keys"
  "/etc/dotfiles/usb-allowlist.conf"
  "/etc/nftables.d/dotfiles-egress.nft"
  "/etc/pam.d/common-auth"
  "/etc/pam.d/polkit-1"
  "/etc/pam.d/sudo"
  "/etc/sudoers"
  "/etc/sysctl.d/90-dotfiles-hardening.conf"
  "/etc/systemd/system/dotfiles-ebpf-guard.service"
  "/etc/usbguard/rules.conf"
  "/etc/usbguard/usbguard-daemon.conf"
  "SUDOERS_D:/etc/sudoers.d"
)

# Files locked with ext4 chattr +i (excludes package-managed /etc/pam.d/*,
# /etc/sudoers, /etc/apparmor.d/*, and /etc/audit/rules.d/dotfiles.rules so
# apt/dpkg security upgrades never break).
IMMUTABLE_FILES=(
  "/etc/dotfiles/allowlist-anchor.state"
  "/etc/dotfiles/collector-hashes.sha256"
  "/etc/dotfiles/ebpf-guard.env"
  "/etc/dotfiles/trusted-lan.conf"
  "/etc/dotfiles/usb-allowlist.conf"
  "/etc/dotfiles/u2f_keys"
  "/etc/nftables.d/dotfiles-egress.nft"
  "/etc/sysctl.d/90-dotfiles-hardening.conf"
  "/etc/usbguard/rules.conf"
  "/etc/usbguard/usbguard-daemon.conf"
)

_as_root() {
  if (( EUID == 0 )); then
    "$@"
  else
    sudo "$@"
  fi
}

_require_tty() {
  if ! ( exec 3<>/dev/tty ) 2>/dev/null; then
    echo "REFUSED [dotfiles policy gate]: interactive /dev/tty required (headless/non-interactive execution blocked)." >&2
    return 1
  fi
  return 0
}

_mint_gate_token() {
  local action="$1"
  local tok
  tok="$(/usr/bin/python3 -I -c 'import secrets; print(secrets.token_hex(32))')"
  local now
  now="$(date +%s)"
  _as_root /usr/bin/python3 -I - "$GATE_TOKEN_DIR" "$tok" "$action" "$now" <<'PYEOF'
import os, stat, sys
tdir, tok, action, now_s = sys.argv[1:5]
os.makedirs(tdir, mode=0o700, exist_ok=True)
os.chmod(tdir, 0o700)
if os.geteuid() == 0:
    os.chown(tdir, 0, 0)
path = os.path.join(tdir, f"token.{tok}")
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
try:
    os.write(fd, f"{action}\n{now_s}\n".encode("utf-8"))
finally:
    os.close(fd)
if os.geteuid() == 0:
    os.chown(path, 0, 0)
PYEOF
  printf '%s\n' "$tok"
}

_cleanup_gate_token() {
  local tok="${1:-}"
  [[ "$tok" =~ ^[0-9a-f]{64}$ ]] || return 0
  local tf="${GATE_TOKEN_DIR}/token.${tok}"
  _as_root rm -f "$tf" 2>/dev/null || true
}

_verify_gate_token_py() {
  local tdir="$1" tok="$2" expected="$3" allow_unpriv_selftest="${4:-0}"
  /usr/bin/python3 -I - "$tdir" "$tok" "$expected" "$allow_unpriv_selftest" <<'PYEOF'
import os, stat, sys, time
tdir, tok, expected, allow_st = sys.argv[1:5]
try:
    dst = os.lstat(tdir)
    if not stat.S_ISDIR(dst.st_mode) or (dst.st_mode & 0o077) != 0:
        sys.exit(1)
    if allow_st != "1" and dst.st_uid != 0:
        sys.exit(1)
    path = os.path.join(tdir, f"token.{tok}")
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o077) != 0:
        sys.exit(1)
    if allow_st != "1" and st.st_uid != 0:
        sys.exit(1)
    with open(path, "r", encoding="utf-8") as fh:
        lines = [ln.strip() for ln in fh.read().splitlines()]
    if len(lines) < 2:
        try:
            os.unlink(path)
        except OSError:
            pass
        sys.exit(1)
    action, ts_s = lines[0], lines[1]
    unharden_children = {
        "unharden", "unlock-policy-files", "egress-disable",
        "usbguard-disable", "disable-lockdown", "yubikey-disable",
    }
    matched = (action == expected) or (action == "unharden" and expected in unharden_children)
    # Single-use actions consume immediately; composite `unharden` token is
    # cleaned up by cmd_gate's EXIT/INT/TERM/HUP trap when unharden completes.
    if not (action == "unharden" and matched):
        try:
            os.unlink(path)
        except OSError:
            pass
    if not matched:
        sys.exit(1)
    age = time.time() - int(ts_s)
    if age < -10 or age > 120:
        try:
            os.unlink(path)
        except OSError:
            pass
        sys.exit(1)
    sys.exit(0)
except Exception:
    sys.exit(1)
PYEOF
}

cmd_verify_gate_token() {
  local expected_action="${1:-}"
  local tok="${2:-${DOTFILES_GATE_TOKEN:-}}"
  if [[ -z "$expected_action" || ! "$tok" =~ ^[0-9a-f]{64}$ ]]; then
    echo "REFUSED [dotfiles policy gate]: missing or invalid gate token (must run via policy-auth.sh gate)." >&2
    return 1
  fi
  # Production verification ALWAYS requires root-owned 0700 /run/dotfiles-gate
  _as_root /usr/bin/python3 -I - "$GATE_TOKEN_DIR" "$tok" "$expected_action" <<'PYEOF'
import os, stat, sys, time
tdir, tok, expected = sys.argv[1:4]
try:
    dst = os.lstat(tdir)
    if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != 0 or (dst.st_mode & 0o077) != 0:
        sys.exit(1)
    path = os.path.join(tdir, f"token.{tok}")
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o077) != 0:
        sys.exit(1)
    with open(path, "r", encoding="utf-8") as fh:
        lines = [ln.strip() for ln in fh.read().splitlines()]
    if len(lines) < 2:
        try:
            os.unlink(path)
        except OSError:
            pass
        sys.exit(1)
    action, ts_s = lines[0], lines[1]
    unharden_children = {
        "unharden", "unlock-policy-files", "egress-disable",
        "usbguard-disable", "disable-lockdown", "yubikey-disable",
    }
    matched = (action == expected) or (action == "unharden" and expected in unharden_children)
    if not (action == "unharden" and matched):
        try:
            os.unlink(path)
        except OSError:
            pass
    if not matched:
        sys.exit(1)
    age = time.time() - int(ts_s)
    if age < -10 or age > 120:
        try:
            os.unlink(path)
        except OSError:
            pass
        sys.exit(1)
    sys.exit(0)
except Exception:
    sys.exit(1)
PYEOF
}

_resolve_owner_user() {
  local cand=""
  if [[ -r "$HARDENED_MARKER" ]]; then
    cand="$(awk -F= '/^hardened_by=/{print $2; exit}' "$HARDENED_MARKER" 2>/dev/null || true)"
    if [[ -n "$cand" ]] && getent passwd "$cand" >/dev/null 2>&1; then
      printf '%s\n' "$cand"
      return 0
    fi
  fi
  if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]] && getent passwd "$SUDO_USER" >/dev/null 2>&1; then
    printf '%s\n' "$SUDO_USER"
    return 0
  fi
  if [[ -r "${POLICY_DIR}/u2f_keys" ]]; then
    cand="$(awk -F: '/^[a-z_][a-z0-9_-]*:/{print $1; exit}' "${POLICY_DIR}/u2f_keys" 2>/dev/null || true)"
    if [[ -n "$cand" ]] && getent passwd "$cand" >/dev/null 2>&1; then
      printf '%s\n' "$cand"
      return 0
    fi
  fi
  if (( EUID >= 1000 )) && [[ -n "${USER:-}" ]]; then
    printf '%s\n' "$USER"
    return 0
  fi
  cand="$(getent passwd | awk -F: '$3 >= 1000 && $3 < 60000 {print $1; exit}' || true)"
  printf '%s\n' "${cand:-root}"
}

_owner_home() {
  local u="$1"
  getent passwd "$u" 2>/dev/null | awk -F: '{print $6; exit}'
}

_effective_fpr_file() {
  local owner home_dir
  owner="$(_resolve_owner_user)"
  home_dir="$(_owner_home "$owner")"
  if [[ -n "$home_dir" ]]; then
    printf '%s/.local/state/dotfiles/policy-pubkey.fpr\n' "$home_dir"
  else
    printf '%s\n' "$FPR_FILE"
  fi
}

_unlock_all() {
  local -a targets=()
  local p
  for p in "${IMMUTABLE_FILES[@]}"; do
    targets+=("${SEAL_ROOT}${p}")
  done
  targets+=("$PRIV_KEY" "$PUB_KEY" "$SIG_FILE")
  # Run existence checks AS ROOT so 0700 root:root directories like /etc/usbguard
  # are never skipped due to unprivileged EACCES!
  _as_root bash -c '
    for f in "$@"; do
      [[ -e "$f" ]] && chattr -i "$f" 2>/dev/null || true
    done
  ' _ "${targets[@]}"
}

_lock_all() {
  local -a targets=()
  local p
  for p in "${IMMUTABLE_FILES[@]}"; do
    targets+=("${SEAL_ROOT}${p}")
  done
  targets+=("$PRIV_KEY" "$PUB_KEY" "$SIG_FILE")
  # Run regular-file/non-symlink checks AS ROOT so 0700 root:root directories
  # like /etc/usbguard/rules.conf and usbguard-daemon.conf actually receive +i!
  _as_root bash -c '
    for f in "$@"; do
      [[ -f "$f" && ! -L "$f" ]] && chattr +i "$f" 2>/dev/null || true
    done
  ' _ "${targets[@]}"
}

_pam_authenticate_tty() {
  local target_user="$1"
  local action="$2"
  _as_root /usr/bin/python3 -I - "$target_user" "$action" <<'PYEOF'
import ctypes
import os
import sys
import termios

target_user = sys.argv[1]
action = sys.argv[2]

PAM_SUCCESS = 0
PAM_PROMPT_ECHO_OFF = 1
PAM_PROMPT_ECHO_ON = 2
PAM_ERROR_MSG = 3
PAM_TEXT_INFO = 4
PAM_CONV_ERR = 19

class PamHandle(ctypes.Structure):
    _fields_ = [("handle", ctypes.c_void_p)]

class PamMessage(ctypes.Structure):
    _fields_ = [
        ("msg_style", ctypes.c_int),
        ("msg", ctypes.c_char_p),
    ]

class PamResponse(ctypes.Structure):
    _fields_ = [
        ("resp", ctypes.c_char_p),
        ("resp_retcode", ctypes.c_int),
    ]

CONV_FUNC = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_int,
    ctypes.POINTER(ctypes.POINTER(PamMessage)),
    ctypes.POINTER(ctypes.POINTER(PamResponse)),
    ctypes.c_void_p,
)

class PamConv(ctypes.Structure):
    _fields_ = [
        ("conv", CONV_FUNC),
        ("appdata_ptr", ctypes.c_void_p),
    ]

libpam = ctypes.CDLL("libpam.so.0")
libc = ctypes.CDLL("libc.so.6")
libc.calloc.restype = ctypes.c_void_p
libc.calloc.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
libc.strdup.restype = ctypes.c_void_p
libc.strdup.argtypes = [ctypes.c_char_p]

libpam.pam_start.restype = ctypes.c_int
libpam.pam_start.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(PamConv), ctypes.POINTER(PamHandle)]
libpam.pam_authenticate.restype = ctypes.c_int
libpam.pam_authenticate.argtypes = [PamHandle, ctypes.c_int]
libpam.pam_acct_mgmt.restype = ctypes.c_int
libpam.pam_acct_mgmt.argtypes = [PamHandle, ctypes.c_int]
libpam.pam_end.restype = ctypes.c_int
libpam.pam_end.argtypes = [PamHandle, ctypes.c_int]
libpam.pam_strerror.restype = ctypes.c_char_p
libpam.pam_strerror.argtypes = [PamHandle, ctypes.c_int]

try:
    tty_r = open("/dev/tty", "rb", buffering=0)
    tty_w = open("/dev/tty", "wb", buffering=0)
except OSError as exc:
    sys.stderr.write(f"REFUSED [dotfiles policy gate]: cannot open /dev/tty ({exc})\n")
    sys.exit(1)

def read_tty_line(prompt: str, echo: bool) -> str:
    tty_w.write(prompt.encode("utf-8", "replace"))
    tty_w.flush()
    fd = tty_r.fileno()
    old = None
    if not echo:
        old = termios.tcgetattr(fd)
        new = list(old)
        new[3] = new[3] & ~termios.ECHO
        termios.tcsetattr(fd, termios.TCSADRAIN, new)
    buf = bytearray()
    try:
        while True:
            ch = os.read(fd, 1)
            if not ch or ch in (b"\n", b"\r"):
                break
            buf.extend(ch)
    finally:
        if old is not None:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
            tty_w.write(b"\n")
            tty_w.flush()
    return buf.decode("utf-8", "surrogateescape")

tty_w.write(f"[dotfiles policy gate] PAM step-up required for '{action}' (account: {target_user})\n".encode())
tty_w.flush()

@CONV_FUNC
def conv_cb(n_msg, msg_ptr, resp_ptr, _appdata):
    try:
        arr_ptr = libc.calloc(n_msg, ctypes.sizeof(PamResponse))
        if not arr_ptr:
            return PAM_CONV_ERR
        resp_arr = ctypes.cast(arr_ptr, ctypes.POINTER(PamResponse))
        for i in range(n_msg):
            m = msg_ptr[i].contents
            text = m.msg.decode("utf-8", "replace") if m.msg else ""
            if m.msg_style == PAM_PROMPT_ECHO_OFF:
                ans = read_tty_line(text, echo=False)
                dup = libc.strdup(ans.encode("utf-8", "surrogateescape"))
                resp_arr[i].resp = ctypes.cast(dup, ctypes.c_char_p)
                resp_arr[i].resp_retcode = 0
            elif m.msg_style == PAM_PROMPT_ECHO_ON:
                ans = read_tty_line(text, echo=True)
                dup = libc.strdup(ans.encode("utf-8", "surrogateescape"))
                resp_arr[i].resp = ctypes.cast(dup, ctypes.c_char_p)
                resp_arr[i].resp_retcode = 0
            elif m.msg_style in (PAM_TEXT_INFO, PAM_ERROR_MSG):
                tty_w.write((text.rstrip("\n") + "\n").encode("utf-8", "replace"))
                tty_w.flush()
        resp_ptr[0] = resp_arr
        return PAM_SUCCESS
    except Exception:
        return PAM_CONV_ERR

conv = PamConv(conv_cb, None)
handle = PamHandle()
rc = libpam.pam_start(b"sudo", target_user.encode("utf-8"), ctypes.byref(conv), ctypes.byref(handle))
if rc != PAM_SUCCESS:
    sys.stderr.write(f"PAM start failed: rc={rc}\n")
    sys.exit(1)

rc = libpam.pam_authenticate(handle, 0)
if rc == PAM_SUCCESS:
    rc = libpam.pam_acct_mgmt(handle, 0)

err_s = libpam.pam_strerror(handle, rc)
libpam.pam_end(handle, rc)
tty_r.close()
tty_w.close()

if rc != PAM_SUCCESS:
    msg = err_s.decode("utf-8", "replace") if err_s else f"rc={rc}"
    sys.stderr.write(f"REFUSED [dotfiles policy gate]: PAM authentication failed ({msg})\n")
    sys.exit(1)
sys.exit(0)
PYEOF
}

_read_passphrase_tty() {
  local prompt="$1"
  /usr/bin/python3 -I - "$prompt" <<'PYEOF'
import os, sys, termios
prompt = sys.argv[1]
with open("/dev/tty", "rb", buffering=0) as r, open("/dev/tty", "wb", buffering=0) as w:
    w.write(prompt.encode("utf-8"))
    w.flush()
    fd = r.fileno()
    old = termios.tcgetattr(fd)
    new = list(old)
    new[3] = new[3] & ~termios.ECHO
    termios.tcsetattr(fd, termios.TCSADRAIN, new)
    buf = bytearray()
    try:
        while True:
            ch = os.read(fd, 1)
            if not ch or ch in (b"\n", b"\r"):
                break
            buf.extend(ch)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        w.write(b"\n")
        w.flush()
sys.stdout.write(buf.decode("utf-8", "surrogateescape"))
PYEOF
}

_build_manifest_python() {
  # Outputs the exact canonical 15-line manifest (same ordering and format as
  # critfile-hashes and health.py).
  /usr/bin/python3 -I - "$SEAL_ROOT" "${SEALED_POLICY_FILES[@]}" <<'PYEOF'
import hashlib, os, sys
from pathlib import Path

root = sys.argv[1]
paths = sorted(sys.argv[2:])

def hash_nofollow(p: str) -> str | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(p, flags)
    except OSError:
        return None
    h = hashlib.sha256()
    try:
        st = os.fstat(fd)
        if (st.st_mode & 0o170000) != 0o100000:
            return None
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None
    finally:
        os.close(fd)

def hash_sudoers_d(real_dir: str) -> str:
    entries: list[str] = []
    d = Path(real_dir)
    if d.is_dir():
        for p in sorted(d.iterdir()):
            if p.name == "README":
                continue
            if p.is_symlink():
                try:
                    link_tgt = os.readlink(p)
                except OSError:
                    link_tgt = "?"
                try:
                    real = os.path.realpath(p)
                    tgt_dig = hash_nofollow(real) if os.path.isfile(real) else None
                except OSError:
                    tgt_dig = None
                desc = f"SYMLINK:{link_tgt}:{tgt_dig or 'BROKEN'}"
                dig = hashlib.sha256(desc.encode("utf-8")).hexdigest()
                entries.append(f"{dig}  /etc/sudoers.d/{p.name}\n")
            elif p.is_file():
                dig = hash_nofollow(str(p))
                if dig:
                    entries.append(f"{dig}  /etc/sudoers.d/{p.name}\n")
    return hashlib.sha256("".join(entries).encode("utf-8")).hexdigest()

for canon in paths:
    if canon == "SUDOERS_D:/etc/sudoers.d":
        real_dir = f"{root}/etc/sudoers.d" if root else "/etc/sudoers.d"
        sys.stdout.write(f"{hash_sudoers_d(real_dir)}  {canon}\n")
        continue
    real = f"{root}{canon}" if root else canon
    d = hash_nofollow(real)
    if d:
        sys.stdout.write(f"{d}  {canon}\n")
    else:
        sys.stdout.write(f"ABSENT  {canon}\n")
PYEOF
}

_verify_privkey_passphrase() {
  # Reads passphrase from stdin (invisible to /proc/pid/cmdline & environ)
  _as_root /usr/bin/python3 -I -c '
import os, subprocess, sys
priv = sys.argv[1]
pw = sys.stdin.read().rstrip("\r\n")
if not pw:
    sys.exit(1)
r, w = os.pipe()
os.write(w, (pw + "\n").encode("utf-8"))
os.close(w)
try:
    res = subprocess.run(
        ["openssl", "pkey", "-in", priv, "-passin", f"fd:{r}", "-pubout"],
        pass_fds=(r,), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    sys.exit(res.returncode)
finally:
    os.close(r)
' "$PRIV_KEY"
}

_SIGN_MANIFEST_PY='
import hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path

priv, sig_dst, root = sys.argv[1], sys.argv[2], sys.argv[3]
paths = sorted(sys.argv[4:])
pw = sys.stdin.read().rstrip("\r\n")
if not pw:
    sys.stderr.write("Empty passphrase\n")
    sys.exit(1)

def hash_nofollow(p: str) -> str | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(p, flags)
    except OSError:
        return None
    h = hashlib.sha256()
    try:
        st = os.fstat(fd)
        if (st.st_mode & 0o170000) != 0o100000:
            return None
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None
    finally:
        os.close(fd)

def hash_sudoers_d(real_dir: str) -> str:
    entries: list[str] = []
    d = Path(real_dir)
    if d.is_dir():
        for p in sorted(d.iterdir()):
            if p.name == "README":
                continue
            if p.is_symlink():
                try:
                    link_tgt = os.readlink(p)
                except OSError:
                    link_tgt = "?"
                try:
                    real = os.path.realpath(p)
                    tgt_dig = hash_nofollow(real) if os.path.isfile(real) else None
                except OSError:
                    tgt_dig = None
                desc = f"SYMLINK:{link_tgt}:{tgt_dig or 'BROKEN'}"
                dig = hashlib.sha256(desc.encode("utf-8")).hexdigest()
                entries.append(f"{dig}  /etc/sudoers.d/{p.name}\n")
            elif p.is_file():
                dig = hash_nofollow(str(p))
                if dig:
                    entries.append(f"{dig}  /etc/sudoers.d/{p.name}\n")
    return hashlib.sha256("".join(entries).encode("utf-8")).hexdigest()

lines = []
for canon in paths:
    if canon == "SUDOERS_D:/etc/sudoers.d":
        real_dir = f"{root}/etc/sudoers.d" if root else "/etc/sudoers.d"
        lines.append(f"{hash_sudoers_d(real_dir)}  {canon}\n")
        continue
    real = f"{root}{canon}" if root else canon
    d = hash_nofollow(real)
    lines.append(f"{d}  {canon}\n" if d else f"ABSENT  {canon}\n")
manifest = "".join(lines).encode("utf-8")

with tempfile.TemporaryDirectory() as td:
    mf = os.path.join(td, "manifest")
    sf = os.path.join(td, "sig")
    with open(mf, "wb") as fh:
        fh.write(manifest)
    r, w = os.pipe()
    os.write(w, (pw + "\n").encode("utf-8"))
    os.close(w)
    try:
        res = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", priv, "-passin", f"fd:{r}",
             "-rawin", "-in", mf, "-out", sf],
            pass_fds=(r,), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
    finally:
        os.close(r)
    if res.returncode != 0:
        sys.stderr.write("Policy key decryption/signing failed (wrong passphrase?).\n")
        sys.exit(1)

    # Transparently upgrade legacy PBKDF2-encrypted key to scrypt KDF
    try:
        asn = subprocess.run(["openssl", "asn1parse", "-in", priv],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        if asn.returncode == 0 and "scrypt" not in asn.stdout.lower():
            up_k = os.path.join(td, "upgraded.enc")
            r1, w1 = os.pipe()
            r2, w2 = os.pipe()
            os.write(w1, (pw + "\n").encode("utf-8")); os.close(w1)
            os.write(w2, (pw + "\n").encode("utf-8")); os.close(w2)
            try:
                up = subprocess.run(
                    ["openssl", "pkcs8", "-topk8", "-in", priv, "-passin", f"fd:{r1}",
                     "-v2", "aes-256-cbc", "-scrypt", "-passout", f"fd:{r2}", "-out", up_k],
                    pass_fds=(r1, r2), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            finally:
                os.close(r1); os.close(r2)
            if up.returncode == 0 and os.path.isfile(up_k):
                subprocess.run(["chattr", "-i", priv], stderr=subprocess.DEVNULL)
                tmp_dst = f"{priv}.tmp.{os.getpid()}"
                with open(up_k, "rb") as src_k:
                    kdata = src_k.read()
                fd_k = os.open(tmp_dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
                try:
                    os.write(fd_k, kdata)
                finally:
                    os.close(fd_k)
                os.chmod(tmp_dst, 0o600)
                if os.geteuid() == 0:
                    os.chown(tmp_dst, 0, 0)
                os.replace(tmp_dst, priv)
                subprocess.run(["chattr", "+i", priv], stderr=subprocess.DEVNULL)
    except Exception:
        pass

    subprocess.run(["chattr", "-i", sig_dst], stderr=subprocess.DEVNULL)
    os.makedirs(os.path.dirname(sig_dst), exist_ok=True)
    with open(sf, "rb") as src:
        sig_bytes = src.read()
    tmp_sig = f"{sig_dst}.tmp.{os.getpid()}"
    fd_s = os.open(tmp_sig, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        os.write(fd_s, sig_bytes)
    finally:
        os.close(fd_s)
    os.chmod(tmp_sig, 0o644)
    if os.geteuid() == 0:
        os.chown(tmp_sig, 0, 0)
    os.replace(tmp_sig, sig_dst)
    subprocess.run(["chattr", "+i", sig_dst], stderr=subprocess.DEVNULL)
    # After human-authenticated Policy Seal re-signing on live rootfs, advance
    # /run/dotfiles/audit.cursor offset to current audit.log EOF (preserving any
    # existing alerts) so our own authorized `chattr -i/+i` does not self-alert.
    if os.geteuid() == 0 and not root:
        try:
            audit_p = Path("/var/log/audit/audit.log")
            cursor_p = Path("/run/dotfiles/audit.cursor")
            if audit_p.is_file():
                st_a = audit_p.stat()
                existing_alerts = []
                if cursor_p.is_file():
                    try:
                        cd = json.loads(cursor_p.read_text(encoding="utf-8"))
                        existing_alerts = cd.get("alerts") or []
                    except Exception:
                        existing_alerts = []
                cursor_p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                tmp_c = f"{cursor_p}.tmp.{os.getpid()}"
                fd_c = os.open(tmp_c, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd_c, "w", encoding="utf-8") as cf:
                    json.dump({"inode": st_a.st_ino, "offset": st_a.st_size, "alerts": existing_alerts}, cf)
                os.replace(tmp_c, cursor_p)
        except Exception:
            pass
sys.exit(0)
'

_sign_manifest_with_passphrase() {
  # Reads passphrase from stdin; builds canonical 16-entry manifest as root,
  # transparently upgrades legacy PBKDF2-encrypted policy.key.enc to scrypt,
  # and writes SIG_FILE.
  _as_root /usr/bin/python3 -I -c "$_SIGN_MANIFEST_PY" "$PRIV_KEY" "$SIG_FILE" "$SEAL_ROOT" "${SEALED_POLICY_FILES[@]}"
}

_step_up_pam() {
  local action="$1"
  local owner_user
  owner_user="$(_resolve_owner_user)"

  if (( EUID == 0 )); then
    # Root caller: sudo skips PAM for uid=0, so invoke libpam directly on /dev/tty!
    _pam_authenticate_tty "$owner_user" "$action"
    return $?
  fi

  # Non-root caller: invalidate any cached sudo ticket first!
  sudo -k 2>/dev/null || true
  if sudo -n true 2>/dev/null; then
    # Broad NOPASSWD: ALL is active — still force real PAM auth via libpam!
    _pam_authenticate_tty "$owner_user" "$action"
    return $?
  fi

  # Narrow sudoers active — authenticate once via sudo PAM stack (password + YubiKey)
  sudo -v -p "[dotfiles policy gate] Linux sudo password for ${USER} ('${action}'): " </dev/tty >/dev/tty 2>&1
}

_refresh_owner_critfile_baseline() {
  # After an authorized Policy Seal / allowlist update, refresh the owner's
  # critical-files baseline so the newly signed /etc/dotfiles/policy.sig (or
  # allowlist file) doesn't trigger a false-positive critfile_drift alert.
  [[ -z "$SEAL_ROOT" ]] || return 0
  local owner home_dir audit_sh seclog_py
  owner="$(_resolve_owner_user)"
  home_dir="$(_owner_home "$owner")"
  [[ -n "$home_dir" && -d "$home_dir" ]] || return 0
  audit_sh="${SCRIPT_DIR}/audit.sh"
  if [[ ! -x "$audit_sh" && -f "${home_dir}/.local/state/dotfiles/dotfiles-repo" ]]; then
    local repo_dir
    repo_dir="$(head -n 1 "${home_dir}/.local/state/dotfiles/dotfiles-repo" 2>/dev/null || true)"
    [[ -n "$repo_dir" && -x "${repo_dir}/scripts/audit.sh" ]] && audit_sh="${repo_dir}/scripts/audit.sh"
  fi
  seclog_py="${home_dir}/.config/conky/seclog.py"
  if (( EUID == 0 )) && [[ "$owner" != "root" ]]; then
    [[ -x "$audit_sh" ]] && runuser -u "$owner" -- "$audit_sh" --refresh-baseline critical-files >/dev/null 2>&1 || true
    [[ -f "$seclog_py" ]] && runuser -u "$owner" -- /usr/bin/python3 -I "$seclog_py" --clear critfile >/dev/null 2>&1 || true
  else
    [[ -x "$audit_sh" ]] && "$audit_sh" --refresh-baseline critical-files >/dev/null 2>&1 || true
    [[ -f "$seclog_py" ]] && /usr/bin/python3 -I "$seclog_py" --clear critfile >/dev/null 2>&1 || true
  fi
}

cmd_enroll_key() {
  _require_tty || return 1
  command -v openssl >/dev/null 2>&1 || { echo "openssl not installed" >&2; return 1; }
  # Never allow overwriting an active Policy Seal without unlocking/disabling it
  # with the existing offline Policy Passphrase first.
  local existing_fpr
  existing_fpr="$(_effective_fpr_file)"
  if [[ -f "$PRIV_KEY" || -f "$PUB_KEY" || -f "$existing_fpr" ]] || _as_root test -f "$PRIV_KEY" 2>/dev/null; then
    echo "REFUSED [dotfiles policy seal]: a Policy Seal keypair or fingerprint pin already exists." >&2
    echo "To rotate or replace it, disable the existing key first (requires current Policy Passphrase):" >&2
    echo "  ./local_setup.sh policy-disable && ./local_setup.sh policy-key" >&2
    return 1
  fi
  _step_up_pam "policy-key-enroll" || return 1

  echo "[*] Creating offline-passphrase Ed25519 Policy Seal keypair." >/dev/tty
  echo "    Use a strong passphrase DIFFERENT from your Linux login password." >/dev/tty
  local p1 p2
  p1="$(_read_passphrase_tty "[dotfiles policy key] New Policy Passphrase (min 10 chars): ")"
  if (( ${#p1} < 10 )); then
    echo "REFUSED: Policy Passphrase must be at least 10 characters." >&2
    (( EUID != 0 )) && sudo -k 2>/dev/null || true
    return 1
  fi
  p2="$(_read_passphrase_tty "[dotfiles policy key] Confirm Policy Passphrase: ")"
  if [[ "$p1" != "$p2" ]]; then
    echo "REFUSED: Passphrases do not match." >&2
    (( EUID != 0 )) && sudo -k 2>/dev/null || true
    return 1
  fi

  _unlock_all
  _as_root install -d -m 0755 "$POLICY_DIR"

  local fpr
  fpr="$(printf '%s\n' "$p1" | _as_root /usr/bin/python3 -I -c '
import hashlib, os, subprocess, sys, tempfile
priv_dst, pub_dst = sys.argv[1], sys.argv[2]
pw = sys.stdin.read().rstrip("\r\n")
with tempfile.TemporaryDirectory() as td:
    kp = os.path.join(td, "k.enc")
    pp = os.path.join(td, "k.pub")
    # Generate raw Ed25519 key on pipe directly into PKCS#8 AES-256-CBC + scrypt
    # (never touches disk unencrypted; scrypt resists GPU offline brute force).
    r, w = os.pipe()
    os.write(w, (pw + "\n").encode("utf-8"))
    os.close(w)
    try:
        p1 = subprocess.Popen(["openssl", "genpkey", "-algorithm", "Ed25519"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p2 = subprocess.Popen(
            ["openssl", "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-scrypt",
             "-passout", f"fd:{r}", "-out", kp],
            stdin=p1.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            pass_fds=(r,),
        )
        assert p1.stdout is not None
        p1.stdout.close()
        _o2, e2 = p2.communicate()
        _o1, e1 = p1.communicate()
    finally:
        os.close(r)
    if p1.returncode != 0 or p2.returncode != 0:
        sys.stderr.write((e1 + e2).decode("utf-8", "replace") or "openssl scrypt keygen failed\n")
        sys.exit(1)

    r, w = os.pipe()
    os.write(w, (pw + "\n").encode("utf-8"))
    os.close(w)
    try:
        res = subprocess.run(
            ["openssl", "pkey", "-in", kp, "-passin", f"fd:{r}", "-pubout", "-out", pp],
            pass_fds=(r,), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
    finally:
        os.close(r)
    if res.returncode != 0:
        sys.stderr.write(res.stderr or "openssl pubout failed\n")
        sys.exit(1)

    for src, dst, mode in ((kp, priv_dst, 0o600), (pp, pub_dst, 0o644)):
        subprocess.run(["chattr", "-i", dst], stderr=subprocess.DEVNULL)
        tmp_dst = f"{dst}.tmp.{os.getpid()}"
        with open(src, "rb") as sf:
            data = sf.read()
        fd_d = os.open(tmp_dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
        try:
            os.write(fd_d, data)
        finally:
            os.close(fd_d)
        os.chmod(tmp_dst, mode)
        if os.geteuid() == 0:
            os.chown(tmp_dst, 0, 0)
        os.replace(tmp_dst, dst)
    pub_bytes = open(pub_dst, "rb").read()
    print(hashlib.sha256(pub_bytes).hexdigest())
' "$PRIV_KEY" "$PUB_KEY")"

  printf '%s\n' "$p1" | _sign_manifest_with_passphrase
  _lock_all

  # Pin the public key fingerprint in the owner'\''s state dir as the owner user
  # (never follow user-controlled symlinks as root).
  local eff_fpr owner
  eff_fpr="$(_effective_fpr_file)"
  owner="$(_resolve_owner_user)"
  if (( EUID == 0 )) && [[ "$owner" != "root" ]]; then
    runuser -u "$owner" -- /usr/bin/python3 -I - "$eff_fpr" "$fpr" <<'PYEOF'
import os, sys
dst, val = sys.argv[1], sys.argv[2]
os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
try:
    os.write(fd, (val + "\n").encode("utf-8"))
finally:
    os.close(fd)
PYEOF
  else
    /usr/bin/python3 -I - "$eff_fpr" "$fpr" <<'PYEOF'
import os, sys
dst, val = sys.argv[1], sys.argv[2]
os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
try:
    os.write(fd, (val + "\n").encode("utf-8"))
finally:
    os.close(fd)
PYEOF
  fi

  # Also record enrollment into Tier-2 append-only seclog if deployed
  if [[ -x /usr/local/lib/dotfiles/seclog-append ]]; then
    printf '{"ts":"%s","sev":"ok","check":"policy_seal","summary":"Ed25519 policy key enrolled (fpr=%s)"}\n' \
      "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${fpr:0:16}" \
      | _as_root /usr/local/lib/dotfiles/seclog-append >/dev/null 2>&1 || true
  fi

  p1="" p2=""
  _refresh_owner_critfile_baseline
  (( EUID != 0 )) && sudo -k 2>/dev/null || true
  echo "[ok] Ed25519 Policy Seal enrolled and active."
  echo "     Private key (encrypted, 0600 +i): $PRIV_KEY"
  echo "     Public key  (0644 +i)           : $PUB_KEY"
  echo "     Signature   (0644 +i)           : $SIG_FILE"
  echo "     Pinned SHA-256 fingerprint      : $fpr"
}

_verify_seal_impl() {
  local pub_p="$1" sig_p="$2" eff_fpr="$3" root="$4" as_json="$5"
  /usr/bin/python3 -I - "$pub_p" "$sig_p" "$eff_fpr" "$root" "$as_json" "${SEALED_POLICY_FILES[@]}" <<'PYEOF'
import hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path

pub_p, sig_p, fpr_p, root, as_json_s = sys.argv[1:6]
as_json = as_json_s == "1"
paths = sorted(sys.argv[6:])

def emit(state: str, msg: str, rc: int, fpr: str = ""):
    if as_json:
        print(json.dumps({"state": state, "message": msg, "fingerprint": fpr}))
    else:
        print(f"[{state.upper()}] {msg}")
    sys.exit(rc)

if not os.path.isfile(pub_p):
    if os.path.isfile(fpr_p):
        emit("bad", f"TAMPERED: {pub_p} deleted while pinned fingerprint {fpr_p} exists!", 1)
    emit("unconfigured", "Policy Seal not enrolled (run: ./local_setup.sh policy-key)", 0)

try:
    pub_bytes = open(pub_p, "rb").read()
    cur_fpr = hashlib.sha256(pub_bytes).hexdigest()
except OSError as exc:
    emit("bad", f"Cannot read {pub_p}: {exc}", 1)

if not os.path.isfile(fpr_p):
    emit("bad", f"TAMPERED: pinned fingerprint {fpr_p} missing while {pub_p} is present!", 1, cur_fpr)
try:
    pinned = open(fpr_p, "r", encoding="utf-8").read().strip().lower()
    if not pinned or pinned != cur_fpr:
        emit("bad", f"TAMPERED: {pub_p} fingerprint mismatch (expected {pinned[:16]}…, got {cur_fpr[:16]}…)", 1, cur_fpr)
except OSError as exc:
    emit("bad", f"Cannot read pinned fingerprint {fpr_p}: {exc}", 1, cur_fpr)

if not os.path.isfile(sig_p):
    emit("bad", f"TAMPERED: {sig_p} missing while {pub_p} is present!", 1, cur_fpr)

def hash_nofollow(p: str) -> str | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(p, flags)
    except OSError:
        return None
    h = hashlib.sha256()
    try:
        st = os.fstat(fd)
        if (st.st_mode & 0o170000) != 0o100000:
            return None
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None
    finally:
        os.close(fd)

def hash_sudoers_d(real_dir: str) -> str:
    entries: list[str] = []
    d = Path(real_dir)
    if d.is_dir():
        for p in sorted(d.iterdir()):
            if p.name == "README":
                continue
            if p.is_symlink():
                try:
                    link_tgt = os.readlink(p)
                except OSError:
                    link_tgt = "?"
                try:
                    real = os.path.realpath(p)
                    tgt_dig = hash_nofollow(real) if os.path.isfile(real) else None
                except OSError:
                    tgt_dig = None
                desc = f"SYMLINK:{link_tgt}:{tgt_dig or 'BROKEN'}"
                dig = hashlib.sha256(desc.encode("utf-8")).hexdigest()
                entries.append(f"{dig}  /etc/sudoers.d/{p.name}\n")
            elif p.is_file():
                dig = hash_nofollow(str(p))
                if dig:
                    entries.append(f"{dig}  /etc/sudoers.d/{p.name}\n")
    return hashlib.sha256("".join(entries).encode("utf-8")).hexdigest()

# Use root helper if non-root and live rootfs (so 0600 /etc/usbguard/rules.conf is readable)
helper_hashes = {}
if not root and os.geteuid() != 0 and os.path.isfile("/usr/local/lib/dotfiles/critfile-hashes"):
    try:
        out = subprocess.check_output(
            ["sudo", "-n", "/usr/local/lib/dotfiles/critfile-hashes"],
            stderr=subprocess.DEVNULL, text=True, timeout=4,
        )
        for ln in out.splitlines():
            parts = ln.split(None, 1)
            if len(parts) == 2:
                helper_hashes[parts[1].strip()] = parts[0].strip()
    except Exception:
        pass

lines = []
for canon in paths:
    if canon == "SUDOERS_D:/etc/sudoers.d":
        if helper_hashes and canon in helper_hashes:
            d = helper_hashes[canon]
        else:
            real_dir = f"{root}/etc/sudoers.d" if root else "/etc/sudoers.d"
            d = hash_sudoers_d(real_dir)
        lines.append(f"{d}  {canon}\n")
        continue
    real = f"{root}{canon}" if root else canon
    d = helper_hashes.get(canon) if helper_hashes else hash_nofollow(real)
    lines.append(f"{d}  {canon}\n" if d else f"ABSENT  {canon}\n")
manifest = "".join(lines).encode("utf-8")

with tempfile.TemporaryDirectory() as td:
    mf = os.path.join(td, "manifest")
    open(mf, "wb").write(manifest)
    res = subprocess.run(
        ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub_p,
         "-rawin", "-in", mf, "-sigfile", sig_p],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if res.returncode == 0:
        emit("ok", f"Ed25519 Policy Seal verified ({len(paths)} policies, fpr={cur_fpr[:16]}…)", 0, cur_fpr)
    emit("bad", "POLICY SEAL BROKEN — unauthorized modification or deletion detected!", 1, cur_fpr)
PYEOF
}

cmd_verify_seal() {
  local as_json=0
  [[ "${1:-}" == "--json" ]] && as_json=1
  local eff_fpr
  eff_fpr="$(_effective_fpr_file)"
  _verify_seal_impl "$PUB_KEY" "$SIG_FILE" "$eff_fpr" "$SEAL_ROOT" "$as_json"
}

cmd_gate() {
  local action="${1:-policy-change}"
  shift || true
  if [[ "${1:-}" == "--" ]]; then
    shift
  fi
  if [[ $# -eq 0 ]]; then
    echo "Usage: $(basename "$0") gate <action> -- <command...>" >&2
    return 2
  fi

  _require_tty || return 1
  _step_up_pam "$action" || return 1

  local policy_pass=""
  local has_seal=0
  if _as_root test -f "$PRIV_KEY" 2>/dev/null; then
    has_seal=1
    local attempt ok_pass=0
    for attempt in 1 2 3; do
      policy_pass="$(_read_passphrase_tty "[dotfiles policy seal] Ed25519 Policy Passphrase for '${action}': ")"
      if printf '%s\n' "$policy_pass" | _verify_privkey_passphrase; then
        ok_pass=1
        break
      fi
      if (( attempt < 3 )); then
        echo "Incorrect Policy Passphrase — try again (${attempt}/3)." >/dev/tty
      fi
    done
    if (( ! ok_pass )); then
      echo "REFUSED [dotfiles policy seal]: invalid Policy Passphrase." >&2
      policy_pass=""
      (( EUID != 0 )) && sudo -k 2>/dev/null || true
      return 1
    fi
  fi

  local gate_tok=""
  local gate_finished=0
  _gate_cleanup_trap() {
    _cleanup_gate_token "$gate_tok"
    if (( ! gate_finished )); then
      _lock_all
      policy_pass=""
      (( EUID != 0 )) && sudo -k 2>/dev/null || true
    fi
  }
  trap '_gate_cleanup_trap' EXIT INT TERM HUP

  _unlock_all
  gate_tok="$(_mint_gate_token "$action")"
  local rc=0
  DOTFILES_GATE_TOKEN="$gate_tok" "$@" || rc=$?
  _cleanup_gate_token "$gate_tok"
  gate_tok=""

  if (( has_seal )) && _as_root test -f "$PRIV_KEY" 2>/dev/null; then
    if ! printf '%s\n' "$policy_pass" | _sign_manifest_with_passphrase; then
      echo "WARN: failed to refresh Policy Seal signature after '${action}'." >&2
      rc=1
    fi
  fi

  if [[ "$action" != "unharden" && "$action" != "unlock-policy-files" ]]; then
    _lock_all
  fi
  gate_finished=1
  trap - EXIT INT TERM HUP

  if (( rc == 0 )); then
    _refresh_owner_critfile_baseline
  fi

  policy_pass=""
  (( EUID != 0 )) && sudo -k 2>/dev/null || true
  return "$rc"
}

cmd_reseal() {
  _require_tty || return 1
  if [[ ! -f "$PRIV_KEY" && ! -f "$PUB_KEY" ]]; then
    echo "No Policy Seal key enrolled ($PRIV_KEY missing). Enroll with \`./local_setup.sh policy-key\`." >&2
    return 1
  fi
  _step_up_pam "policy-reseal" || return 1
  if ! _as_root test -f "$PRIV_KEY" 2>/dev/null; then
    echo "No Policy Seal key enrolled ($PRIV_KEY missing). Enroll with \`./local_setup.sh policy-key\`." >&2
    (( EUID != 0 )) && sudo -k 2>/dev/null || true
    return 1
  fi
  local policy_pass="" attempt signed=0
  for attempt in 1 2 3; do
    policy_pass="$(_read_passphrase_tty "[dotfiles policy seal] Ed25519 Policy Passphrase to re-sign policies: ")"
    if printf '%s\n' "$policy_pass" | _sign_manifest_with_passphrase; then
      signed=1
      break
    fi
    if (( attempt < 3 )); then
      echo "Incorrect Policy Passphrase — try again (${attempt}/3)." >/dev/tty
    fi
  done
  if (( ! signed )); then
    policy_pass=""
    (( EUID != 0 )) && sudo -k 2>/dev/null || true
    return 1
  fi
  _lock_all
  policy_pass=""
  _refresh_owner_critfile_baseline
  (( EUID != 0 )) && sudo -k 2>/dev/null || true
  echo "[ok] Policy Seal re-signed and immutable flags restored."
}

cmd_disable_key() {
  local unlocked=0
  [[ "${1:-}" == "--internal-unlocked" ]] && unlocked=1
  if (( ! unlocked )); then
    exec "$0" gate "disable-policy-key" -- "$0" disable-key --internal-unlocked
  fi
  cmd_verify_gate_token "disable-policy-key" "${DOTFILES_GATE_TOKEN:-}" || return 1
  local eff_fpr
  eff_fpr="$(_effective_fpr_file)"
  _unlock_all
  _as_root rm -f "$PRIV_KEY" "$PUB_KEY" "$SIG_FILE"
  rm -f "$eff_fpr" 2>/dev/null || true
  _refresh_owner_critfile_baseline
  echo "[ok] Policy Seal keypair and signature removed."
}

cmd_unlock_files() {
  local unlocked=0
  [[ "${1:-}" == "--internal-unlocked" ]] && unlocked=1
  if (( ! unlocked )); then
    exec "$0" gate "unlock-policy-files" -- "$0" unlock-files --internal-unlocked
  fi
  cmd_verify_gate_token "unlock-policy-files" "${DOTFILES_GATE_TOKEN:-}" || return 1
  _unlock_all
  echo "[ok] Policy files unlocked (immutable flags removed)."
}

cmd_status() {
  local as_json=0
  [[ "${1:-}" == "--json" ]] && as_json=1
  local eff_fpr
  eff_fpr="$(_effective_fpr_file)"
  if [[ -f "$PUB_KEY" || -f "$eff_fpr" ]]; then
    cmd_verify_seal $( (( as_json )) && echo "--json" )
  else
    if (( as_json )); then
      printf '{"state":"unconfigured","message":"Policy Seal not enrolled"}\n'
    else
      echo "Policy Seal: not enrolled (opt-in via \`./local_setup.sh policy-key\`)"
      echo "Step-up PAM gate: ACTIVE (requires /dev/tty + fresh PAM/YubiKey auth even for uid=0)"
    fi
  fi
}

cmd_selftest() {
  local td
  td="$(mktemp -d)"
  trap 'rm -rf "${td:-}"; trap - RETURN' RETURN

  # 1. Verify headless/non-TTY execution is refused immediately (genuine detached session)
  if setsid -w "$0" gate test-action -- true </dev/null >/dev/null 2>&1; then
    echo "FAIL: gate succeeded in a detached session with no /dev/tty!" >&2
    return 1
  fi
  echo "  [PASS] non-TTY / headless policy gate invocation refused (genuine setsid detachment)"

  # 1b. Verify forged/missing gate token is refused (and user-owned token dir rejected without selftest bypass)
  mkdir -m 0700 "$td/gate"
  if _verify_gate_token_py "$td/gate" "0000000000000000000000000000000000000000000000000000000000000000" "test-action" 1 >/dev/null 2>&1; then
    echo "FAIL: forged gate token was accepted!" >&2
    return 1
  fi
  local fake_tok="1111111111111111111111111111111111111111111111111111111111111111"
  printf 'test-action\n%s\n' "$(date +%s)" > "$td/gate/token.${fake_tok}"
  chmod 0600 "$td/gate/token.${fake_tok}"
  # Without allow_unpriv_selftest (production mode), user-owned token MUST be rejected!
  if _verify_gate_token_py "$td/gate" "$fake_tok" "test-action" 0 >/dev/null 2>&1; then
    echo "FAIL: production verifier accepted non-root user-owned gate token!" >&2
    return 1
  fi
  echo "  [PASS] forged & non-root user-owned gate tokens refused"

  # 2. Verify libpam.so.0 + libc.so.6 ctypes ABI symbols
  /usr/bin/python3 -I - <<'PYEOF'
import ctypes
libpam = ctypes.CDLL("libpam.so.0")
libc = ctypes.CDLL("libc.so.6")
for sym in ("pam_start", "pam_authenticate", "pam_acct_mgmt", "pam_end", "pam_strerror"):
    assert hasattr(libpam, sym), f"missing {sym}"
for sym in ("calloc", "strdup"):
    assert hasattr(libc, sym), f"missing {sym}"
PYEOF
  echo "  [PASS] libpam.so.0 & libc.so.6 ctypes PAM conversation symbols verified"

  # 3. Synthetic sealed-policy rootfs + OpenSSL Ed25519 scrypt keypair + sign + tamper tests
  local sroot="$td/rootfs"
  local pdir="$sroot/etc/dotfiles"
  local fpr="$td/policy-pubkey.fpr"
  mkdir -p "$sroot/etc/apparmor.d" "$sroot/etc/audit/rules.d" "$pdir" \
           "$sroot/etc/nftables.d" "$sroot/etc/pam.d" "$sroot/etc/sudoers.d" \
           "$sroot/etc/sysctl.d" "$sroot/etc/usbguard"
  printf '%s\n' "profile dotfiles_evince {}" > "$sroot/etc/apparmor.d/dotfiles-sandboxed-viewers"
  printf '%s\n' "-w /etc/dotfiles -p wa -k policy_tamper" > "$sroot/etc/audit/rules.d/dotfiles.rules"
  printf '%s\n' '{"seq":1,"head_hmac":"abcd"}' > "$pdir/allowlist-anchor.state"
  printf '%s\n' "0000000000000000000000000000000000000000000000000000000000000000  /home/user/.config/conky/health.py" > "$pdir/collector-hashes.sha256"
  printf '%s\n' "192.168.122.20" > "$pdir/trusted-lan.conf"
  printf '%s\n' "generic:KEYHANDLE12345678,PUBKEY1234567890" > "$pdir/u2f_keys"
  printf '%s\n' "1050:0407" > "$pdir/usb-allowlist.conf"
  printf '%s\n' "table inet dotfiles_egress { }" > "$sroot/etc/nftables.d/dotfiles-egress.nft"
  printf '%s\n' "auth required pam_unix.so" > "$sroot/etc/pam.d/common-auth"
  printf '%s\n' "@include common-auth" > "$sroot/etc/pam.d/polkit-1"
  printf '%s\n' "@include common-auth" > "$sroot/etc/pam.d/sudo"
  printf '%s\n' "root ALL=(ALL:ALL) ALL" > "$sroot/etc/sudoers"
  printf '%s\n' "generic ALL=(ALL) NOPASSWD: /usr/bin/true" > "$sroot/etc/sudoers.d/generic"
  printf '%s\n' "kernel.kptr_restrict = 2" > "$sroot/etc/sysctl.d/90-dotfiles-hardening.conf"
  printf '%s\n' "allow id 046d:c31c" > "$sroot/etc/usbguard/rules.conf"
  printf '%s\n' "ImplicitPolicyTarget=block" > "$sroot/etc/usbguard/usbguard-daemon.conf"

  # Generate PKCS#8 AES-256-CBC + scrypt encrypted Ed25519 keypair (no argv leak)
  /usr/bin/python3 -I - "$pdir/policy.key.enc" "$pdir/policy.pub" "$fpr" <<'PYEOF'
import hashlib, os, subprocess, sys
kp, pp, fpr_p = sys.argv[1:4]
pw = "Selftest#PolicyPass!2026"
r, w = os.pipe()
os.write(w, (pw + "\n").encode())
os.close(w)
try:
    p1 = subprocess.Popen(["openssl", "genpkey", "-algorithm", "Ed25519"],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    p2 = subprocess.Popen(
        ["openssl", "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-scrypt",
         "-passout", f"fd:{r}", "-out", kp],
        stdin=p1.stdout, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        pass_fds=(r,),
    )
    assert p1.stdout is not None
    p1.stdout.close()
    assert p2.wait() == 0 and p1.wait() == 0
finally:
    os.close(r)
asn = subprocess.check_output(["openssl", "asn1parse", "-in", kp], text=True)
assert "scrypt" in asn.lower(), "expected scrypt KDF in PKCS#8 key"
r, w = os.pipe()
os.write(w, (pw + "\n").encode())
os.close(w)
try:
    subprocess.run(["openssl", "pkey", "-in", kp, "-passin", f"fd:{r}", "-pubout", "-out", pp],
                   pass_fds=(r,), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
finally:
    os.close(r)
open(fpr_p, "w").write(hashlib.sha256(open(pp, "rb").read()).hexdigest() + "\n")
PYEOF

  # Sign canonical sealed-policy manifest in hermetic root using the EXACT
  # production `_SIGN_MANIFEST_PY` signer (ensures NameError / import regressions
  # are always caught by --selftest!).
  printf '%s\n' "Selftest#PolicyPass!2026" | /usr/bin/python3 -I -c "$_SIGN_MANIFEST_PY" \
    "$pdir/policy.key.enc" "$pdir/policy.sig" "$sroot" "${SEALED_POLICY_FILES[@]}"

  # 3a. Clean verify MUST pass
  _verify_seal_impl "$pdir/policy.pub" "$pdir/policy.sig" "$fpr" "$sroot" 0 >/dev/null
  echo "  [PASS] Ed25519 ${#SEALED_POLICY_FILES[@]}-policy seal (scrypt KDF, fd-pipe) verified OK"

  # 3b. Wrong passphrase MUST be rejected
  if printf '%s\n' "WrongPassphrase!" | /usr/bin/python3 -I -c '
import os, subprocess, sys
priv = sys.argv[1]
pw = sys.stdin.read().rstrip("\r\n")
r, w = os.pipe()
os.write(w, (pw + "\n").encode())
os.close(w)
try:
    res = subprocess.run(["openssl", "pkey", "-in", priv, "-passin", f"fd:{r}", "-pubout"],
                         pass_fds=(r,), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sys.exit(res.returncode)
finally:
    os.close(r)
' "$pdir/policy.key.enc"
  then
    echo "FAIL: wrong passphrase decrypted Ed25519 private key!" >&2
    return 1
  fi
  echo "  [PASS] wrong Policy Passphrase rejected before decryption"

  # 3c. Simulated root 1-byte edit to trusted-lan.conf MUST fail verify-seal
  printf '%s\n' "10.0.0.0/8" >> "$pdir/trusted-lan.conf"
  if _verify_seal_impl "$pdir/policy.pub" "$pdir/policy.sig" "$fpr" "$sroot" 0 >/dev/null 2>&1; then
    echo "FAIL: verify-seal did NOT catch 1-byte root tamper in trusted-lan.conf!" >&2
    return 1
  fi
  printf '%s\n' "192.168.122.20" > "$pdir/trusted-lan.conf"
  echo "  [PASS] simulated root edit to trusted-lan.conf caught by Ed25519 seal"

  # 3c2. Newly dropped file in /etc/sudoers.d MUST fail verify-seal via SUDOERS_D aggregate
  printf '%s\n' "attacker ALL=(ALL) NOPASSWD: ALL" > "$sroot/etc/sudoers.d/zz-backdoor"
  if _verify_seal_impl "$pdir/policy.pub" "$pdir/policy.sig" "$fpr" "$sroot" 0 >/dev/null 2>&1; then
    echo "FAIL: verify-seal did NOT catch new drop-in in /etc/sudoers.d!" >&2
    return 1
  fi
  rm -f "$sroot/etc/sudoers.d/zz-backdoor"
  echo "  [PASS] newly dropped /etc/sudoers.d/* file caught via SUDOERS_D aggregate seal"

  # 3c3. Symlink inside /etc/sudoers.d MUST fail verify-seal via SUDOERS_D aggregate
  printf '%s\n' "attacker ALL=(ALL) NOPASSWD: ALL" > "$td/ext-sudoer"
  ln -s "$td/ext-sudoer" "$sroot/etc/sudoers.d/zz-link"
  if _verify_seal_impl "$pdir/policy.pub" "$pdir/policy.sig" "$fpr" "$sroot" 0 >/dev/null 2>&1; then
    echo "FAIL: verify-seal did NOT catch symlink in /etc/sudoers.d!" >&2
    return 1
  fi
  rm -f "$sroot/etc/sudoers.d/zz-link" "$td/ext-sudoer"
  echo "  [PASS] symlink in /etc/sudoers.d/* caught via SUDOERS_D aggregate seal"

  # 3d. Simulated root deletion of usbguard/rules.conf MUST fail verify-seal (ABSENT entry)
  rm -f "$sroot/etc/usbguard/rules.conf"
  if _verify_seal_impl "$pdir/policy.pub" "$pdir/policy.sig" "$fpr" "$sroot" 0 >/dev/null 2>&1; then
    echo "FAIL: verify-seal did NOT catch root deletion of usbguard/rules.conf!" >&2
    return 1
  fi
  printf '%s\n' "allow id 046d:c31c" > "$sroot/etc/usbguard/rules.conf"
  echo "  [PASS] simulated root deletion of usbguard/rules.conf caught via ABSENT seal entry"

  # 3e. Simulated root replacing policy.pub + policy.sig with rogue keypair MUST fail pinned fpr check
  openssl genpkey -algorithm Ed25519 -out "$td/rogue.key" >/dev/null 2>&1
  openssl pkey -in "$td/rogue.key" -pubout -out "$pdir/policy.pub" >/dev/null 2>&1
  if _verify_seal_impl "$pdir/policy.pub" "$pdir/policy.sig" "$fpr" "$sroot" 0 >/dev/null 2>&1; then
    echo "FAIL: verify-seal did NOT catch rogue policy.pub substitution!" >&2
    return 1
  fi
  echo "  [PASS] rogue policy.pub substitution caught via pinned SHA-256 fingerprint"

  # 3f. Simulated root stripping/deletion of policy.pub while fpr pin exists MUST fail
  rm -f "$pdir/policy.pub"
  if _verify_seal_impl "$pdir/policy.pub" "$pdir/policy.sig" "$fpr" "$sroot" 0 >/dev/null 2>&1; then
    echo "FAIL: verify-seal silently reported unconfigured when policy.pub was deleted!" >&2
    return 1
  fi
  echo "  [PASS] policy.pub stripping/deletion caught via pinned fingerprint"
  echo "[PASS] policy-auth.sh selftest passed!"
}

case "${1:-status}" in
  gate)              shift; cmd_gate "$@" ;;
  verify-gate-token) shift; cmd_verify_gate_token "$@" ;;
  enroll-key)        cmd_enroll_key ;;
  reseal)            cmd_reseal ;;
  verify-seal)       shift || true; cmd_verify_seal "$@" ;;
  disable-key)       shift || true; cmd_disable_key "$@" ;;
  lock-files)        _lock_all ;;
  unlock-files)      shift || true; cmd_unlock_files "$@" ;;
  status)            shift || true; cmd_status "$@" ;;
  --selftest)        cmd_selftest ;;
  -h|--help)         sed -n '2,42p' "$0" | sed 's/^# \{0,1\}//' ;;
  *)                 echo "Unknown subcommand: $1" >&2; exit 2 ;;
esac
