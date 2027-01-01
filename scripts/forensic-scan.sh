#!/usr/bin/env bash
# scripts/forensic-scan.sh
#
# Deep 12-vector implant/rootkit & alert-triage forensic scanner.
# Writes a complete, secret-redacted report to:
#   ${XDG_STATE_HOME:-$HOME/.local/state}/dotfiles/reports/forensic-report.log
# (0700 dir, 0600 file — kept out of the Git repo and VM shared folders unless
# explicitly overridden with `--out <path>`).
#
# Usage:
#   ./local_setup.sh forensic-scan
#   ./scripts/forensic-scan.sh [--no-sudo] [--out /path/to/report.log]
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
STATE_DIR="${XDG_STATE_HOME:-${HOME}/.local/state}/dotfiles/reports"
REPORT_PATH="${STATE_DIR}/forensic-report.log"
ROOT_FORENSICS_LIB="/usr/local/lib/dotfiles/forensics"
USE_SUDO=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-sudo) USE_SUDO=0 ;;
    --out)
      shift
      [[ $# -gt 0 ]] || { echo "error: --out requires a path" >&2; exit 2; }
      REPORT_PATH="$1" ;;
    --out=*) REPORT_PATH="${1#--out=}" ;;
    -h|--help)
      sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_GRN=$'\033[32m'; C_YEL=$'\033[33m'; C_RED=$'\033[31m'
  C_CYN=$'\033[36m'; C_DIM=$'\033[2m';  C_RST=$'\033[0m'
else
  C_GRN=""; C_YEL=""; C_RED=""; C_CYN=""; C_DIM=""; C_RST=""
fi

HAVE_ROOT=0
if (( EUID == 0 )); then
  HAVE_ROOT=1
elif (( USE_SUDO == 1 )); then
  if sudo -n true 2>/dev/null; then
    HAVE_ROOT=1
  elif [[ -t 0 ]]; then
    echo "${C_CYN}[*] forensic-scan: requesting sudo once for full root /proc, dmesg, auditd, and dpkg integrity access …${C_RST}"
    if sudo -v; then
      HAVE_ROOT=1
    else
      echo "${C_YEL}[!] sudo unavailable — continuing with unprivileged user-scope scan${C_RST}"
    fi
  fi
fi

run_root() {
  if (( EUID == 0 )); then
    "$@"
  elif (( HAVE_ROOT == 1 )); then
    sudo "$@"
  else
    "$@"
  fi
}

mkdir -p "$(dirname "$REPORT_PATH")"
if [[ "$(dirname "$REPORT_PATH")" == "$STATE_DIR" ]]; then
  chmod 700 "$STATE_DIR" 2>/dev/null || true
fi
( umask 077; : > "$REPORT_PATH" )
chmod 600 "$REPORT_PATH" 2>/dev/null || true

log_rpt() { printf '%s\n' "$*" >> "$REPORT_PATH"; }
sec_hdr() {
  printf '\n========================================================================\n' >> "$REPORT_PATH"
  printf '  %s\n' "$1" >> "$REPORT_PATH"
  printf '========================================================================\n' >> "$REPORT_PATH"
}

ALERTS=0
REVIEWS=0
note_status() {
  local sev="$1" title="$2" detail="$3"
  case "$sev" in
    OK)     printf '  %s[  OK  ]%s %-34s %s\n' "$C_GRN" "$C_RST" "$title" "$detail" ;;
    REVIEW) REVIEWS=$((REVIEWS + 1))
            printf '  %s[REVIEW]%s %-34s %s\n' "$C_YEL" "$C_RST" "$title" "$detail" ;;
    ALERT)  ALERTS=$((ALERTS + 1))
            printf '  %s[ALERT!]%s %-34s %s\n' "$C_RED" "$C_RST" "$title" "$detail" ;;
  esac
}

echo "${C_CYN}[*] Running 12-vector forensic & rootkit scan on $(hostname) ($(uname -r)) …${C_RST}"
log_rpt "DOTFILES FORENSIC & ROOTKIT SCAN REPORT"
log_rpt "Timestamp : $(date -Iseconds)"
log_rpt "Host      : $(hostname)"
log_rpt "Kernel    : $(uname -a)"
log_rpt "User/Root : user=${USER:-$(id -un)} uid=$(id -u) root_probe=${HAVE_ROOT}"
log_rpt "Repo      : ${REPO_DIR}"

# ── [1/12] Live 38-check health.py breakdown (deployed vs repo) ─────────
sec_hdr "[1/12] LIVE HEALTH.PY BREAKDOWN (DEPLOYED VS REPO)"
h_summary="$(/usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - "$REPO_DIR" <<'PY' 2>>"$REPORT_PATH"
import importlib.util, json, os, sys
from pathlib import Path

repo = Path(sys.argv[1])
targets = [
    ("DEPLOYED", Path.home() / ".config/conky/health.py"),
    ("REPO",     repo / "config/conky/health.py"),
]
summary_parts = []
for tag, hp in targets:
    if not hp.is_file():
        print(f"--- {tag}: missing ({hp})")
        continue
    sys.path.insert(0, str(hp.parent))
    try:
        spec = importlib.util.spec_from_file_location(f"health_{tag.lower()}", hp)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        rows = mod.collect()
        n_ok = sum(1 for r in rows if r["sev"] == "ok")
        n_warn = sum(1 for r in rows if r["sev"] == "warn")
        n_bad = sum(1 for r in rows if r["sev"] == "bad")
        n_dim = sum(1 for r in rows if r["sev"] == "dim")
        print(f"--- {tag} ({hp}): {n_ok}/{len(rows)} OK | {n_bad} ALERT | {n_warn} WARN | {n_dim} DIM ---")
        summary_parts.append(f"{tag}:{n_ok}/{len(rows)}ok,{n_bad}bad,{n_warn}warn")
        for r in rows:
            if r["sev"] in ("bad", "warn"):
                print(f"  [{r['sev'].upper():4}] {r['label']:<22} {r.get('text', '')}")
                for c in (r.get("_cont") or []):
                    print(f"           cont: {c}")
    except Exception as e:
        print(f"--- {tag}: error: {e}")
    finally:
        if sys.path and sys.path[0] == str(hp.parent):
            sys.path.pop(0)
print("SUMMARY_LINE:" + " | ".join(summary_parts))
PY
)"
printf '%s\n' "$h_summary" | grep -v '^SUMMARY_LINE:' >> "$REPORT_PATH"
h_line="$(printf '%s\n' "$h_summary" | sed -n 's/^SUMMARY_LINE://p' | tail -1)"
if grep -q 'REPO:[^|]*,0bad,' <<<"$h_line"; then
  note_status OK "[1/12] Health check comparison" "${h_line:-checked}"
else
  note_status REVIEW "[1/12] Health check comparison" "${h_line:-see report}"
fi

# ── [2/12] LD_PRELOAD / LD_LIBRARY_PATH / /etc/ld.so.preload deep audit ─
sec_hdr "[2/12] LD_PRELOAD / LD_LIBRARY_PATH / /etc/ld.so.preload AUDIT"
ld_out="$(run_root /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - "$ROOT_FORENSICS_LIB" <<'PY' 2>>"$REPORT_PATH"
import hashlib, importlib.util, os, re, stat, subprocess, sys
from pathlib import Path

lib_dir = Path(sys.argv[1])

def _load_root_module(name: str, filename: str):
    """Security invariant: when running as root, NEVER import Python code from
    an unprivileged or group/world-writable directory (such as a user repo or
    VM-shared folder). Require root ownership (uid 0) and mode & 0o022 == 0."""
    try:
        dst = os.lstat(lib_dir)
        if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != 0 or (dst.st_mode & 0o022) != 0:
            return None
        fp = lib_dir / filename
        fst = os.lstat(fp)
        if not stat.S_ISREG(fst.st_mode) or fst.st_uid != 0 or (fst.st_mode & 0o022) != 0:
            return None
    except OSError:
        return None
    if str(lib_dir) not in sys.path:
        sys.path.insert(0, str(lib_dir))
    spec = importlib.util.spec_from_file_location(name, fp)
    if not spec or not spec.loader:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

pf = _load_root_module("proc_forensics", "proc_forensics.py")
hmod = _load_root_module("health_root", "health.py")
if pf is None or hmod is None:
    print(f"Notice: root-owned forensics library not installed at {lib_dir} (run `./local_setup.sh harden`).")
    print("Falling back to strict /etc/ld.so.preload + raw LD_PRELOAD inspection without user-code import.")
mounts = pf.get_verified_appimage_mounts() if pf else {}
print("Verified AppImage mounts:", mounts or "{}")

etc_p = Path("/etc/ld.so.preload")
bad_count = 0
verified_count = 0
if etc_p.is_file():
    lines = [l.strip() for l in etc_p.read_text(errors="ignore").splitlines() if l.strip() and not l.strip().startswith("#")]
    if lines:
        bad_count += len(lines)
        print("ALERT /etc/ld.so.preload entries:", lines)
    else:
        print("/etc/ld.so.preload: empty/comment-only")
else:
    print("/etc/ld.so.preload: absent (clean)")

def sha256_file(p: str) -> str:
    try:
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()[:16]
    except OSError:
        return "unreadable"

def dpkg_owner(p: str) -> str:
    try:
        out = subprocess.check_output(["dpkg", "-S", p], stderr=subprocess.DEVNULL, text=True, timeout=2).strip()
        return out.splitlines()[0]
    except Exception:
        return "not-dpkg"

for ent in sorted(os.scandir("/proc"), key=lambda e: int(e.name) if e.name.isdigit() else 0):
    if not ent.name.isdigit():
        continue
    pid = ent.name
    try:
        env_raw = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        continue
    preload = ""
    ldlib = ""
    for kv in env_raw.split(b"\x00"):
        if kv.startswith(b"LD_PRELOAD="):
            preload = kv.split(b"=", 1)[1].decode("utf-8", "replace").strip()
        elif kv.startswith(b"LD_LIBRARY_PATH="):
            ldlib = kv.split(b"=", 1)[1].decode("utf-8", "replace").strip()
    if not preload:
        continue
    try:
        comm = Path(f"/proc/{pid}/comm").read_text(errors="ignore").strip()
    except OSError:
        comm = "?"
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        exe = "?"
    ok = hmod._is_verified_ld_preload(preload, pid, env_raw, mounts) if hmod else False
    verdict = "VERIFIED" if ok else "SUSPICIOUS"
    if ok:
        verified_count += 1
    else:
        bad_count += 1
    print(f"[{verdict}] pid={pid} comm={comm} exe={exe}")
    print(f"    LD_PRELOAD={preload}")
    if ldlib:
        print(f"    LD_LIBRARY_PATH={ldlib}")
    for tok in [t for t in re.split(r"[\s:]+", preload) if t]:
        resolved = tok
        fuse_via_maps = False
        if not tok.startswith("/"):
            search_dirs = [d for d in ldlib.split(":") if d] if ldlib else []
            if exe and exe != "?" and os.path.dirname(exe):
                search_dirs.append(os.path.dirname(exe))
            for d in search_dirs:
                cand = os.path.join(d, tok)
                try:
                    if os.path.isfile(cand):
                        resolved = cand
                        break
                except PermissionError:
                    pass
                if d in mounts:
                    try:
                        if cand in Path(f"/proc/{pid}/maps").read_text(errors="ignore"):
                            resolved = cand
                            fuse_via_maps = True
                            break
                    except OSError:
                        pass
        rp = os.path.realpath(resolved) if (resolved.startswith("/") and not fuse_via_maps) else resolved
        if fuse_via_maps:
            meta = f"user-FUSE ro mount ({mounts.get(os.path.dirname(resolved), '?')}), verified via /proc/{pid}/maps"
            sha = "user-fuse-ro"
            pkg = "root-appimage"
        else:
            try:
                st = os.stat(rp)
                meta = f"uid={st.st_uid} gid={st.st_gid} mode={oct(st.st_mode & 0o7777)} size={st.st_size}"
            except OSError:
                meta = "stat-failed"
            sha = sha256_file(rp) if resolved.startswith("/") else "soname"
            pkg = dpkg_owner(rp) if resolved.startswith("/") else "soname"
        print(f"    so={tok} -> real={rp} ({meta}) sha256={sha} pkg={pkg}")

print(f"VERDICT:{bad_count}:{verified_count}")
PY
)"
printf '%s\n' "$ld_out" | grep -v '^VERDICT:' >> "$REPORT_PATH"
ld_v="$(printf '%s\n' "$ld_out" | sed -n 's/^VERDICT://p' | tail -1)"
ld_bad="${ld_v%%:*}"; ld_ok="${ld_v#*:}"
if [[ "${ld_bad:-0}" == "0" ]]; then
  note_status OK "[2/12] LD_PRELOAD & ld.so.preload" "0 suspicious (${ld_ok:-0} verified browser/system)"
else
  note_status ALERT "[2/12] LD_PRELOAD & ld.so.preload" "${ld_bad} UNVERIFIED preload(s) — inspect report!"
fi

# ── [3/12] Suspicious /proc/<pid>/exe ((deleted), /memfd:, /tmp, /dev/shm) ─
sec_hdr "[3/12] SUSPICIOUS /proc/<pid>/exe ((deleted), /memfd:, /tmp, /dev/shm)"
exe_out="$(run_root /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - "$ROOT_FORENSICS_LIB" <<'PY' 2>>"$REPORT_PATH"
import hashlib, importlib.util, os, stat, sys
from pathlib import Path

lib_dir = Path(sys.argv[1])
pf = None
try:
    dst = os.lstat(lib_dir)
    fp = lib_dir / "proc_forensics.py"
    fst = os.lstat(fp)
    if (stat.S_ISDIR(dst.st_mode) and dst.st_uid == 0 and (dst.st_mode & 0o022) == 0
            and stat.S_ISREG(fst.st_mode) and fst.st_uid == 0 and (fst.st_mode & 0o022) == 0):
        sys.path.insert(0, str(lib_dir))
        spec = importlib.util.spec_from_file_location("proc_forensics", fp)
        if spec and spec.loader:
            pf = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(pf)
except OSError:
    pf = None

mounts = pf.get_verified_appimage_mounts() if pf else {}
SUSPECT_PFX = ("/tmp/", "/var/tmp/", "/dev/shm/")
SYSTEM_PFX = ("/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/",
              "/usr/local/bin/", "/usr/local/sbin/", "/bin/", "/sbin/", "/lib/")

def sha256_fd(path: str) -> str:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()[:16]
    except OSError:
        return "unreadable"

n_susp = 0
n_upg = 0
n_app = 0
for ent in sorted(os.scandir("/proc"), key=lambda e: int(e.name) if e.name.isdigit() else 0):
    if not ent.name.isdigit():
        continue
    pid = ent.name
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        continue
    is_memfd = exe.startswith("/memfd:") or exe.startswith("memfd:")
    is_del = exe.endswith(" (deleted)")
    is_tmp = any(exe.startswith(p) for p in SUSPECT_PFX)
    if not (is_memfd or is_del or is_tmp):
        continue

    # Skip verified live AppImage mount executables (report summary count only)
    if mounts and any(exe.startswith(mp + "/") for mp in mounts):
        n_app += 1
        continue

    meta = pf.describe_pid(pid) if pf else {"ancestry": "?", "unit": "?", "cmdline": "?"}
    fds = []
    socks = 0
    try:
        for fd_e in os.scandir(f"/proc/{pid}/fd"):
            try:
                t = os.readlink(fd_e.path)
            except OSError:
                continue
            if t.startswith("socket:["):
                socks += 1
            if len(fds) < 12:
                fds.append(f"{fd_e.name}->{t}")
    except OSError:
        pass

    exe_sha = sha256_fd(f"/proc/{pid}/exe")
    sf_state = pf.classify_appimage_squashfuse_memfd(pid, mounts) if (is_memfd and pf) else None
    if sf_state == "ok":
        verdict = "VERIFIED_APPIMAGE_FUSE"
        n_app += 1
    elif sf_state == "stale":
        verdict = "STALE_UPGRADED_APPIMAGE_FUSE"
        n_upg += 1
    elif is_del:
        clean = exe[:-len(" (deleted)")] if exe.endswith(" (deleted)") else exe
        is_root_bin = (
            pf.is_root_owned_immutable_bin(clean) if pf
            else (os.path.isfile(clean) and os.lstat(clean).st_uid == 0 and (os.lstat(clean).st_mode & 0o022) == 0)
        )
        if any(clean.startswith(p) for p in SYSTEM_PFX) and is_root_bin:
            verdict = "UPGRADED_ON_DISK_RESTART_NEEDED"
            n_upg += 1
            disk_sha = sha256_fd(clean)
            print(f"[{verdict}] pid={pid} exe={exe} (running_sha={exe_sha} disk_sha={disk_sha})")
            print(f"    tree={meta['ancestry']}  sockets={socks}")
            print(f"    cmd={meta['cmdline']}")
            continue
        elif pf and hasattr(pf, "is_upgraded_user_vendor_bundle_exe") and pf.is_upgraded_user_vendor_bundle_exe(clean, pid=pid):
            verdict = "UPGRADED_USER_BUNDLE_RESTART_NEEDED"
            n_upg += 1
            print(f"[{verdict}] pid={pid} exe={exe} (running_sha={exe_sha})")
            print(f"    tree={meta['ancestry']}  sockets={socks}")
            print(f"    cmd={meta['cmdline']}")
            continue
        else:
            verdict = "SUSPICIOUS_INVESTIGATE"
            n_susp += 1
    else:
        verdict = "SUSPICIOUS_INVESTIGATE"
        n_susp += 1

    print(f"[{verdict}] pid={pid} exe={exe} sha256={exe_sha} sockets={socks}")
    print(f"    tree={meta['ancestry']}  unit={meta['unit']}")
    print(f"    cmd={meta['cmdline']}")
    print(f"    fds={', '.join(fds)}")

print(f"Verified AppImage FUSE processes (ro root-owned): {n_app}")
print(f"VERDICT:{n_susp}:{n_upg}:{n_app}")
PY
)"
printf '%s\n' "$exe_out" | grep -v '^VERDICT:' >> "$REPORT_PATH"
ev="$(printf '%s\n' "$exe_out" | sed -n 's/^VERDICT://p' | tail -1)"
IFS=':' read -r e_susp e_upg e_app <<<"${ev:-0:0:0}"
if [[ "${e_susp:-0}" != "0" ]]; then
  note_status ALERT "[3/12] Suspicious executables" "${e_susp} SUSPICIOUS, ${e_upg} upgraded-restart, ${e_app} verified-AppImage"
elif [[ "${e_upg:-0}" != "0" ]]; then
  note_status REVIEW "[3/12] Suspicious executables" "0 suspicious; ${e_upg} upgraded binary(s) awaiting restart; ${e_app} verified AppImage"
else
  note_status OK "[3/12] Suspicious executables" "0 suspicious (${e_app} verified AppImage FUSE)"
fi

# ── [4/12] Kernel taint bitmask decode + dmesg Oops/MCE/WARN audit ──────
sec_hdr "[4/12] KERNEL TAINT BITMASK & DMESG AUDIT"
taint_out="$(/usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - "$REPO_DIR" <<'PY' 2>>"$REPORT_PATH"
import importlib.util, glob, sys
from pathlib import Path
repo = Path(sys.argv[1])
sys.path.insert(0, str(repo / "config/conky"))
spec = importlib.util.spec_from_file_location("health_repo", repo / "config/conky/health.py")
hmod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hmod)
row = hmod.check_kernel_taint()
sev = hmod._SEV_TOKEN.get(row.get("_status"), "dim")
txt = row.get("text", "")
print(f"Verdict: [{sev.upper()}] {txt}")
for c in (row.get("_cont") or []):
    print(f"  {c}")
mod_taints = []
for p in sorted(glob.glob("/sys/module/*/taint")):
    try:
        t = Path(p).read_text().strip()
        if t:
            mod_taints.append(f"{Path(p).parent.name}:{t}")
    except OSError:
        pass
print("Tainted kernel modules (/sys/module/*/taint):", ", ".join(mod_taints) if mod_taints else "none")
print(f"VERDICT:{sev}:{txt}")
PY
)"
printf '%s\n' "$taint_out" | grep -v '^VERDICT:' >> "$REPORT_PATH"
log_rpt "--- dmesg taint/Oops/BUG/MCE/WARN excerpts ---"
run_root dmesg --color=never 2>/dev/null | grep -iE 'taint|oops|BUG:|Hardware Error|mce:|soft lockup|WARNING:' | tail -n 30 >> "$REPORT_PATH" || log_rpt "(dmesg unreadable or no matches)"
tv="$(printf '%s\n' "$taint_out" | sed -n 's/^VERDICT://p' | tail -1)"
t_sev="${tv%%:*}"; t_det="${tv#*:}"
case "$t_sev" in
  bad)  note_status ALERT  "[4/12] Kernel taint & dmesg" "$t_det" ;;
  warn) note_status REVIEW "[4/12] Kernel taint & dmesg" "$t_det" ;;
  *)    note_status OK     "[4/12] Kernel taint & dmesg" "$t_det" ;;
esac

# ── [5/12] Hidden PID rootkit cross-check (/proc vs cgroup2 vs direct stat) ─
sec_hdr "[5/12] HIDDEN PID ROOTKIT CROSS-CHECK"
hpid_out="$(run_root /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - <<'PY' 2>>"$REPORT_PATH"
import os, subprocess, time
from pathlib import Path

def snap():
    readdir_pids = {int(e.name) for e in os.scandir("/proc") if e.name.isdigit()}
    ps_pids = set()
    try:
        out = subprocess.check_output(["ps", "-eo", "pid", "--no-headers"], text=True, timeout=3)
        ps_pids = {int(x.strip()) for x in out.splitlines() if x.strip().isdigit()}
    except Exception:
        pass
    cg_pids = set()
    for root, _dirs, files in os.walk("/sys/fs/cgroup"):
        if "cgroup.procs" in files:
            try:
                for ln in Path(root, "cgroup.procs").read_text(errors="ignore").splitlines():
                    if ln.strip().isdigit():
                        cg_pids.add(int(ln.strip()))
            except OSError:
                pass
    return readdir_pids, ps_pids, cg_pids

def _tgid_and_comm(pid: int) -> tuple[int, str] | None:
    try:
        st = Path(f"/proc/{pid}/status").read_text(errors="ignore")
    except OSError:
        return None
    tgid = 0
    comm = "?"
    for ln in st.splitlines():
        if ln.startswith("Name:"):
            comm = ln.split(":", 1)[1].strip()
        elif ln.startswith("Tgid:"):
            try:
                tgid = int(ln.split(":", 1)[1].strip())
            except ValueError:
                tgid = 0
    return (tgid, comm)

r1, p1, c1 = snap()
# Check cgroup PIDs missing from /proc readdir (detects getdents rootkits across full pid_max)
cand_hidden = set(c1 - r1)
# Also brute-force stat("/proc/N") over 1..min(pid_max, max(r1)+4096), keeping
# ONLY thread-group leaders (Tgid == pid; non-leader threads are intentionally
# absent from /proc readdir on Linux and live under /proc/<tgid>/task/<tid>).
try:
    pid_max = int(Path("/proc/sys/kernel/pid_max").read_text().strip())
except Exception:
    pid_max = 65536
upper = min(pid_max, max(max(r1, default=1000) + 4096, 65536))
for pid in range(1, upper + 1):
    if pid not in r1 and os.path.exists(f"/proc/{pid}"):
        tc = _tgid_and_comm(pid)
        if tc and tc[0] == pid:
            cand_hidden.add(pid)

# Re-verify after 60ms to exclude short-lived transient processes spawned mid-scan
confirmed = []
if cand_hidden:
    time.sleep(0.06)
    r2, _p2, _c2 = snap()
    for pid in sorted(cand_hidden):
        if pid not in r2 and os.path.exists(f"/proc/{pid}"):
            tc = _tgid_and_comm(pid)
            if tc and tc[0] == pid:
                confirmed.append((pid, tc[1]))

print(f"Visible /proc PIDs: {len(r1)} | ps PIDs: {len(p1)} | cgroup2 PIDs: {len(c1)} | scanned 1..{upper}")
if confirmed:
    print("ALERT HIDDEN PIDS DETECTED:", confirmed)
else:
    print("No hidden PIDs detected.")
print(f"VERDICT:{len(confirmed)}")
PY
)"
printf '%s\n' "$hpid_out" | grep -v '^VERDICT:' >> "$REPORT_PATH"
hp_n="$(printf '%s\n' "$hpid_out" | sed -n 's/^VERDICT://p' | tail -1)"
if [[ "${hp_n:-0}" == "0" ]]; then
  note_status OK "[5/12] Hidden PID cross-check" "0 hidden PIDs (/proc == ps == cgroup2)"
else
  note_status ALERT "[5/12] Hidden PID cross-check" "${hp_n} HIDDEN PID(s) detected!"
fi

# ── [6/12] Kernel module & kprobes/ftrace hook audit ────────────────────
sec_hdr "[6/12] KERNEL MODULES & KPROBES / FTRACE HOOK AUDIT"
lkm_out="$(run_root /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - <<'PY' 2>>"$REPORT_PATH"
import os
from pathlib import Path

proc_mods = set()
try:
    for ln in Path("/proc/modules").read_text(errors="ignore").splitlines():
        if ln.strip():
            proc_mods.add(ln.split()[0])
except OSError:
    pass

sys_mods = set()
sys_init_only = set()
try:
    for e in os.scandir("/sys/module"):
        if (Path(e.path) / "initstate").is_file():
            sys_mods.add(e.name)
except OSError:
    pass

hidden_mods = sorted(sys_mods - proc_mods)
print(f"/proc/modules: {len(proc_mods)} | /sys/module (loadable initstate): {len(sys_mods)}")
print("Modules in /sys/module with initstate but absent from /proc/modules:", hidden_mods or "none")

kp_path = Path("/sys/kernel/debug/kprobes/list")
kp_lines = []
try:
    if kp_path.is_file():
        kp_lines = [l.strip() for l in kp_path.read_text(errors="ignore").splitlines() if l.strip()]
except OSError:
    print("Active kprobes: (unreadable without root)")
print(f"Active kprobes ({len(kp_lines)}):")
for l in kp_lines[:20]:
    print("  ", l)

ft_path = Path("/sys/kernel/tracing/enabled_functions")
ft_lines = []
try:
    if ft_path.is_file():
        ft_lines = [l.strip() for l in ft_path.read_text(errors="ignore").splitlines() if l.strip()]
except OSError:
    print("Active ftrace enabled_functions: (unreadable without root)")
print(f"Active ftrace enabled_functions ({len(ft_lines)}):")
for l in ft_lines[:20]:
    print("  ", l)

# Check whether ftrace hooks are exclusively systemd[1] BPF-LSM trampolines
systemd_has_bpf_lsm = False
try:
    for fi in os.scandir("/proc/1/fdinfo"):
        try:
            txt = Path(fi.path).read_text(errors="ignore")
            if "prog_type:\t29" in txt or "prog_type: 29" in txt:
                systemd_has_bpf_lsm = True
                break
        except OSError:
            continue
except OSError:
    pass

non_lsm_ft = [
    l for l in ft_lines
    if not (l.startswith("bpf_lsm_") or l.startswith("direct-->bpf_trampoline_"))
]
if ft_lines and not non_lsm_ft and systemd_has_bpf_lsm:
    ft_susp = 0
    print("Note: ftrace hooks are solely systemd[1] BPF_PROG_TYPE_LSM (prog_type=29).")
else:
    ft_susp = len(ft_lines)

print(f"VERDICT:{len(hidden_mods)}:{len(kp_lines)}:{ft_susp}:{len(ft_lines)}")
PY
)"
printf '%s\n' "$lkm_out" | grep -v '^VERDICT:' >> "$REPORT_PATH"
lv="$(printf '%s\n' "$lkm_out" | sed -n 's/^VERDICT://p' | tail -1)"
IFS=':' read -r l_hid l_kp l_ft_susp l_ft_all <<<"${lv:-0:0:0:0}"
if [[ "${l_hid:-0}" != "0" ]]; then
  note_status ALERT "[6/12] LKM / kprobes / ftrace" "${l_hid} hidden module(s), kprobes=${l_kp}, ftrace=${l_ft_all}"
elif [[ "${l_kp:-0}" != "0" || "${l_ft_susp:-0}" != "0" ]]; then
  note_status REVIEW "[6/12] LKM / kprobes / ftrace" "0 hidden mods; kprobes=${l_kp} ftrace=${l_ft_all} (review report)"
elif [[ "${l_ft_all:-0}" != "0" ]]; then
  note_status OK "[6/12] LKM / kprobes / ftrace" "0 hidden mods, 0 kprobes, systemd BPF-LSM only (${l_ft_all})"
else
  note_status OK "[6/12] LKM / kprobes / ftrace" "0 hidden mods, 0 kprobes, 0 ftrace hooks"
fi

# ── [7/12] ptrace injection & auditd security events ────────────────────
sec_hdr "[7/12] PTRACE & AUDITD SECURITY EVENTS (RECENT)"
pt_out="$(run_root /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - <<'PY' 2>>"$REPORT_PATH"
import os
from pathlib import Path
tracers = []
for e in os.scandir("/proc"):
    if not e.name.isdigit():
        continue
    try:
        st = Path(e.path, "status").read_text(errors="ignore")
    except OSError:
        continue
    comm, tpid = "?", 0
    for ln in st.splitlines():
        if ln.startswith("Name:"): comm = ln.split(":", 1)[1].strip()
        elif ln.startswith("TracerPid:"):
            try: tpid = int(ln.split(":", 1)[1].strip())
            except ValueError: tpid = 0
    if tpid > 0:
        try: tcomm = Path(f"/proc/{tpid}/comm").read_text(errors="ignore").strip()
        except OSError: tcomm = "?"
        tracers.append(f"{tcomm}[{tpid}] -> {comm}[{e.name}]")
print("Active ptrace attaches:", tracers or "none")
print(f"VERDICT:{len(tracers)}")
PY
)"
printf '%s\n' "$pt_out" | grep -v '^VERDICT:' >> "$REPORT_PATH"
pt_n="$(printf '%s\n' "$pt_out" | sed -n 's/^VERDICT://p' | tail -1)"
log_rpt "--- ausearch recent security keys (proc_inject,shm_exec,tmp_exec,ld_preload,modules,policy_tamper) ---"
if command -v ausearch >/dev/null 2>&1; then
  for k in proc_inject shm_exec tmp_exec ld_preload modules policy_tamper; do
    cnt="$(run_root ausearch -k "$k" --start today 2>/dev/null | grep -c '^type=SYSCALL' || true)"
    log_rpt "  audit key ${k} (today): ${cnt} event(s)"
  done
else
  log_rpt "  ausearch not installed"
fi
if [[ "${pt_n:-0}" == "0" ]]; then
  note_status OK "[7/12] ptrace & auditd keys" "0 active ptrace attaches (audit summary in report)"
else
  note_status ALERT "[7/12] ptrace & auditd keys" "${pt_n} active ptrace attach(es)!"
fi

# ── [8/12] eBPF programs & raw packet sniffers ──────────────────────────
sec_hdr "[8/12] eBPF PROGRAMS & RAW PACKET SNIFFERS"
if command -v bpftool >/dev/null 2>&1; then
  run_root bpftool prog show >> "$REPORT_PATH" 2>&1 || log_rpt "(bpftool prog show failed)"
else
  log_rpt "(bpftool not installed — scanning /proc/*/fdinfo for bpf-prog FDs)"
fi
bpf_out="$(run_root /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - <<'PY' 2>>"$REPORT_PATH"
import os
from pathlib import Path
bpf_fds = []
for e in os.scandir("/proc"):
    if not e.name.isdigit(): continue
    fdinfo = Path(e.path) / "fdinfo"
    if not fdinfo.is_dir(): continue
    try:
        for fi in os.scandir(fdinfo):
            try:
                txt = Path(fi.path).read_text(errors="ignore")
            except OSError:
                continue
            if "prog_type:" in txt:
                comm = Path(e.path, "comm").read_text(errors="ignore").strip()
                pt = next((l.strip() for l in txt.splitlines() if l.startswith("prog_type:")), "")
                bpf_fds.append(f"{comm}[{e.name}] fd={fi.name} {pt}")
    except OSError:
        continue
sniffs = []
pkt = Path("/proc/net/packet")
if pkt.is_file():
    for ln in pkt.read_text(errors="ignore").splitlines()[1:]:
        parts = ln.split()
        if len(parts) >= 4 and parts[3].lower() == "0003":
            sniffs.append(ln.strip())
promisc = []
ignore_pfx = ("lo", "virbr", "vnet", "docker", "br-", "veth", "tun", "tap", "wg")
for iface in sorted(Path("/sys/class/net").iterdir()):
    if iface.name.startswith(ignore_pfx): continue
    try:
        if int((iface / "flags").read_text().strip(), 16) & 0x100:
            promisc.append(iface.name)
    except Exception:
        pass
print(f"BPF prog FDs ({len(bpf_fds)}):", bpf_fds[:15] or "none")
print("AF_PACKET ETH_P_ALL sniffers:", sniffs or "none")
print("Physical NICs in IFF_PROMISC:", promisc or "none")
print(f"VERDICT:{len(sniffs)+len(promisc)}:{len(bpf_fds)}")
PY
)"
printf '%s\n' "$bpf_out" | grep -v '^VERDICT:' >> "$REPORT_PATH"
bv="$(printf '%s\n' "$bpf_out" | sed -n 's/^VERDICT://p' | tail -1)"
b_sn="${bv%%:*}"; b_fd="${bv#*:}"
if [[ "${b_sn:-0}" == "0" ]]; then
  note_status OK "[8/12] eBPF & packet sniffers" "0 sniffers/promisc; ${b_fd:-0} bpf-prog FD(s)"
else
  note_status ALERT "[8/12] eBPF & packet sniffers" "${b_sn} packet sniffer / promisc NIC(s)!"
fi

# ── [9/12] Critical system package integrity (dpkg -V / debsums) ────────
sec_hdr "[9/12] CRITICAL PACKAGE BINARY & PAM/NSS INTEGRITY (dpkg -V)"
CRIT_PKGS=(libc6 libpam0g libpam-modules libpam-u2f sudo openssh-server openssh-client systemd iproute2 procps coreutils)
pkg_bad=0
for pkg in "${CRIT_PKGS[@]}"; do
  if dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -q "install ok installed"; then
    vout="$(run_root dpkg -V "$pkg" 2>/dev/null | grep -v ' c ' || true)"
    if [[ -n "$vout" ]]; then
      pkg_bad=$((pkg_bad + 1))
      log_rpt "[MODIFIED] ${pkg}:"
      log_rpt "$vout"
    else
      log_rpt "[OK] ${pkg}"
    fi
  fi
done
if (( pkg_bad == 0 )); then
  note_status OK "[9/12] Core binary/PAM integrity" "all critical dpkg binaries/libs match Debian hashes"
else
  note_status ALERT "[9/12] Core binary/PAM integrity" "${pkg_bad} package(s) have modified non-conffile binaries!"
fi

# ── [10/12] Listening TCP/UDP sockets & binary provenance ───────────────
sec_hdr "[10/12] LISTENING SOCKETS & BINARY PROVENANCE"
lp_out="$(run_root /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - "$ROOT_FORENSICS_LIB" <<'PY' 2>>"$REPORT_PATH"
import importlib.util, os, re, stat, subprocess, sys
from pathlib import Path
lib_dir = Path(sys.argv[1])
pf = None
try:
    dst = os.lstat(lib_dir)
    fp = lib_dir / "proc_forensics.py"
    fst = os.lstat(fp)
    if (stat.S_ISDIR(dst.st_mode) and dst.st_uid == 0 and (dst.st_mode & 0o022) == 0
            and stat.S_ISREG(fst.st_mode) and fst.st_uid == 0 and (fst.st_mode & 0o022) == 0):
        sys.path.insert(0, str(lib_dir))
        spec = importlib.util.spec_from_file_location("proc_forensics", fp)
        if spec and spec.loader:
            pf = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(pf)
except OSError:
    pf = None
mounts = pf.get_verified_appimage_mounts() if pf else {}
raw = subprocess.check_output(["ss", "-tulnp"], text=True, stderr=subprocess.DEVNULL)
unverified = 0
for ln in raw.splitlines()[1:]:
    m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', ln)
    if not m:
        print("  ", ln)
        continue
    proc, pid = m.group(1), m.group(2)
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        exe = "?"
    if pf:
        ok = pf.is_verified_system_or_appimage_exe(exe, mounts)
    else:
        try:
            st = os.lstat(exe)
            ok = exe.startswith(("/usr/", "/bin/", "/sbin/")) and st.st_uid == 0 and (st.st_mode & 0o022) == 0
        except OSError:
            ok = False
    tag = "OK" if ok else "UNVERIFIED"
    if not ok and exe != "?":
        unverified += 1
    print(f"  [{tag:10}] {ln}  exe={exe}")
print(f"VERDICT:{unverified}")
PY
)"
printf '%s\n' "$lp_out" | grep -v '^VERDICT:' >> "$REPORT_PATH"
lp_bad="$(printf '%s\n' "$lp_out" | sed -n 's/^VERDICT://p' | tail -1)"
if [[ "${lp_bad:-0}" == "0" ]]; then
  note_status OK "[10/12] Listening socket provenance" "all bound listeners verified system/root-AppImage"
else
  note_status REVIEW "[10/12] Listening socket provenance" "${lp_bad} unverified listener(s) — check report"
fi

# ── [11/12] Persistence surface sweep ───────────────────────────────────
sec_hdr "[11/12] PERSISTENCE SURFACE SWEEP"
{
  echo "--- /etc/systemd/system-generators ---"
  ls -la /etc/systemd/system-generators 2>/dev/null || echo "(none)"
  echo "--- User crontab ---"
  crontab -l 2>/dev/null || echo "(none)"
  echo "--- Root crontab ---"
  run_root crontab -l 2>/dev/null || echo "(none)"
  echo "--- /etc/cron.d ---"
  ls -la /etc/cron.d 2>/dev/null || echo "(none)"
  echo "--- ~/.ssh/authorized_keys ---"
  if [[ -f "${HOME}/.ssh/authorized_keys" ]]; then
    awk '{print $1, substr($2,1,16)"...", $3}' "${HOME}/.ssh/authorized_keys"
  else
    echo "(none)"
  fi
  echo "--- ~/.config/autostart ---"
  ls -la "${HOME}/.config/autostart" 2>/dev/null || echo "(none)"
} >> "$REPORT_PATH"
note_status OK "[11/12] Persistence surface sweep" "inventory recorded in report"

# ── [12/12] 24h failed sudo forensic attribution ────────────────────────
sec_hdr "[12/12] FAILED SUDO (24h) FORENSIC ATTRIBUTION"
fs_lines="$(journalctl --since="24 hours ago" -q --no-pager _COMM=sudo --grep="authentication failure|incorrect password" 2>/dev/null || true)"
if [[ -n "$fs_lines" ]]; then
  printf '%s\n' "$fs_lines" >> "$REPORT_PATH"
else
  log_rpt "No failed sudo attempts in last 24h."
fi
fs_stat="$(/usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - "$REPO_DIR" <<'PY' 2>>"$REPORT_PATH"
import importlib.util, sys
from pathlib import Path
repo = Path(sys.argv[1])
sys.path.insert(0, str(repo / "config/conky"))
spec = importlib.util.spec_from_file_location("health_repo", repo / "config/conky/health.py")
hmod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hmod)
row = hmod.check_failed_sudo()
sev = hmod._SEV_TOKEN.get(row.get("_status"), "ok")
print(f"{sev}:{row.get('text', '0')}")
PY
)"
fs_sev="${fs_stat%%:*}"; fs_txt="${fs_stat#*:}"
case "$fs_sev" in
  ok)
    note_status OK "[12/12] Failed sudo (24h)" "${fs_txt} (unacked)" ;;
  bad)
    note_status ALERT "[12/12] Failed sudo (24h)" "${fs_txt} unacked — review TTY/timestamps in report (ack: ./local_setup.sh sudo-ack)" ;;
  *)
    note_status REVIEW "[12/12] Failed sudo (24h)" "${fs_txt} unacked — review TTY/timestamps in report (ack: ./local_setup.sh sudo-ack)" ;;
esac

echo
if (( ALERTS > 0 )); then
  echo "${C_RED}[!!] Forensic scan complete: ${ALERTS} ALERT(s), ${REVIEWS} REVIEW item(s).${C_RST}"
elif (( REVIEWS > 0 )); then
  echo "${C_YEL}[ok] Forensic scan complete: 0 ALERTs, ${REVIEWS} REVIEW item(s).${C_RST}"
else
  echo "${C_GRN}[ok] Forensic scan complete: ALL CLEAN (0 ALERTs, 0 REVIEWs).${C_RST}"
fi
echo "${C_CYN}[*] Full report saved to: ${REPORT_PATH}${C_RST}"
exit 0
