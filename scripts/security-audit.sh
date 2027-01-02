#!/usr/bin/env bash
# scripts/security-audit.sh
#
# Automated Security-by-Design invariant & PII gate for dotfiles and Generic-OS.
# Enforces deterministic architectural invariants (never security-by-obscurity)
# so regressions, PII leaks, privilege-boundary holes, or supply-chain drift fail
# loudly both locally (`./local_setup.sh security-audit`) and in CI.
#
# Usage:
#   ./scripts/security-audit.sh [--ci] [--json] [--skip-drift]
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
PARENT_DIR="$(cd -- "${REPO_DIR}/.." && pwd)"
GENERIC_OS_DIR=""
if [[ -d "${PARENT_DIR}/Generic-OS/iso" ]]; then
  GENERIC_OS_DIR="${PARENT_DIR}/Generic-OS"
elif [[ -d "${REPO_DIR}/../iso" ]]; then
  # Running from inside Generic-OS/dotfiles submodule
  GENERIC_OS_DIR="$(cd -- "${REPO_DIR}/.." && pwd)"
fi

CI_MODE=0
JSON_MODE=0
SKIP_DRIFT=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ci)         CI_MODE=1 ;;
    --json)       JSON_MODE=1 ;;
    --skip-drift) SKIP_DRIFT=1 ;;
    -h|--help)
      sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
  shift
done

/usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - "$REPO_DIR" "${GENERIC_OS_DIR}" "$CI_MODE" "$JSON_MODE" "$SKIP_DRIFT" <<'PYEOF'
from __future__ import annotations

import base64
import glob
import hashlib
import json
import os
import py_compile
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

repo = Path(sys.argv[1]).resolve()
gen_os = Path(sys.argv[2]).resolve() if sys.argv[2] else None
ci_mode = sys.argv[3] == "1"
json_mode = sys.argv[4] == "1"
skip_drift = sys.argv[5] == "1"

results: list[dict] = []


def _openpgp_primary_fingerprints(path: Path) -> list[str]:
    """Extract RFC 4880 primary public-key fingerprints (Tag 6) in pure Python stdlib."""
    raw = path.read_bytes()
    if b"-----BEGIN PGP PUBLIC KEY BLOCK-----" in raw:
        lines: list[str] = []
        in_body = False
        for ln in raw.decode("ascii", errors="ignore").splitlines():
            s = ln.strip()
            if s == "-----BEGIN PGP PUBLIC KEY BLOCK-----":
                in_body = True
                continue
            if s == "-----END PGP PUBLIC KEY BLOCK-----":
                break
            if not in_body or not s or ":" in s or s.startswith("="):
                continue
            lines.append(s)
        data = base64.b64decode("".join(lines))
    else:
        data = raw

    fps: list[str] = []
    i = 0
    n = len(data)
    while i < n:
        hdr = data[i]
        if not (hdr & 0x80):
            raise ValueError("invalid OpenPGP packet header")
        i += 1
        if hdr & 0x40:  # New packet format
            tag = hdr & 0x3F
            b0 = data[i]; i += 1
            if b0 < 192:
                plen = b0
            elif b0 < 224:
                plen = ((b0 - 192) << 8) + data[i] + 192; i += 1
            elif b0 == 255:
                plen = int.from_bytes(data[i:i + 4], "big"); i += 4
            else:
                raise ValueError("unsupported partial body length")
        else:  # Old packet format
            tag = (hdr >> 2) & 0x0F
            ltype = hdr & 0x03
            if ltype == 0:
                plen = data[i]; i += 1
            elif ltype == 1:
                plen = int.from_bytes(data[i:i + 2], "big"); i += 2
            elif ltype == 2:
                plen = int.from_bytes(data[i:i + 4], "big"); i += 4
            else:
                plen = n - i
        body = data[i:i + plen]
        i += plen
        if tag == 6 and body:  # Tag 6 = primary Public-Key (Tag 14 = subkey)
            ver = body[0]
            if ver == 4:
                fps.append(hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper())
            elif ver == 6:
                fps.append(hashlib.sha256(b"\x9b" + len(body).to_bytes(4, "big") + body).hexdigest().upper())
            else:
                fps.append(f"UNSUPPORTED_VER_{ver}")
    return fps


def record(gate: str, ok: bool, detail: str, findings: list[str] | None = None) -> None:
    results.append({
        "gate": gate,
        "ok": ok,
        "detail": detail,
        "findings": findings or [],
    })


def list_repo_files(root: Path) -> list[Path]:
    """Enumerate all git-tracked + non-ignored untracked files under root."""
    try:
        out = subprocess.check_output(
            ["git", "-c", "safe.directory=*", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            stderr=subprocess.DEVNULL,
        )
        files = []
        for raw in out.split(b"\x00"):
            if not raw:
                continue
            p = root / raw.decode("utf-8", "surrogateescape")
            if p.is_file() and not p.is_symlink():
                files.append(p)
        return files
    except Exception:
        skip_iso_dirs = {
            "chroot", "binary", "cache", ".build", "out",
            "includes.chroot", "includes.chroot_before_packages",
        }
        files = []
        for p in root.rglob("*"):
            if ".git" in p.parts or ".research" in p.parts or "__pycache__" in p.parts:
                continue
            if "iso" in p.parts and any(sd in p.parts for sd in skip_iso_dirs):
                continue
            if p.is_file() and not p.is_symlink():
                files.append(p)
        return files


# ── Gate 1: PII, Secret & Artifact Hygiene ───────────────────────────────
def gate_pii_hygiene() -> None:
    findings: list[str] = []
    scan_roots = [repo]
    if gen_os and gen_os != repo:
        scan_roots.append(gen_os)

    secret_patterns = [
        ("private-key-block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----")),
        ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
        ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
        ("slack-token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
        ("anthropic-openai-key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}\b")),
    ]
    mac_re = re.compile(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b")
    # Allowed documentation / synthetic MAC prefixes (RFC 7042 00:00:5e:00:53:*,
    # locally-administered 02:*, broadcast ff:ff, zero 00:00, and dummy aa:bb/de:ad)
    allowed_mac_prefixes = ("00:00:5e:00:53:", "02:", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "aa:bb:cc:", "de:ad:be:")

    forbidden_names = {
        "diagnostic-report.log", "forensic-report.log", "fix-wayland.log",
        "preflight-wayland.log", "diagnostic.sh", "fix-wayland.sh", "preflight-wayland.sh",
    }

    integrity_path = (repo / "config/conky/integrity.py").resolve()
    seen_files: set[Path] = set()
    for root in scan_roots:
        for p in list_repo_files(root):
            try:
                p_res = p.resolve()
            except OSError:
                p_res = p
            if p_res in seen_files:
                continue
            seen_files.add(p_res)
            rel = str(p.relative_to(root))
            # Never allow report logs, .research/, or config/apps/.locks/*.lock
            if p.name in forbidden_names or rel.startswith(".research/") or "/.research/" in rel:
                findings.append(f"forbidden local artifact: {root.name}/{rel}")
                continue
            if "config/apps/.locks/" in rel or rel.startswith("config/apps/.locks/"):
                findings.append(f"tracked runtime lockfile: {root.name}/{rel}")
                continue
            if p.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf", ".gpg", ".pdf", ".iso", ".gz", ".xz", ".zst", ".zip"}:
                continue
            if p.stat().st_size > 2_000_000:
                continue
            try:
                txt = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            # Skip self-match inside security-audit.sh regex definitions
            if p.resolve() == Path(__file__).resolve() if "__file__" in globals() else False:
                continue
            if rel.endswith("scripts/security-audit.sh"):
                continue
            is_integrity_py = (
                p_res == integrity_path
                or rel == "config/conky/integrity.py"
                or rel.endswith("/config/conky/integrity.py")
            )
            for label, pat in secret_patterns:
                if is_integrity_py and label in ("private-key-block", "aws-access-key"):
                    # Intentional decoy canary generator templates
                    continue
                if pat.search(txt):
                    findings.append(f"{label} in {root.name}/{rel}")
            for m in mac_re.finditer(txt):
                mac = m.group(1).lower()
                if any(mac.startswith(ap) for ap in allowed_mac_prefixes):
                    continue
                # Skip timestamps like 12:34:56:78:90:ab? No, 6 colon-hex octets is always a MAC
                # Skip kernel/ACPI/PCI IDs or UUID segments? Already 6 exact 2-hex octets.
                findings.append(f"hardware MAC {mac} in {root.name}/{rel}")

    record("1. PII, Secret & Artifact Hygiene", len(findings) == 0,
           "clean (0 secrets/MACs/artifacts)" if not findings else f"{len(findings)} issue(s)",
           findings[:25])


# ── Gate 2: Privilege-Boundary Static Invariants ─────────────────────────
def gate_privilege_boundaries() -> None:
    findings: list[str] = []

    # 2a. Root Python helpers under config/system/usr/local/lib/dotfiles/
    helper_dir = repo / "config/system/usr/local/lib/dotfiles"
    for p in sorted(helper_dir.iterdir()):
        if not p.is_file() or p.suffix in (".sh", ".c"):
            continue
        lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        if not lines or not lines[0].startswith("#!/usr/bin/python3 -I"):
            findings.append(f"root helper missing `#!/usr/bin/python3 -I`: {p.name}")
        txt = "\n".join(lines)
        if 'os.environ["PATH"]' not in txt:
            findings.append(f"root helper missing explicit clean PATH: {p.name}")

    # 2b. No unisolated `run_root python3` or `sudo python3` without `-I`,
    # and no `run_root` block importing from user/repo sys.path.
    for sh in [repo / "local_setup.sh", *sorted((repo / "scripts").rglob("*.sh"))]:
        if sh.name == "security-audit.sh":
            continue
        lines = sh.read_text(encoding="utf-8", errors="ignore").splitlines()
        in_root_py = False
        for idx, ln in enumerate(lines, 1):
            stripped = ln.lstrip()
            if stripped.startswith("#"):
                continue
            if re.search(r"\b(?:run_root|sudo|_as_root)\s+(?:/usr/bin/)?python3\b(?!\s+-I\b)", ln):
                findings.append(f"root python3 without -I: {sh.relative_to(repo)}:{idx}")
            if sh.name == "policy-auth.sh" and re.search(r"\bpython3\b(?!\s+-I\b)", ln) and not re.search(r"^\s*#", ln):
                findings.append(f"policy-auth.sh python3 without -I: {sh.relative_to(repo)}:{idx}")
            if sh.name in ("policy-auth.sh", "yubikey-pam.sh") and "DOTFILES_SELFTEST_MODE" in ln:
                findings.append(f"privileged policy script must not honor DOTFILES_SELFTEST_MODE: {sh.relative_to(repo)}:{idx}")
            if re.search(r"\brun_root\s+(?:/usr/bin/)?python3\b.*<<", ln):
                in_root_py = True
            elif in_root_py and re.match(r"^(?:PY|PYEOF)$", stripped):
                in_root_py = False
            elif in_root_py and "sys.path.insert" in ln and "repo" in ln:
                findings.append(f"root python block imports repo path: {sh.relative_to(repo)}:{idx}")

    # 2c. QML_XHR_ALLOW_FILE_READ=1 & XMLHttpRequest file:// must be gone
    dp_qml = repo / "config/plasma/plasmoids/org.dotfiles.securitypanel/contents/ui/DataProvider.qml"
    if dp_qml.is_file():
        dp_txt = dp_qml.read_text(encoding="utf-8", errors="ignore")
        if "XMLHttpRequest" in dp_txt:
            findings.append("DataProvider.qml still references XMLHttpRequest")
    ls_txt = (repo / "local_setup.sh").read_text(encoding="utf-8", errors="ignore")
    if re.search(r'QML_XHR_ALLOW_FILE_READ=1', ls_txt):
        for idx, ln in enumerate(ls_txt.splitlines(), 1):
            if "QML_XHR_ALLOW_FILE_READ=1" in ln and not ln.lstrip().startswith("#"):
                findings.append(f"local_setup.sh still sets QML_XHR_ALLOW_FILE_READ=1 at line {idx}")

    # 2d. Every QML Text { block across all plasmoids must declare Text.PlainText
    for qml in sorted((repo / "config/plasma/plasmoids").rglob("*.qml")):
        lines = qml.read_text(encoding="utf-8", errors="ignore").splitlines()
        i = 0
        while i < len(lines):
            if re.match(r"^\s*Text\s*\{", lines[i]):
                depth = lines[i].count("{") - lines[i].count("}")
                block = [lines[i]]
                j = i + 1
                while j < len(lines) and depth > 0:
                    block.append(lines[j])
                    depth += lines[j].count("{") - lines[j].count("}")
                    j += 1
                if "Text.PlainText" not in "\n".join(block):
                    findings.append(f"QML Text block missing Text.PlainText: {qml.relative_to(repo)}:{i + 1}")
                i = j
            else:
                i += 1

    # 2e. Every Conky renderer must import conky_escape
    conky_renderers = [
        "capture_data.py", "allowlists_data.py", "inbound_data.py", "listenports.py",
        "netstat.py", "gpu.py", "network.py", "health.py", "clipboard_data.py",
        "newprocs.py", "securitypanel_data.py",
    ]
    for fn in conky_renderers:
        p = repo / "config/conky" / fn
        if p.is_file():
            txt = p.read_text(encoding="utf-8", errors="ignore")
            if not any(tok in txt for tok in ("conky_escape", "def _ce(", 'replace("$", "$$")')):
                findings.append(f"Conky script missing conky_escape: config/conky/{fn}")

    # 2f. Every script handling `--internal-unlocked` must call `verify-gate-token`
    for sh in [repo / "local_setup.sh", *sorted((repo / "scripts").glob("*.sh"))]:
        txt = sh.read_text(encoding="utf-8", errors="ignore")
        if "--internal-unlocked" in txt and "verify-gate-token" not in txt and "cmd_verify_gate_token" not in txt:
            findings.append(f"script accepts --internal-unlocked without verify-gate-token: {sh.relative_to(repo)}")

    # 2g. No malformed sudoers command-path regexes (`^/usr/bin/...`), no bare `visudo -cf`,
    # and vm_automation.py _SUDOERS_NARROW.format() must render cleanly without KeyError.
    for fn in ("local_setup.sh", "vm_automation.py"):
        fp = repo / fn
        if fp.is_file():
            for idx, ln in enumerate(fp.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                if ln.lstrip().startswith("#") or "grep" in ln:
                    continue
                if re.search(r"\^/usr/bin/(?:wg|systemctl)\b", ln):
                    findings.append(f"malformed sudoers command regex: {fn}:{idx}")
                if fn == "local_setup.sh" and re.search(r"(?<!sudo )(?<!/sbin/)\bvisudo\s+-cf\b", ln):
                    findings.append(f"bare visudo -cf without sudo (missing from non-root PATH): {fn}:{idx}")
    vm_p = repo / "vm_automation.py"
    if vm_p.is_file():
        vm_m = re.search(r'_SUDOERS_NARROW\s*=\s*"""(.*?)"""', vm_p.read_text(encoding="utf-8", errors="ignore"), re.S)
        if vm_m:
            try:
                vm_m.group(1).format(user="testuser")
            except Exception as exc:
                findings.append(f"vm_automation.py _SUDOERS_NARROW.format() failed: {exc}")

    # 2g2. health.py must not use unanchored ALLOW_SUBSTRS; net-defense-probe must monitor trusted_lan6
    hp_txt = (repo / "config/conky/health.py").read_text(encoding="utf-8", errors="ignore")
    if "ALLOW_SUBSTRS" in hp_txt:
        findings.append("health.py still uses unanchored ALLOW_SUBSTRS in check_suspicious_paths()")
    ndp_txt = (repo / "config/system/usr/local/lib/dotfiles/net-defense-probe").read_text(encoding="utf-8", errors="ignore")
    if "trusted_lan6" not in ndp_txt:
        findings.append("net-defense-probe missing IPv6 trusted_lan6 tamper monitoring")
    if "_authorized_grace_cutoff" in ndp_txt or "_authorized_grace_windows" in ndp_txt:
        findings.append("net-defense-probe must not suppress tamper alerts via stat mtime/ctime grace windows")
    if 'exe == "/usr/bin/chattr"' in ndp_txt:
        findings.append("net-defense-probe must not unconditionally exempt /usr/bin/chattr from seclog_tamper")
    if "alert-state.json" in ls_txt:
        findings.append("local_setup.sh references stale alert-state.json (should be alert_state.json)")
    if "releases/latest/download/" in ls_txt:
        findings.append("local_setup.sh references unpinned GitHub releases/latest/download/")
    # Verify health._is_trusted_sys_lib_dir imports cleanly and blocks traversal/prefix bypasses
    try:
        sys.path.insert(0, str(repo / "config/conky"))
        import health as _hmod  # type: ignore[import-not-found]
        assert _hmod._is_trusted_sys_lib_dir("/usr/lib") is True
        assert _hmod._is_trusted_sys_lib_dir("/usr/lib/../../tmp") is False
        assert _hmod._is_trusted_sys_lib_dir("/libevil") is False
    except Exception as exc:
        findings.append(f"health._is_trusted_sys_lib_dir self-check failed: {exc}")
    finally:
        if sys.path and sys.path[0] == str(repo / "config/conky"):
            sys.path.pop(0)
    # Verify Generic-OS make-kali-key.sh binds to primary pub: key only
    if gen_os:
        mkk = gen_os / "iso/make-kali-key.sh"
        if mkk.is_file() and "/^pub:/" not in mkk.read_text(encoding="utf-8", errors="ignore"):
            findings.append("make-kali-key.sh missing primary pub: fingerprint state machine")

    # 2h. AppArmor viewer profiles must maintain identical deny lists across all viewers
    aa_p = repo / "config/system/etc/apparmor.d/dotfiles-sandboxed-viewers"
    if aa_p.is_file():
        aa_txt = aa_p.read_text(encoding="utf-8", errors="ignore")
        prof_denies: dict[str, set[str]] = {}
        cur_prof = None
        for ln in aa_txt.splitlines():
            pm = re.match(r"^\s*profile\s+(\S+)\s+", ln)
            if pm:
                cur_prof = pm.group(1)
                prof_denies[cur_prof] = set()
            elif cur_prof and ln.strip().startswith("deny "):
                prof_denies[cur_prof].add(ln.strip())
        if len(prof_denies) >= 2:
            ref_name, ref_set = next(iter(prof_denies.items()))
            for pname, pset in prof_denies.items():
                if pset != ref_set:
                    findings.append(f"AppArmor deny-list drift ({pname} vs {ref_name}): {sorted(ref_set ^ pset)[:3]}")

    # 2i. Generic-OS 0860 hook must not blindly append to calamares-sources-final after exit 0
    if gen_os:
        h860 = gen_os / "iso/config/hooks/normal/0860-offline-installer.hook.chroot"
        if h860.is_file() and 'cat >> "$SRCFINAL"' in h860.read_text(encoding="utf-8", errors="ignore"):
            findings.append("0860-offline-installer.hook.chroot appends after exit 0 via `cat >> $SRCFINAL`")

    # 2j. Sweep 5 invariants: __pycache__ anti-poisoning, full AppImage runtime checks,
    # seclog-append +i ioctl, LibreWolf/.config/dotfiles confinement, .zshrc boot-id sync
    if 'if ent.name == "__pycache__":' in ndp_txt:
        findings.append("net-defense-probe must not skip __pycache__ in collector integrity check")
    pol_txt = (repo / "config/plasma/securitypanel/poller.py").read_text(encoding="utf-8", errors="ignore")
    svc_txt = (repo / "config/plasma/securitypanel/dotfiles-security-panel.service").read_text(encoding="utf-8", errors="ignore")
    if "pycache_prefix=/dev/null/no-pyc" not in pol_txt or "pycache_prefix=/dev/null/no-pyc" not in svc_txt:
        findings.append("poller.py / dotfiles-security-panel.service must enforce pycache_prefix=/dev/null/no-pyc")
    pf_txt = (repo / "config/conky/proc_forensics.py").read_text(encoding="utf-8", errors="ignore")
    for label, txt in (("net-defense-probe", ndp_txt), ("proc_forensics.py", pf_txt)):
        for tok in ("LD_AUDIT=", "LD_LIBRARY_PATH=", "GCONV_PATH=", "TracerPid:", "Private_Dirty:"):
            if tok not in txt:
                findings.append(f"{label} missing AppImage runtime check: {tok}")
    sa_txt = (repo / "config/system/usr/local/lib/dotfiles/seclog-append").read_text(encoding="utf-8", errors="ignore")
    if "FS_IMMUTABLE_FL" not in sa_txt or '"+i"' not in sa_txt:
        findings.append("seclog-append missing FS_IMMUTABLE_FL (+i) ioctl support")
    sbx_txt = (repo / "scripts/sandbox-run.sh").read_text(encoding="utf-8", errors="ignore")
    if ".librewolf" not in sbx_txt or ".config/dotfiles" not in sbx_txt:
        findings.append("sandbox-run.sh missing .librewolf or .config/dotfiles mask")
    if aa_p.is_file():
        aa_t2 = aa_p.read_text(encoding="utf-8", errors="ignore")
        if ".librewolf/**" not in aa_t2 or ".config/dotfiles/**" not in aa_t2:
            findings.append("dotfiles-sandboxed-viewers missing .librewolf or .config/dotfiles deny rule")
    zrc_txt = (repo / "config/zsh/.zshrc").read_text(encoding="utf-8", errors="ignore")
    if "auto-baseline.boot_id" in zrc_txt or "last-auto-baseline-boot-id" not in zrc_txt:
        findings.append(".zshrc boot-id stamp must match auto_baseline.py (last-auto-baseline-boot-id)")

    # 2k. Sweep 6 invariants: bwrap ancestor pinning & login startup locks, notes/dotfiles-local
    # confinement, auditd global FS_IOC_SETFLAGS, suid clean-scan stamp, runuser username,
    # sectop no-/tmp fallback & term sanitization, zathura fail-closed
    if "_collect_ancestors_between" not in sbx_txt or ".xprofile" not in sbx_txt or ".local/share/dotfiles/notes" not in sbx_txt:
        findings.append("sandbox-run.sh missing ancestor pinning, .xprofile lock, or notes mask")
    if aa_p.is_file():
        aa_t3 = aa_p.read_text(encoding="utf-8", errors="ignore")
        if ".local/share/dotfiles/notes/**" not in aa_t3 or ".config/dotfiles-local/**" not in aa_t3:
            findings.append("dotfiles-sandboxed-viewers missing notes or dotfiles-local deny rule")
    ar_txt = (repo / "config/system/etc/audit/rules.d/dotfiles.rules").read_text(encoding="utf-8", errors="ignore")
    if "0x40086602" not in ar_txt or "-w /var/log/dotfiles -p a" not in ar_txt:
        findings.append("dotfiles.rules missing global FS_IOC_SETFLAGS (0x40086602) or /var/log/dotfiles -p a watch")
    if "STALE_RESET" in hp_txt or "suid-last-scan" not in hp_txt:
        findings.append("health.py check_suid_drift must use suid-last-scan and never silently unlink baseline")
    susp_txt = (repo / "config/system/usr/lib/systemd/system-sleep/cyberpunk-suspend.sh").read_text(encoding="utf-8", errors="ignore")
    if 'runuser -u "#' in susp_txt:
        findings.append('cyberpunk-suspend.sh uses invalid `runuser -u "#uid"` syntax')
    sec_txt = (repo / "config/conky/sectop.py").read_text(encoding="utf-8", errors="ignore")
    if "/tmp/dotfiles-sectop-" in sec_txt or "_sanitize_term" not in sec_txt:
        findings.append("sectop.py must not use predictable /tmp/dotfiles-sectop- or skip terminal sanitization")
    zath_txt = (repo / "config/apps/zathura/zathura-sandbox.desktop").read_text(encoding="utf-8", errors="ignore")
    if 'else exec zathura' in zath_txt:
        findings.append("zathura-sandbox.desktop must fail closed when bwrap is missing")
    if gen_os:
        h860_2 = gen_os / "iso/config/hooks/normal/0860-offline-installer.hook.chroot"
        if h860_2.is_file() and "lsblk -no TYPE" in h860_2.read_text(encoding="utf-8", errors="ignore"):
            findings.append("0860-offline-installer.hook.chroot must use `lsblk -nso TYPE` for LVM-on-LUKS")

    # 2l. Sweep 7 invariants: isolated-mode sibling sys.path across all 5 collectors,
    # trailing-slash /var/log/dotfiles/ audit match, seclog ANSI sanitization, dock-handler
    # syntax, auto_baseline @DOTFILES_REPO@, atomic 0600 key write, pycache_prefix on callers
    for col_f in ("health.py", "capture_data.py", "inbound_data.py", "listenports.py", "netstat.py"):
        ct = (repo / "config/conky" / col_f).read_text(encoding="utf-8", errors="ignore")
        if "_HERE = os.path.dirname(os.path.abspath(__file__))" not in ct or "pycache_prefix" not in ct:
            findings.append(f"config/conky/{col_f} missing _HERE sys.path or pycache_prefix for python3 -I")
    if 'r"^(?:/var/log/dotfiles/?|(?:/var/log/dotfiles/)?security\\.log(?:\\.[1-8])?)$"' not in ndp_txt:
        findings.append("net-defense-probe _SECLOG_ALLOWED_PATH_RE must allow /var/log/dotfiles/ and relative security.log* names")
    sl_txt = (repo / "config/conky/seclog.py").read_text(encoding="utf-8", errors="ignore")
    if "_sanitize_term" not in sl_txt:
        findings.append("seclog.py missing _sanitize_term terminal escape sanitization")
    dh_txt = (repo / "config/system/usr/local/bin/cyberpunk-dock-handler.sh").read_text(encoding="utf-8", errors="ignore")
    if 'pos[\\"x\\"]' in dh_txt:
        findings.append("cyberpunk-dock-handler.sh has backslash-in-fstring SyntaxError")
    ab_txt = (repo / "config/plasma/securitypanel/auto_baseline.py").read_text(encoding="utf-8", errors="ignore")
    if 'b"@DOTFILES_REPO@"' not in ab_txt:
        findings.append("auto_baseline.py missing @DOTFILES_REPO@ substitution in _verified_user_persist")
    fs_txt = (repo / "scripts/forensic-scan.sh").read_text(encoding="utf-8", errors="ignore")
    ps_txt = (repo / "config/polybar/scripts/security-status.sh").read_text(encoding="utf-8", errors="ignore")
    if "pycache_prefix=/dev/null/no-pyc" not in fs_txt or "pycache_prefix=/dev/null/no-pyc" not in ps_txt:
        findings.append("forensic-scan.sh / polybar security-status.sh missing pycache_prefix=/dev/null/no-pyc")

    # 2m. Sweep 8 invariants: --rw-home oh-my-zsh/tmux/fzf locks & --profile=doc RO CUR_PWD,
    # byte-verified memfd:squashfuse + non-linker env guards, Steam real-exe ancestry,
    # USBGuard interface-scoped regeneration, GPG VALIDSIG $12, wifi-menu no-argv PSK
    if ".oh-my-zsh" not in sbx_txt or 'if [[ "$PROFILE" != "doc" ]]' not in sbx_txt:
        findings.append("sandbox-run.sh missing .oh-my-zsh lock or --profile=doc CUR_PWD RO guard")
    for label, txt in (("net-defense-probe", ndp_txt), ("proc_forensics.py", pf_txt)):
        if "_memfd_matches_appimage_runtime" not in txt or "BASH_ENV=" not in txt:
            findings.append(f"{label} missing _memfd_matches_appimage_runtime or BASH_ENV guard")
    if "_SENSITIVE_NON_GAMES" not in hp_txt or "valid_steam_ancestor" not in hp_txt:
        findings.append("health.py Steam LD_PRELOAD exemption must require real Steam ancestor exe & block sensitive targets")
    ug_txt = (repo / "scripts/usbguard-ctl.sh").read_text(encoding="utf-8", errors="ignore")
    if "ifaces=" not in ug_txt or "allow-hid" not in ug_txt:
        findings.append("usbguard-ctl.sh must preserve interface restrictions in usb-allowlist.conf")
    gpg_txt = (repo / "scripts/lib/gpg-helpers.sh").read_text(encoding="utf-8", errors="ignore")
    if "toupper($12)" not in gpg_txt or re.search(r"VALIDSIG.*toupper\(\$10\)", gpg_txt):
        findings.append("gpg-helpers.sh VALIDSIG must inspect primary fpr $12 (not hash algo $10)")
    wm_txt = (repo / "config/polybar/scripts/wifi-menu.sh").read_text(encoding="utf-8", errors="ignore")
    if 'password "$pw"' in wm_txt or "nmcli --ask" not in wm_txt:
        findings.append("wifi-menu.sh must not pass cleartext Wi-Fi PSK on argv")
    al_txt = (repo / "config/conky/allowlists_data.py").read_text(encoding="utf-8", errors="ignore")
    if "pycache_prefix" not in al_txt:
        findings.append("allowlists_data.py missing pycache_prefix anti-bytecode guard")

    # 2n. Sweep 9 invariants: ephemeral --tmpfs "$HOME" under --rw-home (zero host stub pollution),
    # .claude.json masked in sandbox + AppArmor, usbguard regenerate ledger record, 0200 seed-placement path
    if 'ARGS+=(--tmpfs "$HOME")' not in sbx_txt or ".claude.json" not in sbx_txt:
        findings.append("sandbox-run.sh must use ephemeral --tmpfs $HOME under --rw-home and mask .claude.json")
    if aa_p.is_file() and ".claude.json*" not in aa_p.read_text(encoding="utf-8", errors="ignore"):
        findings.append("dotfiles-sandboxed-viewers missing .claude.json* deny rule")
    if "usbguard-regenerate" not in ug_txt or "allowlist-ledgerctl record --authorized --kind=usb" not in ug_txt:
        findings.append("usbguard-ctl.sh regenerate must record authorized change to allowlist-ledgerctl")
    if gen_os:
        h200 = gen_os / "iso/config/hooks/normal/0200-deploy-skel.hook.chroot"
        if h200.is_file() and ".local/bin/seed-placement.sh" in h200.read_text(encoding="utf-8", errors="ignore"):
            findings.append("0200-deploy-skel.hook.chroot references stale .local/bin/seed-placement.sh")

    # 2o. Sweep 10 invariants: smaps inode+Anonymous+Swap binding for memfd:squashfuse,
    # valid allowlist-ledgerctl args in usbguard-ctl.sh, .claude.json* glob & --ro-file in sandbox-run.sh
    for label, txt in (("net-defense-probe", ndp_txt), ("proc_forensics.py", pf_txt)):
        if "exe_dev_ino" not in txt or 'ln.startswith("Anonymous:")' not in txt:
            findings.append(f"{label} missing smaps exe (dev,ino) or Anonymous/Swap check for memfd:squashfuse")
    if "--note=" in ug_txt:
        findings.append("usbguard-ctl.sh passes nonexistent --note flag to allowlist-ledgerctl")
    if '.claude.json*' not in sbx_txt or '--ro-file)' not in sbx_txt:
        findings.append("sandbox-run.sh missing .claude.json* glob masking or --ro-file support")

    # 2p. Sweep 11 invariants: FUSE mountinfo user_id/device binding (no root lstat EACCES),
    # --rw-home RW_HOME_DIRS .git locking, pinned shell/tmux clones, lbbuild sudo revoked before 0500
    for label, txt in (("net-defense-probe", ndp_txt), ("proc_forensics.py", pf_txt)):
        code_lines = "\n".join(ln for ln in txt.splitlines() if not ln.lstrip().startswith("#") and "never calls" not in ln)
        if "os.lstat(mp" in code_lines or "_payload_children_bound_to_dev" not in code_lines or 'opt.startswith("user_id=")' not in code_lines:
            findings.append(f"{label} missing mountinfo user_id/device binding or still calls os.lstat(mp)")
    if "RW_HOME_DIRS" not in sbx_txt:
        findings.append("sandbox-run.sh missing RW_HOME_DIRS .git locking under --rw-home")
    ic_txt = (repo / "scripts/lib/install-common.sh").read_text(encoding="utf-8", errors="ignore")
    for label, txt in (("local_setup.sh", ls_txt), ("scripts/lib/install-common.sh", ic_txt)):
        code_only = "\n".join(ln for ln in txt.splitlines() if not ln.lstrip().startswith("#"))
        if "git_clone_pinned" not in code_only or "tpm/bin/install_plugins" in code_only:
            findings.append(f"{label} must use git_clone_pinned and never execute remote tpm/bin/install_plugins")
    if gen_os:
        h500 = gen_os / "iso/config/hooks/normal/0500-terminal-skel.hook.chroot"
        if h500.is_file() and "rm -f /etc/sudoers.d/lbbuild" not in h500.read_text(encoding="utf-8", errors="ignore"):
            findings.append("0500-terminal-skel.hook.chroot must revoke /etc/sudoers.d/lbbuild before plugin fetch")

    # 2q. Sweep 12 invariants: root /run staging (zero /tmp TOCTOU), sandbox 3-phase mount stack,
    # build-bundle pinned commits & Starship, allowlist-ledgerctl in-process ioctl + genesis-only init,
    # sudoers.d symlink hashing, atomic policy.sig swap
    for fn, tok in (
        ("scripts/secureboot-mok.sh", "/run/dotfiles-mok."),
        ("scripts/yubikey-pam.sh", "dir=\"/run\""),
        ("scripts/egress-lan-ctl.sh", "/run/dotfiles-nft."),
        ("scripts/usbguard-ctl.sh", "/run/dotfiles-usbguard."),
        ("scripts/install-methods/direct-deb.sh", "/run/dotfiles-deb."),
        ("scripts/install-methods/github-release.sh", "dotfiles-ghrel-"),
        ("local_setup.sh", "_sudo_install_sudoers_stdin"),
    ):
        t = (repo / fn).read_text(encoding="utf-8", errors="ignore")
        if tok not in t:
            findings.append(f"{fn} missing root-only /run staging guard ({tok})")
    if "_ANCESTOR_SET" not in sbx_txt or "_RO_LOCK_SET" not in sbx_txt:
        findings.append("sandbox-run.sh missing 3-phase non-shadowing mount emission")
    bb_txt = (repo / "scripts/build-bundle.sh").read_text(encoding="utf-8", errors="ignore")
    if "git_clone_pinned" not in bb_txt or "releases/latest/download/" in bb_txt:
        findings.append("build-bundle.sh must use git_clone_pinned and pinned Starship SHA-256")
    al_ctl = (repo / "config/system/usr/local/lib/dotfiles/allowlist-ledgerctl").read_text(encoding="utf-8", errors="ignore")
    if "CHATTR_BIN" in al_ctl or "FS_IOC_SETFLAGS" not in al_ctl or 'kind == "init" and v["seq"] > 0' not in al_ctl:
        findings.append("allowlist-ledgerctl must use in-process FS_IOC_SETFLAGS ioctl and genesis-only init")
    pa_t2 = (repo / "scripts/policy-auth.sh").read_text(encoding="utf-8", errors="ignore")
    ch_t2 = (repo / "config/system/usr/local/lib/dotfiles/critfile-hashes").read_text(encoding="utf-8", errors="ignore")
    if "SYMLINK:" not in pa_t2 or "SYMLINK:" not in ch_t2 or "os.replace(tmp_sig, sig_dst)" not in pa_t2:
        findings.append("policy-auth.sh / critfile-hashes missing sudoers.d symlink hashing or atomic policy.sig swap")

    # 2r. Sweep 13 invariants: egress-lan-ctl no unbound $tmp, ledgerctl missing-ledger-with-anchor
    # & corrupt-anchor fail-closed, install-shell.sh offline symlink rejection, sandbox-run.sh
    # symlink-target RO/mask locking, vm_automation.py pinned clones, papirus-folders /run staging
    eg_txt = (repo / "scripts/egress-lan-ctl.sh").read_text(encoding="utf-8", errors="ignore")
    eg_apply = re.search(r"cmd_apply\(\)\s*\{.*?^\}", eg_txt, re.S | re.M)
    if eg_apply and 'rm -f "$tmp"' in eg_apply.group(0):
        findings.append("egress-lan-ctl.sh references unbound $tmp in cmd_apply()")
    if "allowlist-ledger.jsonl missing while sealed anchor/HMAC key exists" not in al_ctl or "sealed anchor unreadable or corrupt" not in al_ctl:
        findings.append("allowlist-ledgerctl missing fail-closed check for deleted ledger or corrupt anchor")
    ish_txt = (repo / "scripts/install-shell.sh").read_text(encoding="utf-8", errors="ignore")
    if "_bad_bundle_entries" not in ish_txt or "_bundle_debs" not in ish_txt or '"$BUNDLE_DIR"/debs/*.deb' in ish_txt:
        findings.append("install-shell.sh missing offline bundle symlink rejection or verified _bundle_debs list")
    if "_path_is_mounted_in_sandbox" not in sbx_txt:
        findings.append("sandbox-run.sh missing resolved symlink-target RO/mask exposure protection")
    if vm_p.is_file():
        vm_code = "\n".join(ln for ln in vm_p.read_text(encoding="utf-8", errors="ignore").splitlines() if not ln.lstrip().startswith("#"))
        if "_git_clone_pinned" not in vm_code or "tpm/bin/install_plugins" in vm_code:
            findings.append("vm_automation.py must use pinned commit SHAs and never run remote tpm/bin/install_plugins")
    if "/run/dotfiles-papirus." not in ls_txt:
        findings.append("local_setup.sh install_papirus_folders missing root /run staging & SHA-256 re-verification")

    # 2s. Sweep 14 invariants: no predictable ${XDG_RUNTIME_DIR:-/tmp} fallbacks in config/scripts,
    # and vm_automation.py must stage root logs & bootstrap sudoers in root-only /run and check harden_phase RCs
    for base_d in (repo / "config", repo / "scripts"):
        if base_d.is_dir():
            for sf in sorted(base_d.rglob("*")):
                if not sf.is_file() or sf.name == "security-audit.sh":
                    continue
                if "XDG_RUNTIME_DIR:-/tmp" in sf.read_text(encoding="utf-8", errors="ignore"):
                    findings.append(f"predictable XDG_RUNTIME_DIR:-/tmp fallback: {sf.relative_to(repo)}")
    if vm_p.is_file():
        vm_t2 = vm_p.read_text(encoding="utf-8", errors="ignore")
        if "/tmp/vma_" in vm_t2 or "/run/vma-logs" not in vm_t2 or "/run/vma-sudoers." not in vm_t2 or "failed_steps" not in vm_t2:
            findings.append("vm_automation.py must stage root logs/sudoers in root-only /run and propagate harden_phase failures")

    # 2t. Sweep 15 invariants: sandbox ancestor pinning for RO_PERSIST & gitdir: + symlinked $HOME,
    # zero PROCTITLE exemption in net-defense-probe + compiled dotfiles-seclog-rotate.c,
    # check_user_persist symlink content hashing, and staged keyring verification before /etc/apt/keyrings/
    if "_collect_ancestors_all_roots" not in sbx_txt or "HOME_REAL=" not in sbx_txt:
        findings.append("sandbox-run.sh missing _collect_ancestors_all_roots or HOME_REAL canonicalization")
    if "_decode_proctitle_argv" in ndp_txt or "_AUDIT_PROCTITLE_RE" in ndp_txt or "/usr/local/lib/dotfiles/dotfiles-seclog-rotate" not in ndp_txt:
        findings.append("net-defense-probe must not trust user-mutable PROCTITLE; must require compiled dotfiles-seclog-rotate exe=")
    if not (repo / "config/system/usr/local/lib/dotfiles/dotfiles-seclog-rotate.c").is_file():
        findings.append("missing config/system/usr/local/lib/dotfiles/dotfiles-seclog-rotate.c")
    aud_txt = (repo / "scripts/audit.sh").read_text(encoding="utf-8", errors="ignore")
    if "symlink:{tgt}:{tgt_sha}" not in hp_txt or "symlink:{tgt}:{tgt_sha}" not in aud_txt:
        findings.append("health.py / scripts/audit.sh check_user_persist must hash both symlink target and target contents")
    if re.search(r"curl[^\n]*-o\s+/etc/apt/keyrings/", ls_txt) or (vm_p.is_file() and re.search(r"curl[^\n]*-o\s+/etc/apt/keyrings/", vm_t2)):
        findings.append("local_setup.sh / vm_automation.py must never curl unverified keyrings directly into /etc/apt/keyrings/")

    # 2u. Sweep 16 invariants: policy-auth shared _SIGN_MANIFEST_PY (no undefined seal_root, imports json),
    # net-defense-probe rejects symlinks in watched collector dirs, 0500 passes --no-sudo after revoking lbbuild
    if "not seal_root" in pa_t2 or "_SIGN_MANIFEST_PY" not in pa_t2 or "import hashlib, json," not in pa_t2:
        findings.append("policy-auth.sh _SIGN_MANIFEST_PY missing json import, undefined seal_root, or not shared with selftest")
    if "ent.is_symlink()" not in ndp_txt or "unexpected-symlink" not in ndp_txt:
        findings.append("net-defense-probe _verify_collector_hashes must flag symlinks in watched collector dirs")
    if gen_os:
        h500_2 = gen_os / "iso/config/hooks/normal/0500-terminal-skel.hook.chroot"
        if h500_2.is_file() and "--no-sudo" not in h500_2.read_text(encoding="utf-8", errors="ignore"):
            findings.append("0500-terminal-skel.hook.chroot must pass --no-sudo to terminal after revoking lbbuild sudoers")

    # 2v. Sweep 17 invariants: tmux fzf-grep numeric +$line validation, no predictable /tmp screenshot/log
    # paths in vm_automation.py, --proto '=https' --tlsv1.2 on every curl -fsSL, and zero tracked .locks in Generic-OS/dotfiles
    tmux_p = repo / "config/tmux/tmux.conf"
    if tmux_p.is_file():
        tmux_t = tmux_p.read_text(encoding="utf-8", errors="ignore")
        if "^[0-9]+" not in tmux_t or "--field-match-separator" not in tmux_t:
            findings.append("config/tmux/tmux.conf fzf-grep must use tab separator and ^[0-9]+ validation before +$line")
    if vm_p.is_file():
        vm_t3 = vm_p.read_text(encoding="utf-8", errors="ignore")
        for bad_tmp in ("/tmp/vm_screenshot.png", "/tmp/vm_i3_screenshot.png", "/tmp/xvfb.log", "/tmp/i3_xvfb.log", "/tmp/alacritty.log"):
            if bad_tmp in vm_t3:
                findings.append(f"vm_automation.py still uses predictable {bad_tmp}")
    for cf in [repo / "local_setup.sh", *sorted((repo / "scripts").rglob("*.sh")), *sorted((repo / "config").rglob("*.sh"))]:
        if cf.name == "security-audit.sh":
            continue
        for idx, ln in enumerate(cf.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if ln.lstrip().startswith("#"):
                continue
            if re.search(r"\bcurl\s+-fsSL\b", ln) and "--proto" not in ln:
                findings.append(f"curl -fsSL without --proto '=https' --tlsv1.2: {cf.relative_to(repo)}:{idx}")
    if gen_os and (gen_os / "dotfiles").is_dir():
        r_lk = subprocess.run(
            ["git", "-c", "safe.directory=*", "-C", str(gen_os / "dotfiles"), "ls-files", "config/apps/.locks"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        if r_lk.returncode == 0 and r_lk.stdout.strip():
            findings.append("Generic-OS/dotfiles git index still tracks config/apps/.locks/*")

    # 2w. Sweep 18 invariants: net-defense-probe decodes kernel hex-encoded auditd comm/exe/name
    # and fails closed to "(unknown)"; sandbox-run.sh checks $HOME/$HOME_REAL before /mnt/*
    if "_decode_audit_field" not in ndp_txt or '"(unknown)"' not in ndp_txt:
        findings.append("net-defense-probe must decode hex-encoded auditd fields and fail closed on empty comm")
    if "_HOME_REAL_CLEAN=" not in sbx_txt or '_emit_ro_persist_target "$p" "${HOME_REAL}/' not in sbx_txt:
        findings.append("sandbox-run.sh must guard $HOME/$HOME_REAL before /mnt/* and lock $HOME_REAL regular persistence files")

    # 2x. Sweep 19 invariants: sandbox-run.sh handles symlinked ~/.config/~/.local and unconditional
    # real_d/real_f canonical masking; cyberpunk-dock-handler.sh & vm_automation.py use /usr/bin/python3 -I
    if "_RO_SYMLINK_ROOTS" not in sbx_txt:
        findings.append("sandbox-run.sh missing _RO_SYMLINK_ROOTS lock for symlinked ~/.config or ~/.local")
    if re.search(r'(?<!/usr/bin/)\bpython3\s+-c\b', dh_txt):
        findings.append("cyberpunk-dock-handler.sh uses bare/unisolated `python3 -c` (must use run_as_user /usr/bin/python3 -I -c)")
    if vm_p.is_file() and re.search(r'run_root\([^)]*(?<!/usr/bin/)\bpython3\s+-c\b', vm_p.read_text(encoding="utf-8", errors="ignore")):
        findings.append("vm_automation.py invokes root python3 -c without /usr/bin/python3 -I")

    # 2y. Sweep 20 invariants: sandbox-run.sh pins ancestors for MASK_DIRS & MASK_FILES too,
    # and policy-auth.sh _lock_all/_unlock_all perform stat checks as root (0700 /etc/usbguard)
    if '"${MASK_DIRS[@]}" "${MASK_FILES[@]}"' not in sbx_txt:
        findings.append("sandbox-run.sh Phase 2 must pin ancestors for MASK_DIRS and MASK_FILES")
    if '[[ -f "$f" && ! -L "$f" ]] && _as_root chattr +i' in pa_t2 or '[[ -e "$f" ]] && _as_root chattr -i' in pa_t2:
        findings.append("policy-auth.sh _lock_all/_unlock_all must not stat 0700 /etc/usbguard files unprivileged before _as_root")

    # 2z. Sweep 21 invariants: net-defense-probe requires type=PATH item=0 dev=MM:mm match for tmp_exec
    # AppImage exemption; sandbox-run.sh validates --allow-write against protected boundaries
    if "_AUDIT_PATH_DEV_RE" not in ndp_txt or "path0_dev" not in ndp_txt:
        findings.append("net-defense-probe must bind tmp_exec AppImage exemption to kernel type=PATH item=0 dev=MM:mm")
    if "_validate_allow_write" not in sbx_txt:
        findings.append("sandbox-run.sh must validate --allow-write paths against $HOME, ancestors, ~/.config, ~/.local, and secrets")

    # 2aa. Sweep 22 invariants: sandbox-run.sh shares _is_protected_write_path with CUR_PWD,
    # covers plasma-workspace + plasma, maps _RO_SYMLINK_ROOTS across $HOME_REAL; no nmcli password on argv anywhere
    if "_is_protected_write_path" not in sbx_txt or '"$HOME/.config/plasma-workspace"' not in sbx_txt or '_RO_LOCK_SET["${HOME}/${_rsr#"$HOME_REAL"/}"]=1' not in sbx_txt:
        findings.append("sandbox-run.sh missing _is_protected_write_path, plasma-workspace lock, or $HOME_REAL symlink-root mapping")
    for shf in [repo / "local_setup.sh", *sorted((repo / "scripts").rglob("*.sh")), *sorted((repo / "config").rglob("*.sh"))]:
        if shf.name == "security-audit.sh":
            continue
        for idx, ln in enumerate(shf.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if ln.lstrip().startswith("#"):
                continue
            if re.search(r"\bnmcli\b.*\bpassword\s+\"?\$", ln):
                findings.append(f"nmcli passes cleartext Wi-Fi PSK on argv: {shf.relative_to(repo)}:{idx}")

    # 2ab. Sweep 23 invariants: sandbox-run.sh rejects ancestors of protected XDG roots & populates
    # _RO_SYMLINK_ROOTS unconditionally; local_setup.sh has zero `sudo install ... $tmp` staging
    if '"$_prot" == "$real"/* || "$_prot_real" == "$real"/*' not in sbx_txt:
        findings.append("sandbox-run.sh _is_protected_write_path must reject ancestors of protected XDG roots")
    if re.search(r'sudo\s+install\b[^\n]*\$tmp', ls_txt):
        findings.append("local_setup.sh must not pass user-owned /tmp $tmp files to `sudo install`")

    # 2ac. Sweep 25 invariants: nftables interval parsing + full chain output verification,
    # health.py full LD_AUDIT/GCONV_PATH/MALLOC_PRELOAD scan without early break, browser-policies-gen 0644
    if "summarize_address_range" not in ndp_txt or "_extract_normalized_output_chain" not in ndp_txt:
        findings.append("net-defense-probe missing dash-interval parsing or full chain output verification")
    if "summarize_address_range" not in al_ctl:
        findings.append("allowlist-ledgerctl missing dash-interval parsing via summarize_address_range")
    if 'b"LD_AUDIT="' not in hp_txt or 'b"GCONV_PATH="' not in hp_txt or 'b"MALLOC_PRELOAD="' not in hp_txt:
        findings.append("health.py check_runtime_integrity missing LD_AUDIT/GCONV_PATH/MALLOC_PRELOAD scan")
    bpg_txt = (repo / "scripts/lib/browser-policies-gen.py").read_text(encoding="utf-8", errors="ignore")
    if "os.chmod(tmp_path, 0o644)" not in bpg_txt:
        findings.append("browser-policies-gen.py must set explicit 0644 permissions before atomic replace")

    # 2ad. APT source deduplication & zero-overlap non-free reconciliation invariants
    asr_p = repo / "scripts/lib/apt-sources-reconcile.py"
    if not asr_p.is_file() or not (asr_p.stat().st_mode & 0o111):
        findings.append("scripts/lib/apt-sources-reconcile.py missing or not executable (0755)")
    apr_txt = (repo / "scripts/install-methods/apt-pinned-repo.sh").read_text(encoding="utf-8", errors="ignore")
    if "apt-sources-reconcile.py" not in ls_txt or "apt-sources-reconcile.py" not in apr_txt:
        findings.append("local_setup.sh and apt-pinned-repo.sh must wire apt-sources-reconcile.py")
    if "-I -B -X pycache_prefix=/dev/null/no-pyc" not in ls_txt or "-I -B -X pycache_prefix=/dev/null/no-pyc" not in apr_txt:
        findings.append("apt-sources-reconcile.py must be invoked via /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc")
    if vm_p.is_file():
        vm_t4 = vm_p.read_text(encoding="utf-8", errors="ignore")
        if 'glob.glob("/etc/apt/sources.list.d/*.sources")' in vm_t4 or 'glob.glob("/etc/apt/sources.list.d/*.list")' in vm_t4:
            findings.append("vm_automation.py enable_nonfree_repos must not mutate wildcard /etc/apt/sources.list.d/* files")

    # 2ae. Official NVIDIA Debian 13 keyring pin & upstream nvidia-open wiring
    nv_kr = repo / "config/system/etc/apt/keyrings/nvidia-cuda-keyring.asc"
    want_nv_fp = "02182E60104FCDC26EAE1B8597A5D4CB8793F200"
    if not nv_kr.is_file():
        findings.append("config/system/etc/apt/keyrings/nvidia-cuda-keyring.asc missing")
    else:
        try:
            py_fps = _openpgp_primary_fingerprints(nv_kr)
        except Exception as exc:
            py_fps = [f"PARSE_ERROR:{exc}"]
        if py_fps != [want_nv_fp]:
            findings.append(f"nvidia-cuda-keyring.asc fingerprint mismatch (RFC4880): got {py_fps}, expected [{want_nv_fp}]")
        gpg_bin = shutil.which("gpg")
        if gpg_bin:
            r_nv = subprocess.run(
                [gpg_bin, "--show-keys", "--with-colons", str(nv_kr)],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=15,
            )
            nv_fps = []
            in_pub = False
            for ln in r_nv.stdout.splitlines():
                if ln.startswith("pub:"):
                    in_pub = True
                elif ln.startswith("sub:"):
                    in_pub = False
                elif ln.startswith("fpr:") and in_pub:
                    nv_fps.append(ln.split(":")[9])
                    in_pub = False
            if nv_fps != [want_nv_fp]:
                findings.append(f"nvidia-cuda-keyring.asc fingerprint mismatch (gpg): got {nv_fps}, expected [{want_nv_fp}]")
    for tok in ("NVIDIA_CUDA_KEY_FINGERPRINT", "ensure_nvidia_official_repo", "NVIDIA_PACKAGES_UPSTREAM_OPEN"):
        if tok not in ls_txt:
            findings.append(f"local_setup.sh missing official NVIDIA repo symbol: {tok}")

    # 2af. KDE internal screencast provenance verification (no unverified plasmashell exemption)
    for rel_cap in ("config/conky/capture_data.py", "config/plasma/securitypanel/poller.py"):
        cap_t = (repo / rel_cap).read_text(encoding="utf-8", errors="ignore")
        if "_is_kde_internal_screencast" not in cap_t or "_KDE_SCREENCAST_TRUSTED_EXES" not in cap_t:
            findings.append(f"{rel_cap} missing provenance-verified _is_kde_internal_screencast helper")

    # 2ag. Telemetry mode anti-downgrade, full ancestor walk on root binaries, and
    # provenance-gated App Traffic Profiling (unverified/hijacked binaries never fold)
    for tok in ("get_telemetry_mode", "hardened_server_pin", "DESKTOP_APP_PROFILES", "evaluate_app_conn", "is_pid_runtime_hijacked"):
        if tok not in pf_txt:
            findings.append(f"proc_forensics.py missing required symbol: {tok}")
    try:
        sys.path.insert(0, str(repo / "config/conky"))
        import proc_forensics as _pfmod  # type: ignore[import-not-found]
        assert _pfmod.is_root_owned_immutable_bin("/usr/bin/python3") is True
        assert _pfmod.is_root_owned_immutable_bin("/tmp/nonexistent-bin") is False
        ok_unv, badge_unv, _ = _pfmod.evaluate_app_conn(
            {"status": "unverified", "app": "discord", "exe": "/tmp/Discord"},
            "TCP", "→ OUT", "443", True, False,
        )
        assert (ok_unv is False and badge_unv == "[UNVERIFIED!]"), f"unverified app folded: {(ok_unv, badge_unv)}"
        ok_hij, badge_hij, _ = _pfmod.evaluate_app_conn(
            {"status": "hijacked", "app": "discord", "exe": "/opt/Discord/Discord", "reason": "ELECTRON_RUN_AS_NODE"},
            "TCP", "→ OUT", "443", True, False,
        )
        assert (ok_hij is False and badge_hij == "[HIJACK!]"), f"hijacked app folded: {(ok_hij, badge_hij)}"
        ok_clr, badge_clr, _ = _pfmod.evaluate_app_conn(
            {
                "status": "verified", "app": "signal-desktop", "category": "chat",
                "profile_label": "TLS/TURN:443",
                "tcp_ports": frozenset({443, 3478, 5349}),
                "udp_ports": frozenset({443, 3478, 5349, 10000}),
                "udp_ranges": (),
            },
            "TCP", "→ OUT", "80", True, False,
        )
        assert (ok_clr is False and badge_clr == "[CLEAR!:80]"), f"signal cleartext :80 folded: {(ok_clr, badge_clr)}"
    except Exception as exc:
        findings.append(f"proc_forensics provenance/app-profile self-check failed: {exc}")
    finally:
        if sys.path and sys.path[0] == str(repo / "config/conky"):
            sys.path.pop(0)

    # 2ah. Local Threat-Intelligence engine isolation & anti-poisoning invariants
    ti_py = repo / "config/conky/threat_intel.py"
    ti_upd = repo / "config/system/usr/local/lib/dotfiles/threat-intel-update"
    if not ti_py.is_file() or not ti_upd.is_file():
        findings.append("missing threat_intel.py or root threat-intel-update helper")
    else:
        ti_txt = ti_py.read_text(encoding="utf-8", errors="ignore")
        tiu_txt = ti_upd.read_text(encoding="utf-8", errors="ignore")
        for tok in ("_HTTPSOnlyRedirectHandler", "TLSv1_2", "hardened_lock", "pycache_prefix"):
            if tok not in ti_txt:
                findings.append(f"threat_intel.py missing required security guard: {tok}")
        if "_verify_root_module" not in tiu_txt or "/usr/local/lib/dotfiles/forensics" not in tiu_txt:
            findings.append("threat-intel-update must verify root forensics module and never import user paths")
        try:
            import ipaddress as _ipmod
            sys.path.insert(0, str(repo / "config/conky"))
            import threat_intel as _timod  # type: ignore[import-not-found]
            assert _timod.validate_network(_ipmod.ip_network("0.0.0.0/0"), allow_doc=False) is False
            assert _timod.validate_network(_ipmod.ip_network("192.168.0.0/16"), allow_doc=False) is False
            assert _timod.validate_network(_ipmod.ip_network("127.0.0.1/32"), allow_doc=False) is False
            assert _timod.validate_network(_ipmod.ip_network("162.243.103.246/32"), allow_doc=False) is True
            idx_doc = _timod.compile_index_dict(
                {"feodo": [_ipmod.ip_network("1.1.1.1/32"), _ipmod.ip_network("162.243.103.246/32")]},
                feeds_ok=1, feeds_total=1,
            )
            assert "1.1.1.1" not in idx_doc["exact"], "core DNS resolver 1.1.1.1 must never be flagged"
            assert "162.243.103.246" in idx_doc["exact"]
        except Exception as exc:
            findings.append(f"threat_intel anti-poisoning self-check failed: {exc}")
        finally:
            if sys.path and sys.path[0] == str(repo / "config/conky"):
                sys.path.pop(0)

    # 2ai. Known local/LAN rule awareness + Process-name vs. binary identity anti-masquerading
    for tok in ("get_local_network_policy", "evaluate_local_peer", "verify_process_identity", "scan_process_masquerades", "_extract_embedded_appimage_elf_hashes", "_tokens_reference_appimage"):
        if tok not in pf_txt:
            findings.append(f"proc_forensics.py missing required anti-masquerade/local-LAN symbol: {tok}")
    for tok in ("_extract_embedded_appimage_elf_hashes", "_tokens_reference_appimage"):
        if tok not in ndp_txt:
            findings.append(f"net-defense-probe missing type2-runtime AppImage verification symbol: {tok}")
    try:
        import ipaddress as _ip2
        sys.path.insert(0, str(repo / "config/conky"))
        import proc_forensics as _pf2  # type: ignore[import-not-found]
        _pol = {
            "gateways": frozenset({_ip2.ip_address("192.168.1.1")}),
            "dns": frozenset({_ip2.ip_address("192.168.1.1")}),
            "onlink_nets": (_ip2.ip_network("192.168.1.0/24"),),
            "vm_bridge_nets": (_ip2.ip_network("192.168.122.0/24"),),
            "trusted_nets": (_ip2.ip_network("10.99.88.0/24"),),
        }
        _zen = {
            "status": "verified", "app": "zen", "category": "browser",
            "profile_label": "HTTPS/QUIC:443",
            "tcp_ports": frozenset({80, 443, 3478, 5349}),
            "udp_ports": frozenset({443, 3478, 5349, 19302}),
            "udp_ranges": (),
        }
        assert _pf2.evaluate_app_conn(_zen, "TCP", "→ OUT", "443", False, True, rip="192.168.1.1", local_policy=_pol) == (True, None, None)
        assert _pf2.evaluate_app_conn(_zen, "TCP", "→ OUT", "53", False, True, rip="192.168.1.1", local_policy=_pol) == (True, None, None)
        assert _pf2.evaluate_app_conn(_zen, "TCP", "→ OUT", "8006", False, True, rip="192.168.1.10", local_policy=_pol) == (True, None, None)
        assert _pf2.evaluate_app_conn(_zen, "TCP", "→ OUT", "8096", False, True, rip="192.168.1.25", local_policy=_pol) == (True, None, None)
        assert _pf2.evaluate_app_conn(_zen, "TCP", "→ OUT", "445", False, True, rip="192.168.1.50", local_policy=_pol)[:2] == (False, "[PIVOT!]")
        assert _pf2.evaluate_app_conn(_zen, "TCP", "→ OUT", "22", False, True, rip="192.168.1.25", local_policy=_pol)[:2] == (False, "[PIVOT!]")
        assert _pf2.evaluate_app_conn(_zen, "TCP", "→ OUT", "443", False, True, rip="10.50.60.70", local_policy=_pol)[:2] == (False, "[LAN?]")
        _zen_full = dict(_zen, tcp_ports=_pf2.DESKTOP_APP_PROFILES["zen"][2], udp_ports=_pf2.DESKTOP_APP_PROFILES["zen"][3], udp_ranges=_pf2.DESKTOP_APP_PROFILES["zen"][4])
        assert _pf2.evaluate_app_conn(_zen_full, "TCP", "→ OUT", "8443", True, False, rip="93.184.216.34", local_policy=_pol) == (True, None, None)
        assert _pf2.evaluate_app_conn(_zen_full, "UDP", "→ OUT", "51234", True, False, rip="93.184.216.34", local_policy=_pol) == (True, None, None)
        assert _pf2.evaluate_app_conn(_zen_full, "TCP", "→ OUT", "4444", True, False, rip="93.184.216.34", local_policy=_pol)[:2] == (False, "[PORT!:4444]")
        assert _pf2.verify_process_identity(None, _test_proc={"comm": "[kworker/0:1]", "argv": ["[kworker/0:1]"], "exe": "/tmp/x", "is_verified_exe": False})["badge"] == "[SPOOF:KTHREAD!]"
        assert _pf2.verify_process_identity(None, _test_proc={"comm": "zen", "argv": ["zen"], "exe": "/usr/bin/python3.13", "is_verified_exe": True})["badge"] == "[FAKE!]"
        assert _pf2.verify_process_identity(None, _test_proc={"comm": "sshd", "argv": ["/usr/sbin/sshd"], "exe": "/tmp/implant", "is_verified_exe": False})["badge"] == "[SPOOF!]"
        assert _pf2.verify_process_identity(None, _test_proc={"comm": "python3", "argv": ["/usr/bin/curl"], "exe": "/usr/bin/python3.13", "is_verified_exe": True, "argv0_is_other_elf": True})["badge"] == "[SPOOF!]"
        assert _pf2.verify_process_identity(None, _test_proc={"comm": "zen", "argv": ["/tmp/.mount_zen/zen"], "exe": "/tmp/.mount_zen/zen", "is_verified_exe": True})["ok"] is True
        assert _pf2._tokens_reference_appimage(["squashfuse", "/proc/self/fd/4", "/tmp/.mount_zen"], "/usr/local/bin/zen-browser.AppImage", {3, 4}, 147726) is True
        assert _pf2._tokens_reference_appimage(["squashfuse", "/proc/self/fd/9", "/tmp/.mount_zen"], "/usr/local/bin/zen-browser.AppImage", {3, 4}, 147726) is False
        assert "/usr/share/" in _pf2.TRUSTED_SYSTEM_PREFIXES
        assert _pf2._group_write_safe_for_root(0, "/usr/share/discord", 0o40775) is True
        assert _pf2._group_write_safe_for_root(1000, "/usr/share/discord", 0o40775) is False
        assert _pf2._group_write_safe_for_root(0, "/usr/share/discord", 0o40777) is False
        assert _pf2._is_verified_flatpak_exe(os.getpid(), "/app/extra/discord/Discord") is False
    except Exception as exc:
        findings.append(f"proc_forensics local-LAN / anti-masquerade self-check failed: {exc}")
    finally:
        if sys.path and sys.path[0] == str(repo / "config/conky"):
            sys.path.pop(0)

    # 2aj. First-party zero-telemetry eBPF guard + anti-sniffing stream + root forensics delegation
    ebpf_c = repo / "config/system/usr/local/lib/dotfiles/dotfiles-ebpf-guard.c"
    ebpf_svc = repo / "config/system/etc/systemd/system/dotfiles-ebpf-guard.service"
    if not ebpf_c.is_file() or not ebpf_svc.is_file():
        findings.append("missing dotfiles-ebpf-guard.c or dotfiles-ebpf-guard.service")
    else:
        ec_txt = ebpf_c.read_text(encoding="utf-8", errors="ignore")
        es_txt = ebpf_svc.read_text(encoding="utf-8", errors="ignore")
        if "SO_PEERCRED" not in ec_txt or "TAMPER_SNIFF" not in ec_txt:
            findings.append("dotfiles-ebpf-guard.c missing SO_PEERCRED or TAMPER_SNIFF anti-sniffing tripwire")
        if "RestrictAddressFamilies=AF_UNIX" not in es_txt:
            findings.append("dotfiles-ebpf-guard.service must enforce RestrictAddressFamilies=AF_UNIX (zero telemetry)")
    if "_load_verified_root_proc_forensics" not in ndp_txt:
        findings.append("net-defense-probe missing _load_verified_root_proc_forensics shared delegation")

    # 2ak. Purple Team empirical fixes & Plasma desktop usability invariants
    if ebpf_svc.is_file() and "CAP_SYS_PTRACE" not in ebpf_svc.read_text(encoding="utf-8", errors="ignore"):
        findings.append("dotfiles-ebpf-guard.service missing CAP_SYS_PTRACE (causes TAMPER_SNIFF against net-defense-probe)")
    ebpf_sh = repo / "scripts/lib/ebpf-guard.sh"
    if ebpf_sh.is_file():
        esh_txt = ebpf_sh.read_text(encoding="utf-8", errors="ignore")
        if "/run/dotfiles-cc." in esh_txt or "/usr/local/lib/dotfiles/.ebpf-cc." not in esh_txt:
            findings.append("scripts/lib/ebpf-guard.sh must stage compilation under exec-capable /usr/local/lib/dotfiles/.ebpf-cc.*")
    int_txt = (repo / "config/conky/integrity.py").read_text(encoding="utf-8", errors="ignore")
    if "_stat_file" not in int_txt or "integrity_events" not in ndp_txt:
        findings.append("integrity.py / net-defense-probe missing O_NOATIME kernel audit integrity_events detection")
    lp_txt = (repo / "config/conky/listenports.py").read_text(encoding="utf-8", errors="ignore")
    if "_is_wildcard_lolbin_listener" not in lp_txt:
        findings.append("listenports.py missing _is_wildcard_lolbin_listener bind-shell guard")
    if "is_verified_ide_electron_node_helper" not in pf_txt or "is_suspicious_node_options" not in pf_txt:
        findings.append("proc_forensics.py missing IDE-safe ELECTRON_RUN_AS_NODE / NODE_OPTIONS helpers")
    if 'b"ELECTRON_RUN_AS_NODE="' not in hp_txt or 'b"NODE_OPTIONS="' not in hp_txt:
        findings.append("health.py check_runtime_integrity missing ELECTRON_RUN_AS_NODE / NODE_OPTIONS scan")
    if "_is_verified_ebpf_runtime_sock_event" not in ndp_txt:
        findings.append("net-defense-probe missing _is_verified_ebpf_runtime_sock_event strict filter")
    if ti_py.is_file() and "_has_https_egress_connectivity" not in ti_py.read_text(encoding="utf-8", errors="ignore"):
        findings.append("threat_intel.py missing _has_https_egress_connectivity fast offline preflight")
    if "classify_exited_ebpf_proc" not in pf_txt:
        findings.append("proc_forensics.py missing classify_exited_ebpf_proc for exited short-lived eBPF threads")
    if "dp_chk == 0" not in (repo / "config/system/usr/local/lib/dotfiles/dotfiles-ebpf-guard.c").read_text(encoding="utf-8", errors="ignore"):
        findings.append("dotfiles-ebpf-guard.c missing zero-packet dport==0 route-probe filter")
    m_hs = re.search(r"(?ms)^harden_seclog\(\)\s*\{.*?^\}", ls_txt)
    if not m_hs or "/etc/dotfiles/seclog.hmac" not in m_hs.group(0) or "chattr +i /etc/dotfiles/seclog.hmac" not in m_hs.group(0):
        findings.append("local_setup.sh harden_seclog() must pre-create and seal /etc/dotfiles/seclog.hmac (0600 +i)")
    elif "/etc/dotfiles/ledger.hmac" in m_hs.group(0):
        findings.append("local_setup.sh harden_seclog() must not pre-create /etc/dotfiles/ledger.hmac (allowlist-ledgerctl owns it)")
    for fn_name in ("harden_phase", "security_baseline_phase"):
        m_fn = re.search(rf"(?ms)^{fn_name}\(\)\s*\{{.*?^\}}", ls_txt)
        if m_fn:
            body = m_fn.group(0)
            m_sec = re.search(r"(?m)^[ \t]*harden_seclog\b", body)
            m_aud = re.search(r"(?m)^[ \t]*(?:if[ \t]+)?harden_auditd\b", body)
            if not m_sec or not m_aud or m_aud.start() < m_sec.start():
                findings.append(f"local_setup.sh {fn_name}() must run harden_auditd after harden_seclog")
    if gen_os:
        cfg_env = gen_os / "iso/config.env"
        mkk2 = gen_os / "iso/make-kali-key.sh"
        h5025 = gen_os / "iso/config/hooks/normal/5025-nvidia-glx.hook.chroot"
        if cfg_env.is_file() and "archive-key.asc" not in cfg_env.read_text(encoding="utf-8", errors="ignore"):
            findings.append("Generic-OS/iso/config.env must use upstream https://archive.kali.org/archive-key.asc")
        if mkk2.is_file() and "--dearmor" not in mkk2.read_text(encoding="utf-8", errors="ignore"):
            findings.append("Generic-OS/iso/make-kali-key.sh must dearmor ASCII-armored Kali key to binary .gpg")
        if h5025.is_file():
            h5025_txt = h5025.read_text(encoding="utf-8", errors="ignore")
            if "[ ! -d /usr/lib/nvidia ]" in h5025_txt:
                findings.append("Generic-OS 5025-nvidia-glx.hook.chroot must not gate GLVND on [ ! -d /usr/lib/nvidia ]")
            if "update-alternatives --list glx" not in h5025_txt:
                findings.append("Generic-OS 5025-nvidia-glx.hook.chroot must verify glx alternative registration via update-alternatives --list glx")

    record("2. Privilege-Boundary Static Invariants", len(findings) == 0,
           "all 6 boundary invariants verified" if not findings else f"{len(findings)} violation(s)",
           findings[:25])


# ── Gate 3: Cryptographic & Policy-Seal Parity ───────────────────────────
def gate_crypto_parity() -> None:
    findings: list[str] = []

    pa_txt = (repo / "scripts/policy-auth.sh").read_text(encoding="utf-8", errors="ignore")
    h_txt = (repo / "config/conky/health.py").read_text(encoding="utf-8", errors="ignore")
    ch_txt = (repo / "config/system/usr/local/lib/dotfiles/critfile-hashes").read_text(encoding="utf-8", errors="ignore")

    m_pa = re.search(r"SEALED_POLICY_FILES=\((.*?)\)", pa_txt, re.S)
    m_h = re.search(r"_SEALED_POLICY_FILES\s*=\s*\((.*?)\)", h_txt, re.S)
    m_ch = re.search(r"STATIC_FILES\s*=\s*\((.*?)\)", ch_txt, re.S)
    pa_set = set(re.findall(r'"([^"]+)"', m_pa.group(1))) if m_pa else set()
    h_set = set(re.findall(r'"([^"]+)"', m_h.group(1))) if m_h else set()
    ch_set = set(re.findall(r'"([^"]+)"', m_ch.group(1))) if m_ch else set()
    if "SUDOERS_D:/etc/sudoers.d" in ch_txt:
        ch_set.add("SUDOERS_D:/etc/sudoers.d")

    if len(pa_set) != 18:
        findings.append(f"policy-auth.sh SEALED_POLICY_FILES has {len(pa_set)} entries (expected 18)")
    if "/etc/dotfiles/collector-hashes.sha256" not in pa_set:
        findings.append("policy-auth.sh SEALED_POLICY_FILES missing /etc/dotfiles/collector-hashes.sha256")
    if pa_set != h_set:
        findings.append(f"policy-auth.sh vs health.py SEALED_POLICY_FILES mismatch: {pa_set ^ h_set}")
    missing_in_ch = pa_set - ch_set
    if missing_in_ch:
        findings.append(f"critfile-hashes missing sealed policy entries: {sorted(missing_in_ch)}")

    if "-scrypt" not in pa_txt:
        findings.append("policy-auth.sh missing scrypt KDF for Ed25519 private key")

    gpg_code = "\n".join(
        ln for ln in (repo / "scripts/lib/gpg-helpers.sh").read_text(encoding="utf-8", errors="ignore").splitlines()
        if not ln.lstrip().startswith("#")
    )
    if "ERRSIG" in gpg_code or "NO_PUBKEY" in gpg_code or "--keyring /dev/null" in gpg_code:
        findings.append("gpg-helpers.sh still contains ERRSIG/NO_PUBKEY /dev/null bypass")

    mok_txt = (repo / "scripts/secureboot-mok.sh").read_text(encoding="utf-8", errors="ignore")
    if "1.3.6.1.4.1.2312.16.1.2" not in mok_txt:
        findings.append("secureboot-mok.sh missing kernel-module-only EKU OID 1.3.6.1.4.1.2312.16.1.2")

    record("3. Cryptographic & Policy-Seal Parity", len(findings) == 0,
           f"{len(pa_set)}-policy parity + scrypt + GPG + MOK-EKU verified" if not findings else f"{len(findings)} issue(s)",
           findings)


# ── Gate 4: Supply-Chain & CI Invariants ─────────────────────────────────
def gate_supply_chain() -> None:
    findings: list[str] = []

    val_py = repo / "scripts/apps-validate.py"
    if val_py.is_file():
        r = subprocess.run(["/usr/bin/python3", "-I", str(val_py)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if r.returncode != 0:
            findings.append(f"apps-validate.py failed: {r.stdout.strip()[:200]}")

    toml_p = repo / "config/apps/apps.toml"
    if toml_p.is_file():
        t_txt = toml_p.read_text(encoding="utf-8", errors="ignore")
        if re.search(r'^\s*version\s*=\s*"latest"', t_txt, re.M):
            findings.append('config/apps/apps.toml contains unpinned version = "latest"')

    # Disallow `curl ... | sh` / `| bash` outside the explicit interactive AI installer
    for sh in [repo / "local_setup.sh", *sorted((repo / "scripts").rglob("*.sh"))]:
        if sh.name in ("install-ai-tools.sh", "security-audit.sh"):
            continue
        for idx, ln in enumerate(sh.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            st_ln = ln.lstrip()
            if st_ln.startswith("#") or re.match(r"^(?:warn|echo|log|ok|err|die|printf)\b", st_ln):
                continue
            if re.search(r"\b(?:curl|wget)\b.*\|\s*(?:sudo\s+)?(?:sh|bash)\b", ln):
                findings.append(f"unverified curl|sh pipeline: {sh.relative_to(repo)}:{idx}")

    # Check dotfiles & Generic-OS CI workflows for SHA-pinned actions and explicit permissions
    wf_roots = [repo]
    if gen_os and gen_os != repo:
        wf_roots.append(gen_os)
    seen_wfs: set[Path] = set()
    for wroot in wf_roots:
        wf_dir = wroot / ".github/workflows"
        if wf_dir.is_dir():
            for wf in sorted(wf_dir.glob("*.yml")):
                wf_res = wf.resolve()
                if wf_res in seen_wfs:
                    continue
                seen_wfs.add(wf_res)
                wtxt = wf.read_text(encoding="utf-8", errors="ignore")
                if "permissions:" not in wtxt:
                    findings.append(f"CI workflow missing top-level permissions: {wroot.name}/{wf.name}")
                for idx, ln in enumerate(wtxt.splitlines(), 1):
                    m = re.search(r"uses:\s*([^\s#]+)", ln)
                    if m and "@" in m.group(1):
                        ref = m.group(1).split("@", 1)[1]
                        if not re.fullmatch(r"[0-9a-f]{40}", ref):
                            findings.append(f"CI action not pinned to 40-hex commit SHA: {wroot.name}/{wf.name}:{idx} ({m.group(1)})")

    record("4. Supply-Chain & CI Invariants", len(findings) == 0,
           "pins + apps.toml + CI SHA pins verified" if not findings else f"{len(findings)} issue(s)",
           findings)


# ── Gate 5: Filesystem Permission Hygiene ────────────────────────────────
def gate_permissions() -> None:
    findings: list[str] = []
    scan_roots = [repo]
    if gen_os and gen_os != repo:
        scan_roots.append(gen_os)

    # In --ci mode, actions/checkout on ubuntu-latest runners creates working-tree
    # files under Ubuntu's User Private Group umask (0002 -> 0664/0775). Git only
    # stores 100644/100755, so in --ci we forbid world-writable (0o002) and
    # setuid/setgid (0o6000) while keeping strict group+world (0o022) enforcement
    # on real workstations and dev VMs.
    bad_mask = 0o6002 if ci_mode else 0o6022

    seen_perm: set[Path] = set()
    for root in scan_roots:
        for p in list_repo_files(root):
            try:
                p_res = p.resolve()
            except OSError:
                p_res = p
            if p_res in seen_perm:
                continue
            seen_perm.add(p_res)
            try:
                mode = os.lstat(p).st_mode
            except OSError:
                continue
            if (mode & bad_mask) != 0:
                findings.append(f"unsafe mode ({oct(mode & 0o7777)}): {root.name}/{p.relative_to(root)}")
    label_ok = "0 world-writable/setuid files (CI umask-safe)" if ci_mode else "0 group/world-writable files"
    record("5. Filesystem Permission Hygiene", len(findings) == 0,
           label_ok if not findings else f"{len(findings)} writable file(s)",
           findings[:25])


# ── Gate 6: Syntax, Static Analysis & AppArmor Parse ─────────────────────
def gate_syntax_static() -> None:
    findings: list[str] = []

    py_files = [p for p in list_repo_files(repo) if p.suffix == ".py"]
    helper_dir = repo / "config/system/usr/local/lib/dotfiles"
    if helper_dir.is_dir():
        for p in helper_dir.iterdir():
            if p.is_file() and p.suffix not in (".sh", ".c") and p not in py_files:
                py_files.append(p)
    for pf in sorted(py_files):
        try:
            compile(pf.read_text(encoding="utf-8"), str(pf), "exec")
        except SyntaxError as exc:
            findings.append(f"python syntax error in {pf.relative_to(repo)}:{exc.lineno}: {exc.msg}")

    sh_files = [p for p in list_repo_files(repo) if p.suffix == ".sh"]
    if gen_os and (gen_os / "iso/config/hooks").is_dir():
        for p in sorted((gen_os / "iso/config/hooks").rglob("*.hook.chroot")):
            if p.is_file() and not p.is_symlink():
                sh_files.append(p)
    for sf in sorted(sh_files):
        first = sf.read_text(encoding="utf-8", errors="ignore").splitlines()[:1]
        shell_cmd = ["sh", "-n", str(sf)] if (first and "bin/sh" in first[0] and "bash" not in first[0]) else ["bash", "-n", str(sf)]
        r = subprocess.run(shell_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if r.returncode != 0:
            findings.append(f"shell syntax error in {sf}: {r.stdout.strip()[:160]}")

    # Execute CI-parity shellcheck (-S warning) against all workflow targets
    ci_wf = repo / ".github/workflows/ci.yml"
    sc_targets: list[str] = []
    if ci_wf.is_file():
        import shlex as _shlex
        collapsed = re.sub(r"\\\r?\n[ \t]*", " ", ci_wf.read_text(encoding="utf-8", errors="ignore"))
        for m_sc in re.finditer(r"(?m)^[ \t]*shellcheck\b([^\n]+)$", collapsed):
            try:
                toks = _shlex.split(m_sc.group(1))
            except ValueError:
                toks = m_sc.group(1).split()
            skip_next = False
            for t in toks:
                if skip_next:
                    skip_next = False
                    continue
                if t in ("-S", "-s", "-e", "-i", "-f", "-P"):
                    skip_next = True
                    continue
                if not t.startswith("-") and t not in sc_targets:
                    sc_targets.append(t)
    if sc_targets:
        missing_sc = [t for t in sc_targets if not (repo / t).is_file()]
        for mt in missing_sc:
            findings.append(f"ci.yml shellcheck target missing: {mt}")
        sc_bin = shutil.which("shellcheck")
        if not sc_bin:
            nix_sc = Path.home() / ".nix-profile/bin/shellcheck"
            if nix_sc.is_file() and os.access(nix_sc, os.X_OK):
                sc_bin = str(nix_sc)
        if not sc_bin:
            for cand in sorted(Path("/nix/store").glob("*-shellcheck-*/bin/shellcheck")):
                if cand.is_file() and os.access(cand, os.X_OK):
                    sc_bin = str(cand)
                    break
        if not sc_bin:
            findings.append("shellcheck binary not found locally — required for CI-parity Gate 6")
        elif not missing_sc:
            r_sc = subprocess.run(
                [sc_bin, "-S", "warning", *sc_targets],
                cwd=str(repo),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=30,
            )
            if r_sc.returncode != 0:
                first_lines = " | ".join(
                    ln.strip() for ln in r_sc.stdout.splitlines() if ln.strip()
                )[:240]
                findings.append(f"shellcheck -S warning failed on CI targets: {first_lines}")

    rot_c = repo / "config/system/usr/local/lib/dotfiles/dotfiles-seclog-rotate.c"
    ebpf_c2 = repo / "config/system/usr/local/lib/dotfiles/dotfiles-ebpf-guard.c"
    gcc_bin = shutil.which("gcc")
    if rot_c.is_file() and gcc_bin:
        r = subprocess.run(
            [gcc_bin, "-fsyntax-only", "-O2", "-Wall", "-Wextra", "-Werror", str(rot_c)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        if r.returncode != 0:
            findings.append(f"C compile error in {rot_c.name}: {r.stdout.strip()[:160]}")
    if ebpf_c2.is_file() and gcc_bin:
        import tempfile as _tf
        with _tf.TemporaryDirectory(prefix="dotfiles-audit-ebpf-") as _td:
            _out_bin = os.path.join(_td, "dotfiles-ebpf-guard")
            r = subprocess.run(
                [gcc_bin, "-O2", "-Wall", "-Wextra", "-Werror", "-fPIE", "-pie", "-Wl,-z,relro,-z,now", str(ebpf_c2), "-o", _out_bin],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            if r.returncode != 0:
                findings.append(f"C compile error in {ebpf_c2.name}: {r.stdout.strip()[:160]}")
            else:
                r_st = subprocess.run([_out_bin, "--selftest"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15)
                if r_st.returncode != 0:
                    findings.append(f"dotfiles-ebpf-guard --selftest failed: {r_st.stderr.strip()[:160]}")

    aa = repo / "config/system/etc/apparmor.d/dotfiles-sandboxed-viewers"
    aa_parser = shutil.which("apparmor_parser") or ("/usr/sbin/apparmor_parser" if os.path.isfile("/usr/sbin/apparmor_parser") else None)
    if aa.is_file() and aa_parser:
        r = subprocess.run([aa_parser, "-p", str(aa)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if r.returncode != 0:
            findings.append(f"apparmor_parser failed on {aa.name}: {r.stderr.strip()[:160]}")

    record("6. Syntax, Static Analysis & AppArmor", len(findings) == 0,
           f"{len(py_files)} Python + {len(sh_files)} shell + AppArmor OK" if not findings else f"{len(findings)} error(s)",
           findings[:25])


# ── Gate 7: Generic-OS Submodule Drift Check ─────────────────────────────
def gate_submodule_drift() -> None:
    if skip_drift or not gen_os or not (gen_os / "dotfiles").is_dir() or (gen_os / "dotfiles").resolve() == repo:
        record("7. Generic-OS Submodule Parity", True, "skipped (standalone or --skip-drift)")
        return
    r = subprocess.run(
        ["diff", "-rq", "-x", ".git", "-x", "__pycache__", str(repo), str(gen_os / "dotfiles")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if r.returncode == 0:
        record("7. Generic-OS Submodule Parity", True, "ZERO_DRIFT_OK")
    else:
        lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
        record("7. Generic-OS Submodule Parity", False, f"{len(lines)} diff(s)", lines[:25])


gate_pii_hygiene()
gate_privilege_boundaries()
gate_crypto_parity()
gate_supply_chain()
gate_permissions()
gate_syntax_static()
gate_submodule_drift()

failed = [r for r in results if not r["ok"]]
if json_mode:
    print(json.dumps({"ok": len(failed) == 0, "gates": results}, indent=2))
else:
    print("══════════════════════════════════════════════════════════")
    print("  DOTFILES SECURITY-BY-DESIGN AUDIT")
    print("══════════════════════════════════════════════════════════")
    for r in results:
        tag = "[PASS]" if r["ok"] else "[FAIL]"
        print(f"  {tag} {r['gate']:<42} {r['detail']}")
        for f in r["findings"]:
            print(f"         ! {f}")
    print("──────────────────────────────────────────────────────────")
    if failed:
        print(f"[!!] AUDIT FAILED: {len(failed)}/{len(results)} gate(s) failed.")
    else:
        print(f"[ok] AUDIT PASSED: {len(results)}/{len(results)} Security-by-Design gates clean.")

sys.exit(1 if failed else 0)
PYEOF
