#!/usr/bin/python3 -I
"""
sectop.py — Interactive btop-style live terminal Security & Traffic Console.

Designed for SSH sessions, tmux split panes, headless/developer servers, and
as an instant interactive scratchpad overlay on i3/X11 (Mod+Shift+s).

Consumes the exact same data layer as the Plasma security panel widget
(securitypanel_data.py / ~/.config/conky/*.py), with zero third-party
dependencies (100% Python 3 stdlib: curses, selectors, ctypes inotify).

Usage:
  sectop                          # live interactive TUI
  sectop --once [--plain]         # print one formatted frame and exit
  sectop --once --width 160       # force frame width for snapshots
  sectop --mock                   # launch with synthetic alert data
  sectop --json                   # emit live aggregated JSON and exit

Keys (interactive):
  ↑/↓ or j/k     Move selection cursor across rows
  Tab / S-Tab    Jump to next / previous section
  PgUp / PgDn    Scroll viewport
  Enter / Space  Toggle inline forensic drawer (or HEALTH [all]/[hide])
  a              Toggle Exception-First HEALTH (show all 33 checks vs alerts)
  y / c          Copy selected row's remediation command (wl-copy/xclip/OSC52)
  r              Force immediate fast refresh
  m              Toggle built-in mock alert view
  ?              Toggle help bar
  q / Esc        Quit
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import curses
import glob
import json
import os
import selectors
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"

# Make sibling ~/.config/conky modules importable whether invoked via symlink
# (~/.local/bin/sectop) or directly.
_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import securitypanel_data as spd  # noqa: E402

# ── ANSI color codes for --once / --dump mode ───────────────────────────
_ANSI = {
    "reset":   "\033[0m",
    "bold":    "\033[1m",
    "dim":     "\033[38;5;61m",
    "cyan":    "\033[38;5;51m",
    "magenta": "\033[38;5;201m",
    "green":   "\033[38;5;46m",
    "yellow":  "\033[38;5;220m",
    "red":     "\033[38;5;197m",
    "text":    "\033[38;5;189m",
    "border":  "\033[38;5;39m",
    "bg_sel":  "\033[48;5;236m",
}

_SEV_STYLE = {
    "ok":   "green",
    "warn": "yellow",
    "bad":  "red",
    "dim":  "dim",
    "info": "cyan",
}

# ── Linux inotify watcher (zero-dep, optional) ──────────────────────────
_IN_OPEN        = 0x00000020
_IN_CLOSE_WRITE = 0x00000008
_IN_MOVED_TO    = 0x00000080
_IN_CREATE      = 0x00000100
_IN_DELETE      = 0x00000200


class _InotifySleeper:
    """Interruptible sleeper woken by local persistence/camera inotify events."""

    def __init__(self) -> None:
        self._sel = selectors.DefaultSelector()
        self._ifd: int | None = None
        self._pipe_r, self._pipe_w = os.pipe()
        os.set_blocking(self._pipe_r, False)
        os.set_blocking(self._pipe_w, False)
        self._sel.register(self._pipe_r, selectors.EVENT_READ, data="wake")
        self._init_inotify()

    def _init_inotify(self) -> None:
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            fd = int(libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC))
            if fd < 0:
                return
            self._ifd = fd
            add = libc.inotify_add_watch
            add.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
            add.restype = ctypes.c_int
            home = os.path.expanduser("~")
            mask = _IN_CLOSE_WRITE | _IN_CREATE | _IN_DELETE | _IN_MOVED_TO
            for d in (
                os.path.join(home, ".config", "autostart"),
                os.path.join(home, ".config", "systemd", "user"),
                os.path.join(home, ".config", "conky"),
            ):
                if os.path.isdir(d):
                    add(fd, d.encode("utf-8"), mask)
            for vdev in glob.glob("/dev/video[0-9]*"):
                add(fd, vdev.encode("utf-8"), _IN_OPEN)
            self._sel.register(fd, selectors.EVENT_READ, data="inotify")
        except Exception:
            self._ifd = None

    def wake(self) -> None:
        try:
            os.write(self._pipe_w, b"1")
        except OSError:
            pass

    def wait(self, timeout: float) -> bool:
        """Return True if woken early by inotify or explicit wake()."""
        if timeout <= 0:
            return False
        try:
            events = self._sel.select(timeout=timeout)
        except Exception:
            time.sleep(min(timeout, 0.5))
            return False
        if not events:
            return False
        woken_inotify = False
        for key, _ in events:
            if key.data == "wake":
                try:
                    while os.read(self._pipe_r, 1024):
                        pass
                except OSError:
                    pass
            elif key.data == "inotify" and self._ifd is not None:
                woken_inotify = True
                try:
                    while os.read(self._ifd, 4096):
                        pass
                except OSError:
                    pass
        if woken_inotify:
            time.sleep(0.15)
        return True

    def close(self) -> None:
        for fn in (
            self._sel.close,
            lambda: os.close(self._pipe_r),
            lambda: os.close(self._pipe_w),
            lambda: os.close(self._ifd) if self._ifd is not None else None,
        ):
            try:
                fn()
            except Exception:
                pass


# ── Mock document (for --mock or 'm' toggle) ────────────────────────────
def _mock_doc() -> dict:
    now = time.time()
    return {
        "version": 1,
        "ts": now,
        "telemetry_mode": "workstation",
        "recent_events": [
            {"id": "inbound:192.168.122.77", "sev": "bad", "ago": "4s",
             "text": "LAN SCAN 192.168.122.77 (ports 22,445,3389,5900,8080)"},
            {"id": "pivot:python3", "sev": "bad", "ago": "11s",
             "text": "Outbound LAN pivot python3 → 192.168.122.50:445"},
        ],
        "system": {
            "host": "demo-server",
            "os": "Debian 13 (trixie) 6.12.118-amd64",
            "uptime": "4d 11h 22m",
            "load": [0.82, 0.64, 0.51],
            "load_spark": "▁▂▃▅▆▅▄▃",
            "cpu_temp_c": 48.5,
            "displays": {"count": 3, "sev": "ok", "text": "DP-1 1440p@240 · DP-2 1440p@240 · HDMI-1 4K@144"},
        },
        "health": [
            {"key": "hardening", "label": "hardening", "sev": "ok", "text": "HARDENED (ufw,auditd,DoT)", "detail": None, "cmd": None},
            {"key": "disk_crypto", "label": "disk crypto", "sev": "ok", "text": "LUKS active on /", "detail": None, "cmd": None},
            {"key": "pkg_integrity", "label": "pkg integrity", "sev": "ok", "text": "verified (2576 bins)", "detail": None, "cmd": None},
            {"key": "pivot_and_exec", "label": "pivot / shells", "sev": "bad",
             "text": "rev-shell! bash[41209] fd/0→socket:[9921]",
             "detail": "rev-shell! bash[41209] fd/0→socket:[9921]\ntree: sshd → python3 → bash",
             "cmd": "ps -ef --forest"},
            {"key": "port_drift", "label": "port drift", "sev": "warn",
             "text": "+1 new: 0.0.0.0:4444",
             "detail": "+ 0.0.0.0:4444 (unanchored listener)",
             "cmd": "./scripts/audit.sh --refresh-baseline ports"},
            {"key": "dot", "label": "DoT", "sev": "ok", "text": "active on enp1s0", "detail": None, "cmd": None},
            {"key": "ntp", "label": "NTP sync", "sev": "ok", "text": "synced", "detail": None, "cmd": None},
        ],
        "capture": {
            "sev": "bad",
            "text": "  ● LIVE  CAM: firefox[9122] · MIC: obs[8841]",
            "active": [
                {"kind": "cam", "app": "firefox", "pid": 9122, "sev": "bad",
                 "text": "CAM  /dev/video0  firefox [9122]",
                 "detail": "tree: systemd → firefox\ncmd:  /usr/lib/firefox/firefox\nexe:  /usr/lib/firefox/firefox",
                 "cmd": "fuser -v /dev/video0"},
            ],
        },
        "clipboard": {"sev": "ok", "text": "empty (auto-clear 30s)"},
        "allowlists": {
            "sev": "bad",
            "summary_text": "  ⚠ 2 UNAUTH allowlist change(s)  ·  LAN:1  USB:2",
            "ledger_status": "transient_alert",
            "ledger_seq": 4,
            "unacked_alerts": 2,
            "lan": [
                {"target": "192.168.122.20/32", "role": "trusted", "source": "trusted-lan.conf+nft", "sev": "ok",
                 "detail": "Allowed outbound LAN SSH/SMB/RDP target: 192.168.122.20/32",
                 "cmd": "sudo nft list table inet dotfiles_egress"},
                {"target": "192.168.122.1", "role": "gateway (DNS/NTP)", "source": "default route", "sev": "dim",
                 "detail": "Default gateway: DNS/DoT/NTP only", "cmd": "ip -4 route show default"},
            ],
            "usb": [
                {"id": "046d:c31c", "name": "Logitech Keyboard K120", "cls": "HID", "source": "usbguard rules.conf", "sev": "ok",
                 "detail": "Allowed USB peripheral 046d:c31c", "cmd": "./scripts/usbguard-ctl.sh status"},
            ],
            "history": [
                {"seq": 4, "ago": "2m", "iso": "2026-12-09T21:18:00Z", "authorized": False,
                 "kind": "transient", "action": "TRANSIENT ADD+DEL",
                 "summary": "HIT-AND-RUN allowlist tamper: LAN:192.168.122.99/32",
                 "sev": "bad",
                 "detail": "Unauthorized transient add then remove sealed in /var/log/dotfiles/allowlist-ledger.jsonl",
                 "cmd": "./local_setup.sh allowlist-ack"},
            ],
        },
        "inbound": {
            "sev": "bad",
            "summary_text": "  ⚠ 2 source(s) (15m)  ·  1 scan  ·  4 ssh-fail  ·  12 ufw-blk  ·  2 LAN!  ·  ARP SPOOF!",
            "blocked_15m": 12,
            "ssh_fails_15m": 4,
            "arp_status": "SPOOF!",
            "ufw_active": True,
            "sources": [
                {"ip": "192.168.122.77", "is_lan": True, "kind": "SCAN", "hits": 16,
                 "ports": [22, 445, 3389, 5900, 8080], "ports_str": "22,445,3389,5900,8080",
                 "last_ago": "3s", "sev": "bad",
                 "detail": "LAN host 192.168.122.77 — SCAN\nUFW blocked: 12 pkt(s) on ports [22,445,3389,5900,8080]\nSSH auth/banner failures: 4 attempt(s)",
                 "cmd": "sudo ufw insert 1 deny from 192.168.122.77"},
                {"ip": "192.168.122.1", "is_lan": True, "kind": "ARP-SPOOF", "hits": 2,
                 "ports": [], "ports_str": "", "last_ago": "now", "sev": "bad",
                 "detail": "Duplicate MAC 00:00:5e:00:53:42 on enp1s0 claimed by 192.168.122.1, 192.168.122.77",
                 "cmd": "ip neigh show"},
            ],
        },
        "gpu": {
            "name": "NVIDIA GeForce RTX 3080 Ti",
            "driver": "nvidia",
            "util_pct": 24,
            "mem_used_mb": 2410,
            "mem_total_mb": 12288,
            "temp_c": 54,
            "power_w": 92.4,
            "power_limit_w": 350.0,
            "power_spark": "▂▃▃▄▃▂▃▃",
            "throttle": "none",
            "throttle_sev": "ok",
            "top_procs": [{"comm": "kwin_wayland", "pid": 3123, "vram_mb": 420}],
        },
        "disk": {
            "mounts": [
                {"mount": "/", "used": "41.2G", "size": "256G", "pct": 16},
                {"mount": "/home", "used": "312G", "size": "1.8T", "pct": 17},
            ],
            "io": {"read_human": "1.2MiB/s", "write_human": "480KiB/s", "spark": "▁▂▄▃▂▁▂▃"},
        },
        "network": [
            {"iface": "enp5s0", "addr": "192.168.122.90", "tx_human": "42.1 KiB/s",
             "rx_human": "1.8 MiB/s", "tx_spark": "▁▁▂▃▂▁▁▂", "rx_spark": "▂▃▅▇▆▄▃▄"},
        ],
        "listening": {
            "count": 3,
            "rows": [
                {"proto": "tcp", "port": 22, "bind": "0.0.0.0", "proc": "sshd",
                 "exe": "/usr/sbin/sshd", "sev": "ok",
                 "detail": "bind: 0.0.0.0:22\ntree: systemd → sshd\nexe:  /usr/sbin/sshd",
                 "cmd": "ss -tlnp sport = :22"},
                {"proto": "tcp", "port": 4444, "bind": "0.0.0.0", "proc": "ncat",
                 "exe": "/tmp/ncat (deleted)", "sev": "bad",
                 "detail": "bind: 0.0.0.0:4444\ntree: sshd → bash → ncat\ncmd:  /tmp/ncat -lvp 4444\nexe:  /tmp/ncat (deleted)",
                 "cmd": "ss -tlnp sport = :4444"},
                {"proto": "udp", "port": 53, "bind": "127.0.0.53", "proc": "systemd-resolve",
                 "exe": "/usr/lib/systemd/systemd-resolved", "sev": "ok",
                 "detail": "bind: 127.0.0.53:53\nexe:  /usr/lib/systemd/systemd-resolved",
                 "cmd": "ss -ulnp sport = :53"},
            ],
        },
        "connections": {
            "mode": "workstation",
            "summary": {"total": 4, "public": 2, "long": 1, "new": 2,
                        "beacon": 1, "bypass": 0, "new_subnet": 1, "pivot": 1,
                        "threat": 0, "anomalies": 0, "app_normal": 9},
            "rows": [
                {"marker": "⚠", "proto": "tcp", "dir": ">", "lport": 51001,
                 "raddr": "192.168.122.50:445", "up_human": "2.1K/s", "down_human": "512B/s",
                 "age_str": "12s", "proc": "[PIVOT!]python3", "sev": "bad",
                 "detail": "sock: 192.168.122.90:51001 → OUT 192.168.122.50:445\ntree: sshd → bash → python3\ncmd:  python3 lateral.py 192.168.122.50",
                 "cmd": "ps -fp 41299; ss -tanip dst 192.168.122.50"},
                {"marker": "⏱", "proto": "tcp", "dir": ">", "lport": 48912,
                 "raddr": "198.51.100.42:443", "up_human": "180B/s", "down_human": "90B/s",
                 "age_str": "5m", "proc": "[N/24]curl", "sev": "warn",
                 "detail": "sock: 192.168.122.90:48912 → OUT 198.51.100.42:443\ncmd:  curl -s https://198.51.100.42/ping",
                 "cmd": "ss -tanip dst 198.51.100.42"},
                {"marker": "∞", "proto": "tcp", "dir": "<", "lport": 22,
                 "raddr": "192.168.122.1:54102", "up_human": "1.4K/s", "down_human": "420B/s",
                 "age_str": "1h12m", "proc": "sshd-session", "sev": "ok",
                 "detail": "sock: 192.168.122.90:22 ← IN 192.168.122.1:54102\ntree: systemd → sshd → sshd-session",
                 "cmd": "ss -tanip dst 192.168.122.1"},
            ],
            "recent_closed": [
                {"marker": "×", "proto": "tcp", "dir": ">", "lport": 50211,
                 "raddr": "203.0.113.9:8443", "up_human": "4.2K", "down_human": "12.8K",
                 "age_str": "-6s", "proc": "curl", "sev": "dim",
                 "detail": "closed 6s ago  remote: 203.0.113.9:8443  total: ↑4.2K ↓12.8K",
                 "cmd": "ss -tanip | grep -F '203.0.113.9'"},
            ],
            "collapsed": [
                {"proc": "firefox", "count": 9, "public": 9, "new": 1, "hosts": 4,
                 "category": "browser", "profile": "HTTPS/QUIC:443", "verdict": "normal",
                 "exe": "/usr/lib/firefox-esr/firefox-esr",
                 "up_human": "4.2K/s", "down_human": "82.1K/s",
                 "detail": "verdict: ✓ NORMAL for firefox (browser) — verified binary, clean runtime, expected HTTPS/QUIC:443\nexe:     /usr/lib/firefox-esr/firefox-esr\ntraffic: 9 socket(s) across 4 public host(s)  (↑4.2K/s ↓82.1K/s)",
                 "cmd": "ss -tunap | grep -F firefox"},
            ],
            "truncated": 0,
        },
    }


# ── State / data loading ────────────────────────────────────────────────
def _sectop_state_dir() -> str:
    xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg and os.path.isdir(xdg) and os.stat(xdg).st_uid == os.getuid():
        base = Path(xdg) / "dotfiles-sectop"
    else:
        # Never fall back to a predictable directory in world-writable /tmp.
        state_home = os.environ.get("XDG_STATE_HOME", "").strip()
        base = (Path(state_home) if state_home else Path.home() / ".local" / "state") / "dotfiles" / "sectop"
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(base, 0o700)
    except OSError:
        pass
    return str(base)


def _poller_json_path() -> Path:
    xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    base = Path(xdg) if xdg else Path(f"/run/user/{os.getuid()}")
    return base / "dotfiles" / "security-panel.json"


def _fetch_doc(
    state_dir: str,
    force_fresh: bool = False,
    mode_override: str | None = None,
) -> dict:
    """Reuse fresh Plasma poller JSON when available (unless mode_override
    disagrees with its telemetry_mode); otherwise collect in-process."""
    if not force_fresh:
        pj = _poller_json_path()
        try:
            st = pj.stat()
            if (time.time() - st.st_mtime) < 4.5:
                doc = json.loads(pj.read_text(encoding="utf-8"))
                if isinstance(doc, dict) and "version" in doc:
                    doc_mode = doc.get("telemetry_mode") or (doc.get("connections") or {}).get("mode")
                    if not mode_override or doc_mode == mode_override:
                        return doc
        except Exception:
            pass
    prev_notify = os.environ.get("DOTFILES_NO_NOTIFY")
    prev_fast = os.environ.get("SECURITYPANEL_FORCE_FAST")
    prev_mode = os.environ.get("DOTFILES_TELEMETRY_MODE")
    os.environ["DOTFILES_NO_NOTIFY"] = "1"
    if force_fresh or mode_override:
        os.environ["SECURITYPANEL_FORCE_FAST"] = "1"
    if mode_override:
        os.environ["DOTFILES_TELEMETRY_MODE"] = mode_override
    try:
        return spd.build_doc(state_dir)
    finally:
        if prev_notify is None:
            os.environ.pop("DOTFILES_NO_NOTIFY", None)
        else:
            os.environ["DOTFILES_NO_NOTIFY"] = prev_notify
        if prev_fast is None:
            os.environ.pop("SECURITYPANEL_FORCE_FAST", None)
        else:
            os.environ["SECURITYPANEL_FORCE_FAST"] = prev_fast
        if prev_mode is None:
            os.environ.pop("DOTFILES_TELEMETRY_MODE", None)
        else:
            os.environ["DOTFILES_TELEMETRY_MODE"] = prev_mode


# ── Clipboard copy (Wayland -> X11 -> OSC 52 SSH/tmux passthrough) ──────
def _copy_clipboard(text: str) -> str:
    if not text:
        return ""
    copied_via: list[str] = []
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        try:
            subprocess.run(["wl-copy"], input=text.encode("utf-8"),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5)
            copied_via.append("wl-copy")
        except Exception:
            pass
    elif os.environ.get("DISPLAY") and shutil.which("xclip"):
        try:
            subprocess.run(["xclip", "-selection", "clipboard"], input=text.encode("utf-8"),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5)
            copied_via.append("xclip")
        except Exception:
            pass
    elif os.environ.get("DISPLAY") and shutil.which("xsel"):
        try:
            subprocess.run(["xsel", "--clipboard", "--input"], input=text.encode("utf-8"),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5)
            copied_via.append("xsel")
        except Exception:
            pass

    # Always emit OSC 52 so SSH + tmux headless users copy straight to local clipboard.
    try:
        b64 = base64.b64encode(text.encode("utf-8")).decode("ascii")
        seq = f"\033]52;c;{b64}\a"
        if os.environ.get("TMUX"):
            seq = f"\033Ptmux;\033{seq}\033\\"
        with open("/dev/tty", "w", encoding="ascii", errors="ignore") as tty:
            tty.write(seq)
            tty.flush()
        copied_via.append("OSC52")
    except OSError:
        pass
    return "+".join(copied_via) if copied_via else "local"


# ── Formatting helpers ──────────────────────────────────────────────────
def _sanitize_term(s: str, *, allow_newline: bool = False) -> str:
    """Strip C0/C1 control characters and ANSI/OSC escape sequences from
    untrusted telemetry strings before rendering to terminal/stdout."""
    out: list[str] = []
    for ch in str(s):
        cp = ord(ch)
        if allow_newline and ch == "\n":
            out.append("\n")
        elif cp < 0x20 or (0x7F <= cp <= 0x9F):
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def _trunc(s: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(s) <= width:
        return s
    return s[: max(0, width - 1)] + "…"


def _bar(pct: int, width: int = 16) -> str:
    pct_c = max(0, min(100, int(pct)))
    filled = int(round(pct_c * width / 100.0))
    return "█" * filled + "░" * (width - filled)


class _Row:
    """One renderable line inside a box (optionally selectable + expandable)."""

    __slots__ = ("text", "style", "key", "section", "detail", "cmd", "is_posture")

    def __init__(
        self,
        text: str,
        style: str = "text",
        *,
        key: str | None = None,
        section: str = "",
        detail: str | None = None,
        cmd: str | None = None,
        is_posture: bool = False,
    ) -> None:
        self.text = _sanitize_term(text)
        self.style = style
        self.key = key
        self.section = _sanitize_term(section)
        self.detail = _sanitize_term(detail, allow_newline=True) if detail is not None else None
        self.cmd = _sanitize_term(cmd) if cmd is not None else None
        self.is_posture = is_posture


def _append_drawer(rows: list[_Row], r: _Row, inner_w: int) -> None:
    """Append inline forensic drawer lines beneath an expanded row."""
    if r.detail:
        for ln in str(r.detail).splitlines():
            for chunk_start in range(0, max(1, len(ln)), max(20, inner_w - 4)):
                chunk = ln[chunk_start: chunk_start + max(20, inner_w - 4)]
                rows.append(_Row(f"  │ {chunk}", "text"))
    if r.cmd:
        rows.append(_Row(f"  └ $ {_trunc(r.cmd, max(10, inner_w - 6))}  [y copy]", "cyan"))


def _box_lines(title: str, rows: list[_Row], box_w: int, border_style: str = "border",
               selected_key: str | None = None, expanded: set[str] | None = None) -> list[tuple[str, str, bool]]:
    """Build framed box lines: list of (plain_text, style, is_selected)."""
    inner_w = max(12, box_w - 2)
    expanded = expanded or set()
    hdr_label = f" {title} "
    fill = max(1, inner_w - len(hdr_label) - 1)
    top = f"╭─{hdr_label}{'─' * fill}╮"
    out: list[tuple[str, str, bool]] = [(top[:box_w], border_style, False)]
    for r in rows:
        is_sel = bool(r.key and r.key == selected_key)
        prefix = "▶" if is_sel else " "
        has_more = bool(r.detail or r.cmd or r.is_posture)
        suffix = ("▾" if (r.key in expanded) else "▸") if has_more else " "
        body_w = max(4, inner_w - 2)
        body = _trunc(r.text, body_w).ljust(body_w)
        line = f"│{prefix}{body}{suffix}│"
        out.append((line[:box_w], r.style, is_sel))
        if r.key and r.key in expanded and not r.is_posture:
            drawer: list[_Row] = []
            _append_drawer(drawer, r, inner_w)
            for dr in drawer:
                db = _trunc(dr.text, inner_w).ljust(inner_w)
                out.append((f"│{db}│"[:box_w], dr.style, False))
    bot = f"╰{'─' * inner_w}╯"
    out.append((bot[:box_w], border_style, False))
    return out


# ── Section builders (shared by live curses + --once dump) ──────────────
def _build_sections(doc: dict, col_w: int, show_all_health: bool) -> tuple[list[tuple[str, str, list[_Row]]], list[tuple[str, str, list[_Row]]]]:
    """Return (left_boxes, right_boxes) where each item is (title, border_style, rows)."""
    inner = max(24, col_w - 4)
    left: list[tuple[str, str, list[_Row]]] = []
    right: list[tuple[str, str, list[_Row]]] = []

    # 1. RECENT ALERTS (90s transient latch — only shown when non-empty)
    rec = doc.get("recent_events") or []
    if rec:
        r_rows: list[_Row] = []
        for idx, ev in enumerate(rec[:5]):
            sev = ev.get("sev", "warn")
            ago = ev.get("ago", "")
            txt = f"⚡ {ev.get('text', '')} ({ago})"
            r_rows.append(_Row(txt, _SEV_STYLE.get(sev, "yellow"),
                               key=f"recent:{idx}:{ev.get('id', '')}", section="RECENT",
                               detail=f"Transient 90s alert latched {ago} ago\n{ev.get('text', '')}"))
        left.append(("RECENT ALERTS (90s)", "red", r_rows))

    # 2. SYSTEM
    sys_d = doc.get("system") or {}
    s_rows: list[_Row] = [
        _Row(f"Host   {sys_d.get('host', '?')}  ·  Up {sys_d.get('uptime', '?')}", "text"),
        _Row(f"OS     {sys_d.get('os', '?')}", "dim"),
    ]
    load = sys_d.get("load") or []
    l_str = " ".join(f"{float(x):.2f}" for x in load[:3]) if load else "?"
    l_spk = sys_d.get("load_spark") or ""
    t_c = sys_d.get("cpu_temp_c")
    t_str = f"  ·  CPU {t_c}°C" if t_c is not None else ""
    s_rows.append(_Row(f"Load   {l_str} {l_spk}{t_str}", "cyan"))
    disp = sys_d.get("displays")
    if isinstance(disp, dict) and disp.get("text"):
        s_rows.append(_Row(f"Disp   {disp['text']}", _SEV_STYLE.get(disp.get("sev", "ok"), "text")))
    h_all_pre = doc.get("health") or []
    for hr in h_all_pre:
        if hr.get("key") == "ebpf_guard":
            s_rows.append(_Row(f"eBPF   {hr.get('text', '?')}", _SEV_STYLE.get(hr.get("sev", "dim"), "dim")))
            break
    left.append(("SYSTEM", "border", s_rows))

    # 3. HEALTH (Exception-First Posture Bar + alerts or all 33 checks)
    h_all = doc.get("health") or []
    n_bad = sum(1 for r in h_all if r.get("sev") == "bad")
    n_warn = sum(1 for r in h_all if r.get("sev") == "warn")
    n_ok = len(h_all) - n_bad - n_warn
    p_parts = [f"{n_ok}/{len(h_all)} OK"]
    if n_bad:
        p_parts.append(f"{n_bad} ALERT")
    if n_warn:
        p_parts.append(f"{n_warn} WARN")
    if not n_bad and not n_warn:
        p_parts.append("all tripwires green")
    p_style = "red" if n_bad else ("yellow" if n_warn else "green")
    toggle_lbl = "[hide ▾]" if show_all_health else "[all ▸]"
    h_rows: list[_Row] = [
        _Row(
            f"● POSTURE  {' · '.join(p_parts)}  {toggle_lbl}",
            p_style,
            key="health:__posture__",
            section="HEALTH",
            is_posture=True,
        )
    ]
    vis_health = h_all if show_all_health else [r for r in h_all if r.get("sev") in ("bad", "warn")]
    for r in vis_health:
        sev = r.get("sev", "dim")
        lbl = str(r.get("label", "?"))[:16].ljust(16)
        h_rows.append(_Row(
            f"● {lbl} {r.get('text', '')}",
            _SEV_STYLE.get(sev, "dim"),
            key=f"health:{r.get('key', lbl)}",
            section="HEALTH",
            detail=r.get("detail"),
            cmd=r.get("cmd"),
        ))
    left.append(("HEALTH (a=all)", "red" if n_bad else ("yellow" if n_warn else "border"), h_rows))

    # 4. CAPTURE + CLIPBOARD
    cap = doc.get("capture") or {}
    c_sev = cap.get("sev", "dim")
    cap_rows: list[_Row] = [_Row(str(cap.get("text", "● idle")).strip(), _SEV_STYLE.get(c_sev, "dim"))]
    for idx, a in enumerate(cap.get("active") or []):
        cap_rows.append(_Row(
            f"  {a.get('text', '')}",
            _SEV_STYLE.get(a.get("sev", "warn"), "warn"),
            key=f"cap:{idx}:{a.get('pid', '')}",
            section="CAPTURE",
            detail=a.get("detail"),
            cmd=a.get("cmd"),
        ))
    rec_items = [r for r in (cap.get("recent") or []) if not r.get("active")][:4]
    for idx, r in enumerate(rec_items):
        cap_rows.append(_Row(
            f"  ↺ {r.get('text', '')}",
            _SEV_STYLE.get(r.get("sev", "warn"), "warn"),
            key=f"caprec:{idx}:{r.get('id', '')}",
            section="CAPTURE (15m)",
            detail=r.get("detail"),
            cmd=r.get("cmd"),
        ))
    clip = doc.get("clipboard") or {}
    if clip.get("text"):
        cap_rows.append(_Row(f"Clip   {clip.get('text')}", _SEV_STYLE.get(clip.get("sev", "dim"), "dim")))
    left.append(("CAPTURE & CLIPBOARD", "red" if c_sev == "bad" else "border", cap_rows))

    # 5. GPU (only when present)
    gpu_d = doc.get("gpu")
    if isinstance(gpu_d, dict) and gpu_d.get("name"):
        g_rows: list[_Row] = [
            _Row(f"{gpu_d.get('name')}  ({gpu_d.get('util_pct', '?')}% util · {gpu_d.get('temp_c', '?')}°C)", "cyan"),
        ]
        if gpu_d.get("mem_used_mb") is not None and gpu_d.get("mem_total_mb"):
            pct_v = int(gpu_d["mem_used_mb"] * 100 / max(1, gpu_d["mem_total_mb"]))
            g_rows.append(_Row(f"VRAM   {gpu_d['mem_used_mb']}/{gpu_d['mem_total_mb']} MiB  {_bar(pct_v, 14)} {pct_v}%", "magenta"))
        if gpu_d.get("power_w") is not None:
            lim = f"/{gpu_d['power_limit_w']:.0f}W" if gpu_d.get("power_limit_w") else ""
            pspk = gpu_d.get("power_spark") or ""
            thr = gpu_d.get("throttle") or "none"
            thr_s = f" · THR:{thr}" if thr != "none" else ""
            g_rows.append(_Row(f"Power  {gpu_d['power_w']:.1f}W{lim} {pspk}{thr_s}",
                               "red" if gpu_d.get("throttle_sev") == "bad" else "green"))
        for p in (gpu_d.get("top_procs") or [])[:2]:
            p_comm = p.get("comm") or p.get("name") or "?"
            p_vram = p.get("vram_mb") if p.get("vram_mb") is not None else p.get("mem_mb")
            vram_s = f"{p_vram} MiB" if p_vram is not None else "—"
            g_rows.append(_Row(f"  pid {p.get('pid')}  {p_comm}  {vram_s}", "dim"))
        left.append(("GPU", "border", g_rows))

    # 6. DISK
    disk = doc.get("disk") or {}
    d_rows: list[_Row] = []
    bar_w = max(8, min(18, inner - 34))
    for m in disk.get("mounts") or []:
        pct = int(m.get("pct", 0))
        st = "red" if pct >= 90 else ("yellow" if pct >= 80 else "green")
        mp = str(m.get("mount", "/")).ljust(6)
        d_rows.append(_Row(f"{mp} {m.get('used')}/{m.get('size')} {_bar(pct, bar_w)} {pct:2d}%", st))
    io_d = disk.get("io") or {}
    d_rows.append(_Row(
        f"I/O    ▲ {io_d.get('write_human', '0B/s')}  ▼ {io_d.get('read_human', '0B/s')}  {io_d.get('spark', '')}",
        "cyan",
    ))
    left.append(("DISK", "border", d_rows))

    # 7. NETWORK (Right column top)
    net = doc.get("network") or []
    n_rows: list[_Row] = []
    if not net:
        n_rows.append(_Row("(no default route)", "dim"))
    for nic in net:
        ifname = str(nic.get("iface", "?")).ljust(8)
        addr = nic.get("addr") or "(no IPv4)"
        n_rows.append(_Row(f"{ifname} {addr}", "text"))
        n_rows.append(_Row(
            f"  ▲ {nic.get('tx_human', '0B/s'):>10} {nic.get('tx_spark', '')}   "
            f"▼ {nic.get('rx_human', '0B/s'):>10} {nic.get('rx_spark', '')}",
            "green",
        ))
    right.append(("NETWORK", "border", n_rows))

    # 7b. ALLOWLISTS (LAN & USB)
    al = doc.get("allowlists") or {}
    if al:
        al_sev = al.get("sev", "dim")
        al_rows: list[_Row] = [
            _Row(str(al.get("summary_text", "● allowlists")).strip(), _SEV_STYLE.get(al_sev, "dim")),
        ]
        for idx, h in enumerate(al.get("history") or []):
            h_sev = h.get("sev", "warn")
            pfx = "⚡" if h_sev == "bad" else "•"
            al_rows.append(_Row(
                f"{pfx} {h.get('summary', '')}",
                _SEV_STYLE.get(h_sev, "yellow"),
                key=f"al_hist:{idx}:{h.get('seq', 0)}",
                section="ALLOWLISTS",
                detail=h.get("detail"),
                cmd=h.get("cmd"),
            ))
        for idx, lr in enumerate(al.get("lan") or []):
            tag = "GW " if lr.get("sev") == "dim" else "LAN"
            al_rows.append(_Row(
                f"{tag}  {str(lr.get('target', '')).ljust(18)} {lr.get('role', '')}",
                _SEV_STYLE.get(lr.get("sev", "ok"), "green"),
                key=f"al_lan:{idx}:{lr.get('target', '')}",
                section="ALLOWLISTS",
                detail=lr.get("detail"),
                cmd=lr.get("cmd"),
            ))
        for idx, ur in enumerate(al.get("usb") or []):
            al_rows.append(_Row(
                f"USB  {str(ur.get('id', '')).ljust(10)} {ur.get('name', '')} [{ur.get('cls', 'USB')}]",
                _SEV_STYLE.get(ur.get("sev", "ok"), "green"),
                key=f"al_usb:{idx}:{ur.get('id', '')}",
                section="ALLOWLISTS",
                detail=ur.get("detail"),
                cmd=ur.get("cmd"),
            ))
        right.append((
            "ALLOWLISTS (LAN & USB)",
            "red" if al_sev == "bad" else ("yellow" if al_sev == "warn" else "border"),
            al_rows,
        ))

    # 8. INBOUND DEFENSE
    inb = doc.get("inbound") or {}
    i_sev = inb.get("sev", "ok")
    i_rows: list[_Row] = [
        _Row(str(inb.get("summary_text", "● 0 probes (15m) · ARP clean")).strip(),
             _SEV_STYLE.get(i_sev, "green")),
    ]
    for idx, src in enumerate(inb.get("sources") or []):
        tag = "[LAN!]" if src.get("is_lan") else "      "
        kind = str(src.get("kind", "PROBE")).ljust(9)
        ip = str(src.get("ip", "?")).ljust(16)
        ports = f"p:{src.get('ports_str')}" if src.get("ports_str") else ""
        i_rows.append(_Row(
            f"{tag} {kind} {ip} ×{src.get('hits', 0):<4} {ports} ({src.get('last_ago', '')})",
            _SEV_STYLE.get(src.get("sev", "warn"), "warn"),
            key=f"inb:{idx}:{src.get('ip', '')}:{src.get('kind', '')}",
            section="INBOUND",
            detail=src.get("detail"),
            cmd=src.get("cmd"),
        ))
    right.append(("INBOUND DEFENSE", "red" if i_sev == "bad" else ("yellow" if i_sev == "warn" else "border"), i_rows))

    # 9. LISTENING PORTS
    lst = doc.get("listening") or {}
    l_rows_raw = lst.get("rows") or []
    l_rows: list[_Row] = [
        _Row("PRO  :PORT   BIND            PROC / BINARY", "dim"),
    ]
    for idx, r in enumerate(l_rows_raw[:14]):
        proto = str(r.get("proto", "?")).upper().ljust(4)
        port = f":{r.get('port', '?')}".ljust(7)
        bind = _trunc(str(r.get("bind", "*")), 15).ljust(15)
        proc = f"{r.get('proc', '?')}  {r.get('exe', '')}"
        l_rows.append(_Row(
            f"{proto} {port} {bind} {proc}",
            _SEV_STYLE.get(r.get("sev", "ok"), "green"),
            key=f"lst:{idx}:{r.get('proto')}:{r.get('port')}:{r.get('bind')}",
            section="LISTENING",
            detail=r.get("detail"),
            cmd=r.get("cmd"),
        ))
    if len(l_rows_raw) > 14:
        l_rows.append(_Row(f"  … +{len(l_rows_raw) - 14} more listeners", "dim"))
    right.append((f"LISTENING PORTS ({lst.get('count', len(l_rows_raw))})", "border", l_rows))

    # 10. CONNECTIONS (live inbound/outbound + pivots + 15s recently-closed trail)
    conn = doc.get("connections") or {}
    csum = conn.get("summary") or {}
    c_hdr_bits = [
        f"Σ {csum.get('total', 0)}",
        f"{csum.get('public', 0)}→pub",
        f"{csum.get('long', 0)} long",
        f"{csum.get('new', 0)} new",
    ]
    if csum.get("beacon"):
        c_hdr_bits.append(f"{csum['beacon']} beacon")
    if csum.get("bypass"):
        c_hdr_bits.append(f"{csum['bypass']} BYP!")
    if csum.get("pivot"):
        c_hdr_bits.append(f"{csum['pivot']} PIVOT!")
    if csum.get("threat"):
        c_hdr_bits.append(f"{csum['threat']} THREAT!")
    c_rows: list[_Row] = [
        _Row("  ".join(c_hdr_bits), "red" if csum.get("pivot") or csum.get("bypass") or csum.get("threat") else "cyan"),
        _Row("M PRO D :LPORT REMOTE              ↑TX      ↓RX      AGE  PROC", "dim"),
    ]
    for idx, r in enumerate(conn.get("rows") or []):
        mk = str(r.get("marker", " "))[:1]
        proto = str(r.get("proto", "?")).upper()[:3].ljust(3)
        dr = "→" if r.get("dir") == ">" else ("←" if r.get("dir") == "<" else str(r.get("dir", "?"))[:1])
        lp = f":{r.get('lport', '?')}".ljust(6)
        rem = _trunc(str(r.get("raddr", "?")), 19).ljust(19)
        up = str(r.get("up_human", "0B/s")).rjust(7)
        dn = str(r.get("down_human", "0B/s")).rjust(7)
        age = str(r.get("age_str", "0s")).rjust(5)
        proc = str(r.get("proc", "?"))
        c_rows.append(_Row(
            f"{mk} {proto} {dr} {lp} {rem} {up} {dn} {age} {proc}",
            _SEV_STYLE.get(r.get("sev", "ok"), "green"),
            key=f"conn:{idx}:{r.get('lport')}:{r.get('raddr')}:{proc}",
            section="CONNECTIONS",
            detail=r.get("detail"),
            cmd=r.get("cmd"),
        ))
    for idx, r in enumerate(conn.get("recent_closed") or []):
        proto = str(r.get("proto", "?")).upper()[:3].ljust(3)
        dr = "→" if r.get("dir") == ">" else ("←" if r.get("dir") == "<" else "·")
        lp = f":{r.get('lport', '?')}".ljust(6)
        rem = _trunc(str(r.get("raddr", "?")), 19).ljust(19)
        up = str(r.get("up_human", "0B")).rjust(7)
        dn = str(r.get("down_human", "0B")).rjust(7)
        age = str(r.get("age_str", "-0s")).rjust(5)
        proc = str(r.get("proc", "?"))
        c_rows.append(_Row(
            f"× {proto} {dr} {lp} {rem} {up} {dn} {age} {proc}",
            "dim",
            key=f"closed:{idx}:{r.get('lport')}:{r.get('raddr')}",
            section="CONNECTIONS",
            detail=r.get("detail"),
            cmd=r.get("cmd"),
        ))
    for idx, col_r in enumerate((conn.get("collapsed") or [])[:12]):
        pids_s = (
            f" · {col_r['pids']}pids" if (col_r.get("pids") or 0) > 1
            else (f" · pid {col_r['root_pid']}" if col_r.get("root_pid") else "")
        )
        hosts_s = f" · {col_r['hosts']}h" if col_r.get("hosts") is not None else ""
        prof_s = f" · {col_r['profile']}" if col_r.get("profile") else ""
        verd_s = f" · {col_r['verdict']}" if col_r.get("verdict") else ""
        col_sev = "yellow" if col_r.get("sev") == "warn" else "green"
        c_rows.append(_Row(
            f"✓ [{col_r.get('proc')} ×{col_r.get('count')}{pids_s}{hosts_s}{prof_s}{verd_s}  "
            f"↑{col_r.get('up_human')} ↓{col_r.get('down_human')}]",
            col_sev,
            key=f"app:{idx}:{col_r.get('proc')}:{col_r.get('exe', '')}",
            section="CONNECTIONS",
            detail=col_r.get("detail"),
            cmd=col_r.get("cmd"),
        ))
    if not (conn.get("rows") or conn.get("recent_closed") or conn.get("collapsed")):
        c_rows.append(_Row("  (no active connections)", "dim"))
    c_mode = str(conn.get("mode") or doc.get("telemetry_mode") or "workstation").lower()
    c_mode_tag = "SERVER RAW" if c_mode == "server" else "WORKSTATION"
    right.append((
        f"CONNECTIONS [{c_mode_tag}] (live + 15s closed ×)",
        "red" if csum.get("pivot") or csum.get("bypass") or csum.get("threat") else "border",
        c_rows,
    ))

    return left, right


def _collect_selectable(left_boxes, right_boxes) -> list[_Row]:
    items: list[_Row] = []
    for _, _, rows in left_boxes + right_boxes:
        for r in rows:
            if r.key:
                items.append(r)
    return items


# ── Static --once / --dump renderer ─────────────────────────────────────
def render_dump(doc: dict, width: int, plain: bool = False, show_all: bool = False) -> str:
    two_col = width >= 132
    if two_col:
        lw = max(56, (width - 1) // 2)
        rw = max(56, width - lw - 1)
        left_b, right_b = _build_sections(doc, min(lw, rw), show_all)
        left_lines: list[tuple[str, str]] = []
        right_lines: list[tuple[str, str]] = []
        for t, bs, rows in left_b:
            left_lines.extend((txt, st) for txt, st, _ in _box_lines(t, rows, lw, bs))
        for t, bs, rows in right_b:
            right_lines.extend((txt, st) for txt, st, _ in _box_lines(t, rows, rw, bs))
        h = max(len(left_lines), len(right_lines))
        merged: list[str] = []
        for i in range(h):
            lt, ls = left_lines[i] if i < len(left_lines) else (" " * lw, "text")
            rt, rs = right_lines[i] if i < len(right_lines) else (" " * rw, "text")
            if plain:
                merged.append(f"{lt.ljust(lw)} {rt.ljust(rw)}")
            else:
                merged.append(
                    f"{_ANSI.get(ls, '')}{lt.ljust(lw)}{_ANSI['reset']} "
                    f"{_ANSI.get(rs, '')}{rt.ljust(rw)}{_ANSI['reset']}"
                )
        body = "\n".join(merged)
    else:
        bw = max(60, width)
        left_b, right_b = _build_sections(doc, bw, show_all)
        lines: list[str] = []
        for t, bs, rows in left_b + right_b:
            for txt, st, _ in _box_lines(t, rows, bw, bs):
                if plain:
                    lines.append(txt)
                else:
                    lines.append(f"{_ANSI.get(st, '')}{txt}{_ANSI['reset']}")
        body = "\n".join(lines)

    hard = "HARDENED" if os.path.isfile("/etc/dotfiles-hardened") else "INSTALL MODE"
    host = _sanitize_term(str((doc.get("system") or {}).get("host", "?")))
    tmode = str(doc.get("telemetry_mode") or (doc.get("connections") or {}).get("mode") or "workstation").lower()
    m_lbl = "SERVER-RAW" if tmode == "server" else "WORKSTATION"
    hdr = f" SECTOP · {host} · {hard} · {m_lbl} · {time.strftime('%H:%M:%S')} "
    if not plain:
        hdr = f"{_ANSI['bold']}{_ANSI['cyan']}{hdr}{_ANSI['reset']}"
    return f"{hdr}\n{body}\n"


# ── Interactive curses loop ─────────────────────────────────────────────
def _init_colors() -> dict[str, int]:
    curses.start_color()
    try:
        curses.use_default_colors()
        bg = -1
    except curses.error:
        bg = curses.COLOR_BLACK

    if curses.COLORS >= 256:
        palette = {
            "text":    (189, bg),
            "dim":     (61,  bg),
            "cyan":    (51,  bg),
            "magenta": (201, bg),
            "green":   (46,  bg),
            "yellow":  (220, bg),
            "red":     (197, bg),
            "border":  (39,  bg),
            "sel":     (51,  236),
            "bar":     (16,  51),
        }
    else:
        palette = {
            "text":    (curses.COLOR_WHITE,   bg),
            "dim":     (curses.COLOR_BLUE,    bg),
            "cyan":    (curses.COLOR_CYAN,    bg),
            "magenta": (curses.COLOR_MAGENTA, bg),
            "green":   (curses.COLOR_GREEN,   bg),
            "yellow":  (curses.COLOR_YELLOW,  bg),
            "red":     (curses.COLOR_RED,     bg),
            "border":  (curses.COLOR_CYAN,    bg),
            "sel":     (curses.COLOR_BLACK,   curses.COLOR_CYAN),
            "bar":     (curses.COLOR_BLACK,   curses.COLOR_CYAN),
        }
    attrs: dict[str, int] = {}
    for idx, (name, (fg, bgc)) in enumerate(palette.items(), start=1):
        try:
            curses.init_pair(idx, fg, bgc)
            attr = curses.color_pair(idx)
            if name in ("cyan", "red", "sel", "bar"):
                attr |= curses.A_BOLD
            attrs[name] = attr
        except curses.error:
            attrs[name] = curses.A_NORMAL
    return attrs


def _safe_add(stdscr, y: int, x: int, s: str, attr: int, max_x: int) -> None:
    if y < 0 or x >= max_x or not s:
        return
    try:
        stdscr.addnstr(y, x, s, max_x - x, attr)
    except curses.error:
        pass


def _run_curses(stdscr, mock_init: bool, interval: float, mode_init: str | None = None) -> int:
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    stdscr.nodelay(False)
    stdscr.timeout(100)
    stdscr.keypad(True)
    attrs = _init_colors()

    state_dir = _sectop_state_dir()
    lock = threading.Lock()
    stop_ev = threading.Event()
    sleeper = _InotifySleeper()
    shared: dict = {
        "doc": _mock_doc() if mock_init else None,
        "mock": mock_init,
        "force": False,
        "mode_override": mode_init,
        "last_err": "",
    }

    def _worker() -> None:
        first = True
        while not stop_ev.is_set():
            with lock:
                is_mock = shared["mock"]
                force = shared["force"]
                m_ovr = shared["mode_override"]
                shared["force"] = False
            if is_mock:
                with lock:
                    shared["doc"] = _mock_doc()
            else:
                try:
                    d = _fetch_doc(state_dir, force_fresh=(force or first), mode_override=m_ovr)
                    with lock:
                        shared["doc"] = d
                        shared["last_err"] = ""
                except Exception as exc:
                    with lock:
                        shared["last_err"] = str(exc)[:60]
            first = False
            if stop_ev.is_set():
                break
            sleeper.wait(interval)

    worker = threading.Thread(target=_worker, daemon=True)
    worker.start()

    show_all = False
    show_help = False
    sel_idx = 0
    scroll_y = 0
    expanded: set[str] = set()
    flash_msg = ""
    flash_until = 0.0

    try:
        while True:
            max_y, max_x = stdscr.getmaxyx()
            stdscr.erase()

            with lock:
                doc = shared["doc"]
                is_mock = shared["mock"]
                last_err = shared["last_err"]

            if doc is None:
                _safe_add(stdscr, 0, 0, " SECTOP · collecting live security & network telemetry… ".ljust(max_x),
                          attrs["bar"], max_x)
                _safe_add(stdscr, 2, 2, "Loading health checks, sockets, inbound defense, and sparklines… (q to quit)",
                          attrs["cyan"], max_x)
                stdscr.refresh()
                ch = stdscr.getch()
                if ch in (ord("q"), ord("Q"), 27):
                    break
                continue

            two_col = max_x >= 132
            if two_col:
                lw = max(56, (max_x - 1) // 2)
                rw = max(56, max_x - lw - 1)
                left_b, right_b = _build_sections(doc, min(lw, rw), show_all)
            else:
                bw = max(40, max_x)
                left_b, right_b = _build_sections(doc, bw, show_all)

            selectables = _collect_selectable(left_b, right_b)
            if selectables:
                sel_idx = max(0, min(sel_idx, len(selectables) - 1))
                sel_row = selectables[sel_idx]
                sel_key = sel_row.key
            else:
                sel_row = None
                sel_key = None

            # Render framed canvas rows: each canvas row is list of (x, text, style, is_sel)
            canvas: list[list[tuple[int, str, str, bool]]] = []
            sel_canvas_y = 0

            if two_col:
                l_lines: list[tuple[str, str, bool]] = []
                r_lines: list[tuple[str, str, bool]] = []
                for t, bs, rows in left_b:
                    l_lines.extend(_box_lines(t, rows, lw, bs, sel_key, expanded))
                for t, bs, rows in right_b:
                    r_lines.extend(_box_lines(t, rows, rw, bs, sel_key, expanded))
                total_h = max(len(l_lines), len(r_lines))
                for i in range(total_h):
                    segs: list[tuple[int, str, str, bool]] = []
                    if i < len(l_lines):
                        lt, ls, lsel = l_lines[i]
                        segs.append((0, lt, ls, lsel))
                        if lsel:
                            sel_canvas_y = i
                    if i < len(r_lines):
                        rt, rs, rsel = r_lines[i]
                        segs.append((lw + 1, rt, rs, rsel))
                        if rsel:
                            sel_canvas_y = i
                    canvas.append(segs)
            else:
                for t, bs, rows in left_b + right_b:
                    for txt, st, is_sel in _box_lines(t, rows, bw, bs, sel_key, expanded):
                        if is_sel:
                            sel_canvas_y = len(canvas)
                        canvas.append([(0, txt, st, is_sel)])

            # Top status bar
            hard = "HARDENED" if os.path.isfile("/etc/dotfiles-hardened") else "INSTALL"
            host = (doc.get("system") or {}).get("host", "?")
            h_all = doc.get("health") or []
            n_bad = sum(1 for r in h_all if r.get("sev") == "bad")
            n_ok = len(h_all) - n_bad - sum(1 for r in h_all if r.get("sev") == "warn")
            mock_tag = " [MOCK]" if is_mock else ""
            tmode = str(doc.get("telemetry_mode") or (doc.get("connections") or {}).get("mode") or "workstation").lower()
            m_lbl = "SERVER-RAW" if tmode == "server" else "WORKSTATION"
            top_bar = (
                f" SECTOP{mock_tag} · {host} · {hard} · {m_lbl} · {n_ok}/{len(h_all)} OK"
                f"{f' · {n_bad} ALERT!' if n_bad else ''} · {time.strftime('%H:%M:%S')} "
                f"  [↑↓/jk] [Enter] drawer  [v] raw/app  [a] all  [y] copy  [r] refresh  [?] help  [q] quit"
            )
            _safe_add(stdscr, 0, 0, _trunc(top_bar, max_x).ljust(max_x), attrs["bar"], max_x)

            # Viewport auto-scroll to keep selected row visible
            view_h = max(1, max_y - 2)
            if sel_canvas_y < scroll_y:
                scroll_y = sel_canvas_y
            elif sel_canvas_y >= scroll_y + view_h:
                scroll_y = sel_canvas_y - view_h + 1
            max_scroll = max(0, len(canvas) - view_h)
            scroll_y = max(0, min(scroll_y, max_scroll))

            for vy in range(view_h):
                ci = scroll_y + vy
                if ci >= len(canvas):
                    break
                for x, txt, st, is_sel in canvas[ci]:
                    attr = attrs["sel"] if is_sel else attrs.get(st, attrs["text"])
                    _safe_add(stdscr, 1 + vy, x, txt, attr, max_x)

            # Footer bar
            now = time.monotonic()
            if show_help:
                foot = " KEYS: ↑↓/jk select · Tab/S-Tab jump section · Enter/Space drawer · v toggle raw/app mode · a toggle all health · y copy cmd (OSC52) · r refresh · m mock · q quit "
            elif flash_msg and now < flash_until:
                foot = f" {flash_msg} "
            elif last_err:
                foot = f" [warn] collector: {last_err} "
            elif sel_row and sel_row.cmd:
                foot = f" $ {sel_row.cmd}   (press y to copy · Enter to expand) "
            else:
                pct_sc = int(scroll_y * 100 / max(1, max_scroll)) if max_scroll > 0 else 100
                foot = f" rows {len(selectables)} · scroll {pct_sc}% · tick {interval:.1f}s + inotify · press ? for help "
            _safe_add(stdscr, max_y - 1, 0, _trunc(foot, max_x).ljust(max_x), attrs["bar"], max_x)

            stdscr.refresh()
            ch = stdscr.getch()
            if ch == -1:
                continue
            if ch in (ord("q"), ord("Q"), 27):
                break
            elif ch in (curses.KEY_DOWN, ord("j")):
                if selectables:
                    sel_idx = min(len(selectables) - 1, sel_idx + 1)
            elif ch in (curses.KEY_UP, ord("k")):
                if selectables:
                    sel_idx = max(0, sel_idx - 1)
            elif ch == ord("\t"):
                if selectables:
                    cur_sec = selectables[sel_idx].section
                    nxt = next((i for i in range(sel_idx + 1, len(selectables))
                                if selectables[i].section != cur_sec), 0)
                    sel_idx = nxt
            elif ch == curses.KEY_BTAB:
                if selectables:
                    cur_sec = selectables[sel_idx].section
                    prv = next((i for i in range(sel_idx - 1, -1, -1)
                                if selectables[i].section != cur_sec), len(selectables) - 1)
                    sel_idx = prv
            elif ch in (curses.KEY_NPAGE, 4):  # PgDn / Ctrl-D
                scroll_y = min(max_scroll, scroll_y + max(3, view_h // 2))
            elif ch in (curses.KEY_PPAGE, 21):  # PgUp / Ctrl-U
                scroll_y = max(0, scroll_y - max(3, view_h // 2))
            elif ch in (10, 13, curses.KEY_ENTER, ord(" ")):
                if sel_row is not None:
                    if sel_row.is_posture:
                        show_all = not show_all
                    elif sel_row.key and (sel_row.detail or sel_row.cmd):
                        if sel_row.key in expanded:
                            expanded.remove(sel_row.key)
                        else:
                            expanded.add(sel_row.key)
            elif ch in (ord("a"), ord("A")):
                show_all = not show_all
                flash_msg = "HEALTH: showing ALL checks" if show_all else "HEALTH: Exception-First (alerts only)"
                flash_until = time.monotonic() + 2.0
            elif ch in (ord("y"), ord("c")):
                if sel_row and sel_row.cmd:
                    via = _copy_clipboard(sel_row.cmd)
                    flash_msg = f"copied ✓ ({via}): {sel_row.cmd[:60]}"
                else:
                    flash_msg = "selected row has no remediation command"
                flash_until = time.monotonic() + 2.2
            elif ch in (ord("v"), ord("V")):
                with lock:
                    cur_m = str(
                        (shared["doc"] or {}).get("telemetry_mode")
                        or shared["mode_override"]
                        or "workstation"
                    ).lower()
                    nxt_m = "workstation" if cur_m == "server" else "server"
                    shared["mode_override"] = nxt_m
                    shared["force"] = True
                sleeper.wake()
                flash_msg = (
                    "view: SERVER-RAW (all individual sockets)"
                    if nxt_m == "server"
                    else "view: WORKSTATION (app-profiled; locked raw on hardened servers)"
                )
                flash_until = time.monotonic() + 2.5
            elif ch in (ord("r"), ord("R")):
                with lock:
                    shared["force"] = True
                sleeper.wake()
                flash_msg = "refreshing telemetry…"
                flash_until = time.monotonic() + 1.5
            elif ch in (ord("m"), ord("M")):
                with lock:
                    shared["mock"] = not shared["mock"]
                    now_m = shared["mock"]
                sleeper.wake()
                flash_msg = "MOCK alert dataset ON" if now_m else "LIVE telemetry restored"
                flash_until = time.monotonic() + 2.0
            elif ch == ord("?"):
                show_help = not show_help
    finally:
        stop_ev.set()
        sleeper.wake()
        worker.join(timeout=1.0)
        sleeper.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Interactive btop-style live security & traffic console")
    ap.add_argument("--once", "--dump", action="store_true", dest="once",
                    help="Render one formatted frame to stdout and exit")
    ap.add_argument("--json", action="store_true", help="Emit live aggregated JSON and exit")
    ap.add_argument("--plain", action="store_true", help="Disable ANSI color codes in --once output")
    ap.add_argument("--mock", action="store_true", help="Use built-in mock alert dataset")
    ap.add_argument("--all", action="store_true", help="Show all HEALTH checks (disable Exception-First)")
    ap.add_argument("--width", type=int, default=0, help="Override frame width for --once")
    ap.add_argument("--interval", type=float, default=2.0, help="Refresh interval in seconds (default 2.0)")
    ap.add_argument("--mode", choices=["auto", "workstation", "server"], default="auto",
                    help="Override telemetry visibility mode (server=100%% raw sockets, workstation=app-profiled)")
    args = ap.parse_args(argv)
    mode_ovr = None if args.mode == "auto" else args.mode

    if args.json:
        doc = _mock_doc() if args.mock else _fetch_doc(_sectop_state_dir(), force_fresh=True, mode_override=mode_ovr)
        sys.stdout.write(json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
        return 0

    if args.once or not sys.stdout.isatty():
        doc = _mock_doc() if args.mock else _fetch_doc(_sectop_state_dir(), force_fresh=True, mode_override=mode_ovr)
        w = args.width if args.width > 0 else shutil.get_terminal_size((140, 40)).columns
        plain = args.plain or bool(os.environ.get("NO_COLOR")) or not sys.stdout.isatty()
        sys.stdout.write(render_dump(doc, w, plain=plain, show_all=args.all))
        return 0

    return curses.wrapper(_run_curses, args.mock, max(0.5, args.interval), mode_ovr)


if __name__ == "__main__":
    raise SystemExit(main())
