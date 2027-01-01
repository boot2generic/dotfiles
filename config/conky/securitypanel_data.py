#!/usr/bin/env python3
"""
securitypanel_data.py — aggregator for the Plasma security-panel widget.

Role
----
This is the *data layer* for the Plasma widget.  The conky dashboard used
to invoke six independent helper scripts (health.py, netstat.py,
listenports.py, network.py, gpu.py, clipboard-data) on staggered
`${execpi N}` intervals; this module replaces that with a single call that
returns the whole CONTRACT.md "JSON v1" document on stdout.

It is run by the poller (config/plasma/securitypanel/poller.py) as a FRESH
subprocess on every 5 s tick — no long-lived state in this process.  The
only state that survives between ticks lives in cache files under a state
directory (default `$XDG_RUNTIME_DIR/dotfiles/securitypanel/`), which is
exactly how the individual conky helpers already cache-and-diff between
polls.  Because the helpers were refactored to accept a `state_dir`
argument, running them *through this aggregator* puts their cache files in
the panel directory, while the i3/conky CLI entrypoints (no argument) keep
using today's `$XDG_RUNTIME_DIR/conky/…` locations — so i3 behaviour and
its cache layout are untouched.

Cadence (CONTRACT "Poller cadence", mirroring conky `execpi`)
------------------------------------------------------------
tick = 5 s.  Per-section re-collection cadence; the last collected value is
retained between cadence ticks (like conky's persistent exec):
    system every tick · cpu_temp 10 s · network 5 s · connections 6 s ·
    listening 9 s · clipboard 10 s · gpu 5 s · health 30 s
`disk` is not in the cadence list, so it is computed every tick (mount
usage is a cheap statvfs; I/O needs a fresh /proc/diskio sample each tick
anyway to produce a rate).

State directory resolution (argv > env > default)
-------------------------------------------------
argv[1] (non-empty) > $SECURITYPANEL_STATE_DIR >
$XDG_RUNTIME_DIR/dotfiles/securitypanel/ (falling back to
/run/user/<uid>/dotfiles/securitypanel/ when XDG_RUNTIME_DIR is unset).
Passing it explicitly keeps the poller independent of any ambient env.

Output
------
A single JSON document (UTF-8, 2-space indent, one trailing newline) on
stdout, matching CONTRACT.md "JSON contract v1".  All display strings are
pre-formatted here — the QML side does NO number formatting (rates, ages,
sizes arrive ready to print).  This module emits the document; it does not
write the data file (the poller does, atomically).

Helper imports are side-effect-free at import time (verified: no module-
level directory creation or I/O), so `import health` etc. is safe.  health
pulls in `seclog` best-effort, which is the same import the i3 path
already makes.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"

# Same-dir helper imports.  When run as `python3 …/securitypanel_data.py`
# the script's directory is already sys.path[0]; the guard below also
# covers the case where this module is imported from another location
# (e.g. a test harness in a different cwd).
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
import health            # noqa: E402
import netstat           # noqa: E402
import listenports       # noqa: E402
import network           # noqa: E402
import gpu               # noqa: E402
import clipboard_data    # noqa: E402
import capture_data      # noqa: E402
import inbound_data      # noqa: E402
import allowlists_data   # noqa: E402
try:
    import proc_forensics as _pf  # noqa: E402
except Exception:
    _pf = None  # type: ignore


# ── cadence (seconds) ──────────────────────────────────────────────────
CADENCE = {
    "cpu_temp": 10,
    "displays": 15,
    "capture": 2,
    "inbound": 4,
    "allowlists": 4,
    "network": 2,
    "connections": 2,
    "listening": 4,
    "clipboard": 10,
    "gpu": 4,
    "health": 20,
}

_SPARK_CHARS = "▁▂▃▄▅▆▇█"


def _spark(vals: list[float], floor_max: float = 1.0) -> str:
    if not vals:
        return ""
    tail = [max(0.0, float(v)) for v in vals[-8:]]
    hi = max(max(tail), floor_max)
    n_idx = len(_SPARK_CHARS) - 1
    return "".join(_SPARK_CHARS[min(n_idx, int(round((v / hi) * n_idx)))] for v in tail)


def _update_sparklines(panel_dir: str, system: dict, gpu_val: dict | None,
                       disk: dict, net_val: list[dict]) -> None:
    sf = os.path.join(panel_dir, "sparklines.json")
    hist: dict[str, list[float]] = {}
    try:
        with open(sf, encoding="utf-8") as f:
            raw = json.load(f)
            if isinstance(raw, dict):
                hist = raw
    except (OSError, ValueError):
        hist = {}

    def _push(key: str, val: float) -> list[float]:
        arr = [float(x) for x in (hist.get(key) or []) if isinstance(x, (int, float))]
        arr.append(max(0.0, float(val)))
        arr = arr[-12:]
        hist[key] = arr
        return arr

    load_arr = system.get("load") or []
    if load_arr:
        system["load_spark"] = _spark(_push("load", float(load_arr[0])), floor_max=2.0)
    else:
        system["load_spark"] = ""

    io_d = disk.get("io") or {}
    io_tot = float(io_d.get("read_bps", 0.0) or 0.0) + float(io_d.get("write_bps", 0.0) or 0.0)
    io_d["spark"] = _spark(_push("disk_io", io_tot), floor_max=65536.0)

    if isinstance(gpu_val, dict):
        p_w = gpu_val.get("power_w")
        u_p = gpu_val.get("util_pct")
        if isinstance(p_w, (int, float)):
            p_lim = float(gpu_val.get("power_limit_w") or 200.0)
            gpu_val["power_spark"] = _spark(_push("gpu_pwr", float(p_w)), floor_max=p_lim)
        elif isinstance(u_p, (int, float)):
            gpu_val["power_spark"] = _spark(_push("gpu_util", float(u_p)), floor_max=100.0)
        else:
            gpu_val["power_spark"] = ""

    for n in net_val:
        iface = str(n.get("iface", ""))
        if not iface:
            continue
        n["tx_spark"] = _spark(_push(f"net_tx:{iface}", float(n.get("tx_rate", 0.0) or 0.0)), floor_max=16384.0)
        n["rx_spark"] = _spark(_push(f"net_rx:{iface}", float(n.get("rx_rate", 0.0) or 0.0)), floor_max=16384.0)

    try:
        _atomic_write(sf, json.dumps(hist))
    except OSError:
        pass


def _send_desktop_notify(title: str, body: str) -> None:
    import html as _html
    if not os.path.exists("/usr/bin/notify-send"):
        return
    if not (os.environ.get("DBUS_SESSION_BUS_ADDRESS")
            or os.path.exists(f"/run/user/{os.getuid()}/bus")):
        return
    try:
        subprocess.Popen(
            ["/usr/bin/notify-send", "-u", "normal", "-a", "Security Panel",
             "-t", "8000",
             "-h", "string:x-canonical-private-synchronous:dotfiles-secpanel",
             _html.escape(str(title)[:80], quote=False),
             _html.escape(str(body)[:220], quote=False)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except Exception:
        pass


def _strip_port(raddr: str) -> str:
    s = (raddr or "").strip()
    if s.startswith("[") and "]:" in s:
        return s.split("]:", 1)[0] + "]"
    if s.count(":") == 1:
        return s.rsplit(":", 1)[0]
    return s


def _update_events_and_notify(panel_dir: str, doc: dict, now: float) -> list[dict]:
    """Maintain 90-second in-widget transient alert latch with per-process dedup.

    Desktop popup notifications (`notify-send`) are disabled by default so the
    Security Panel only updates inside the widget itself without popping up
    over real desktop notifications (messages, downloads, music, etc.).
    Set DOTFILES_ENABLE_OSD_NOTIFY=1 explicitly to re-enable OSD toasts."""
    af = os.path.join(panel_dir, "alert_state.json")
    st: dict = {"active": {}, "recent": [], "notify_ts": {}, "recent_ts": {}, "last_osd_ts": 0.0}
    try:
        with open(af, encoding="utf-8") as f:
            loaded = json.load(f)
            if isinstance(loaded, dict):
                st = loaded
    except (OSError, ValueError):
        pass

    prev_active: dict = st.get("active") if isinstance(st.get("active"), dict) else {}
    recent: list[dict] = st.get("recent") if isinstance(st.get("recent"), list) else []
    notify_ts: dict = st.get("notify_ts") if isinstance(st.get("notify_ts"), dict) else {}
    recent_ts: dict = st.get("recent_ts") if isinstance(st.get("recent_ts"), dict) else {}
    last_osd_ts: float = float(st.get("last_osd_ts", 0.0) or 0.0)

    is_hardened = (
        os.environ.get("DOTFILES_ASSUME_HARDENED") == "1"
        or os.path.exists("/etc/dotfiles-hardened")
    )

    cur_active: dict[str, tuple[str, str, bool]] = {}

    for r in doc.get("health") or []:
        sev = r.get("sev", "ok")
        k = str(r.get("key", ""))
        if sev == "bad" or (sev == "warn" and k in ("usb_guard", "pivot_and_exec", "pkg_integrity")):
            cur_active[f"health:{k}"] = (
                sev, f"{r.get('label', k)}: {r.get('text', '')}",
                (sev == "bad") and is_hardened,
            )

    cap = doc.get("capture") or {}
    for a in cap.get("active") or []:
        kind = str(a.get("kind", ""))
        app = str(a.get("app", "?"))
        pid = a.get("pid", 0)
        state = str(a.get("state", "LIVE"))
        badge = str(a.get("badge") or kind.upper())
        sev = "bad" if kind in ("screen", "cam") else "warn"
        osd = kind in ("screen", "cam", "mic", "bt-hfp")
        cur_active[f"cap:{kind}:{app}:{pid}"] = (
            sev, f"CAPTURE {badge} ({state}): {app}[{pid}]", osd,
        )
    for r in cap.get("recent") or []:
        if r.get("active"):
            continue  # already latched above via cap.get("active")
        rkind = str(r.get("kind", ""))
        rts = float(r.get("ts", 0) or 0)
        if rkind in ("screen", "cam", "mic", "bt-hfp") and (now - rts) <= 15.0:
            rid = str(r.get("id") or f"{rkind}:{r.get('app')}:{int(rts)}")
            rsev = "bad" if rkind in ("screen", "cam") else "warn"
            cur_active[f"caprec:{rid}"] = (
                rsev, f"CAPTURE {r.get('text', rkind)}", True,
            )

    inb = doc.get("inbound") or {}
    for s in inb.get("sources") or []:
        if s.get("sev") == "bad" or s.get("is_lan"):
            lan = "[LAN!] " if s.get("is_lan") else ""
            cur_active[f"inb:{s.get('kind')}:{s.get('ip')}"] = (
                s.get("sev", "warn"),
                f"INBOUND {lan}{s.get('kind')}: {s.get('ip')} ({s.get('hits')}×)",
                (s.get("sev") == "bad") and is_hardened,
            )

    al = doc.get("allowlists") or {}
    if al.get("sev") == "bad":
        for h in (al.get("history") or [])[:3]:
            if h.get("sev") == "bad":
                cur_active[f"allowlist:{h.get('seq')}:{h.get('action')}"] = (
                    "bad",
                    f"ALLOWLIST {h.get('summary', 'tamper')}",
                    True,
                )

    conn_groups: dict[str, dict] = {}
    for c in (doc.get("connections") or {}).get("rows") or []:
        proc = str(c.get("proc", ""))
        is_ti = "[TI:" in proc or "[BLOCKED:eBPF!]" in proc
        is_high_conn = (
            "[PIVOT!]" in proc or "[SWEEP!]" in proc
            or "[HIJACK!]" in proc or "[UNVERIFIED!]" in proc
            or "[FAKE!]" in proc or "[SPOOF" in proc or "[MEMFD!]" in proc
        )
        if is_high_conn or is_ti or c.get("marker") == "⏱":
            sev_c = str(c.get("sev", "bad"))
            tier1_ti = is_ti and sev_c == "bad"
            grp = conn_groups.get(proc)
            if grp is None:
                conn_groups[proc] = {
                    "sev": sev_c,
                    "first_raddr": str(c.get("raddr", "?")),
                    "count": 1,
                    "osd": tier1_ti or (is_high_conn and is_hardened),
                }
            else:
                grp["count"] += 1
                if sev_c == "bad":
                    grp["sev"] = "bad"
                if tier1_ti or (is_high_conn and is_hardened):
                    grp["osd"] = True

    for proc, grp in conn_groups.items():
        extra_n = f" (+{grp['count'] - 1} more)" if grp["count"] > 1 else ""
        cur_active[f"conn:{proc}"] = (
            grp["sev"],
            f"CONN {proc} → {grp['first_raddr']}{extra_n}",
            grp["osd"],
        )

    for lr in (doc.get("listening") or {}).get("rows") or []:
        if lr.get("sev") == "bad":
            l_proto = str(lr.get("proto", "")).upper()
            try:
                l_port = int(lr.get("port", 0) or 0)
            except (TypeError, ValueError):
                l_port = 0
            if l_proto == "UDP" and 32768 <= l_port <= 60999:
                l_key = f"listen:udp-ephem:{lr.get('proc')}:{lr.get('exe')}"
            else:
                l_key = f"listen:{lr.get('port')}:{lr.get('proc')}"
            cur_active[l_key] = (
                "bad",
                f"ROGUE LISTENER :{lr.get('port')} {lr.get('proc')} ({lr.get('exe')})",
                is_hardened,
            )

    allow_notify = (
        os.environ.get("DOTFILES_ENABLE_OSD_NOTIFY") == "1"
        and os.environ.get("DOTFILES_NO_NOTIFY") != "1"
        and os.environ.get("SECURITYPANEL_ONCE") != "1"
    )
    t_str = time.strftime("%H:%M:%S", time.localtime(now))
    osd_msgs: list[tuple[str, str]] = []
    for k, (sev, msg, should_osd) in cur_active.items():
        if k not in prev_active:
            if (now - float(recent_ts.get(k, 0))) >= 120.0:
                recent = [e for e in recent if not (isinstance(e, dict) and e.get("key") == k)]
                recent.insert(0, {"key": k, "ts": now, "time": t_str, "sev": sev, "text": msg[:200]})
                recent_ts[k] = now
            if allow_notify and should_osd and (now - float(notify_ts.get(k, 0))) >= 300.0:
                osd_msgs.append((k, msg))

    if allow_notify and osd_msgs and (now - last_osd_ts) >= 60.0:
        summary_msg = osd_msgs[0][1]
        if len(osd_msgs) > 1:
            summary_msg = f"{summary_msg} (+{len(osd_msgs) - 1} more in Security Panel)"
        _send_desktop_notify("Security Panel Alert", summary_msg)
        for k, _ in osd_msgs:
            notify_ts[k] = now
        last_osd_ts = now

    recent = [e for e in recent if isinstance(e, dict) and (now - float(e.get("ts", 0))) <= 90.0][:5]
    notify_ts = {k: ts for k, ts in notify_ts.items() if (now - float(ts)) < 3600.0}
    recent_ts = {k: ts for k, ts in recent_ts.items() if (now - float(ts)) < 3600.0}

    try:
        _atomic_write(af, json.dumps({
            "active": {k: v[0] for k, v in cur_active.items()},
            "recent": recent,
            "notify_ts": notify_ts,
            "recent_ts": recent_ts,
            "last_osd_ts": last_osd_ts,
        }))
    except OSError:
        pass
    return recent


def _state_dir(argv: list[str]) -> str:
    """Resolve the panel state directory: argv[1] > env > default.

    The default is the CONTRACT location
    `$XDG_RUNTIME_DIR/dotfiles/securitypanel/` (a subdirectory of the
    `$XDG_RUNTIME_DIR/dotfiles/` dir that also holds the JSON data file).
    """
    if len(argv) > 1 and argv[1]:
        return argv[1]
    env = os.environ.get("SECURITYPANEL_STATE_DIR", "").strip()
    if env:
        return env
    xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if not xdg:
        xdg = f"/run/user/{os.getuid()}"
    return os.path.join(xdg, "dotfiles", "securitypanel")


# ── small I/O + formatting helpers ─────────────────────────────────────
def _atomic_write(path: str, text: str, mode: int = 0o600) -> None:
    """Write `text` to `path` atomically (tmp + os.replace), mode 0600.

    The parent directory is created (0700) if needed — the panel dir is
    created on first tick.  Mirrors the helpers' own cache-write style.
    """
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _strip(obj):
    """Drop renderer-internal `_`-prefixed fields (recursively).

    The helpers' collect() keep a few underscore fields (gpu `_raws`,
    health `_status`/`_cont`, netstat `_header`/`_row_lines`/…) that
    render_conky() needs but that do not belong in the contract JSON.
    """
    if isinstance(obj, dict):
        return {k: _strip(v) for k, v in obj.items() if not k.startswith("_")}
    if isinstance(obj, list):
        return [_strip(x) for x in obj]
    return obj


def _compact_si(nbytes: float) -> str:
    """Human size in compact SI (K/M/G/T, 1000-based) — matches the
    CONTRACT disk examples ("42G", "100G").  One decimal only when
    needed, so 476000000000 -> "476G" (not "476.0G")."""
    n = float(nbytes)
    unit = "B"
    for u in ("K", "M", "G", "T", "P"):
        if n >= 1000.0:
            n /= 1000.0
            unit = u
        else:
            break
    if unit == "B":
        return f"{int(n)}B"
    if abs(n - round(n)) < 1e-9:
        return f"{int(round(n))}{unit}"
    return f"{n:.1f}{unit}"


def _human_uptime(seconds: float) -> str:
    """Human uptime, e.g. "2 days, 3 hours" (CONTRACT example shape).
    Coarsest-first, comma-joined; always shows at least minutes."""
    s = int(seconds)
    days, rem = divmod(s, 86400)
    hours, rem = divmod(rem, 3600)
    mins = rem // 60
    parts = []
    if days:
        parts.append(f"{days} day" if days == 1 else f"{days} days")
    if hours:
        parts.append(f"{hours} hour" if hours == 1 else f"{hours} hours")
    if mins or not parts:
        parts.append(f"{mins} min")
    return ", ".join(parts)


# ── system block ───────────────────────────────────────────────────────
def _system_base() -> dict:
    """host / os / kernel / uptime / load — cheap, recomputed every tick.

    `os` is the canonical /etc/os-release PRETTY_NAME (falls back to NAME,
    then "unknown").  The CONTRACT example "Debian 13 trixie" is a
    shorthand; PRETTY_NAME is the robust equivalent ("Debian GNU/Linux 13
    (trixie)") and works across distros.  `kernel` is uname -r, kept
    separate from `os` per the schema.
    """
    try:
        host = os.uname().nodename
    except AttributeError:
        host = os.getenv("HOSTNAME", "unknown")
    kernel = os.uname().release

    pretty = name = ""
    try:
        with open("/etc/os-release") as f:
            for ln in f:
                if ln.startswith("PRETTY_NAME="):
                    pretty = ln.split("=", 1)[1].strip().strip('"').strip()
                elif ln.startswith("NAME="):
                    name = ln.split("=", 1)[1].strip().strip('"').strip()
    except OSError:
        pass

    try:
        up = float(open("/proc/uptime").read().split()[0])
    except (OSError, ValueError, IndexError):
        up = 0.0

    try:
        load = [round(x, 2) for x in os.getloadavg()]
    except OSError:
        load = []

    return {"host": host, "os": pretty or name or "unknown",
            "kernel": kernel, "uptime": _human_uptime(up), "load": load}


def _cpu_temp() -> float | None:
    """CPU temperature, conky-style, gated on thermal_zone0/temp.

    Mirrors conky.conf line 151 exactly: `sensors | grep -E 'Tctl|Tdie|
    Package id 0|Core 0' | head -1 | grep -oP '[+-][0-9]+\\.[0-9]+°C'
    | head -1`.  Returns None when the thermal zone is absent (this VM has
    no /sys/class/thermal/thermal_zone0) or sensors yields no match —
    which is what the `${if_existing …}${endif}` block renders as empty.
    """
    if not os.path.exists("/sys/class/thermal/thermal_zone0/temp"):
        return None
    try:
        out = subprocess.run(["sensors"], capture_output=True,
                             text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    pat = re.compile(r"Tctl|Tdie|Package id 0|Core 0")
    for line in out.splitlines():
        if pat.search(line):
            m = re.search(r"([+-]\d+\.\d+)\s*°C", line)
            if m:
                return float(m.group(1))
    return None


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _short_res(w: int, h: int) -> str:
    if (w, h) == (3840, 2160):
        return "4K"
    if (w, h) == (2560, 1440):
        return "1440p"
    if (w, h) == (1920, 1080):
        return "1080p"
    return f"{w}x{h}"


def _read_kscreen_baseline() -> dict:
    bp = os.path.expanduser("~/.config/dotfiles/kscreen-baseline.json")
    if not os.path.isfile(bp):
        return {}
    try:
        with open(bp, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    mid_file = "/etc/machine-id"
    try:
        cur_mid = open(mid_file, encoding="utf-8").read().strip()
    except OSError:
        cur_mid = ""
    base_mid = str(data.get("machine_id", "")).strip()
    if base_mid and cur_mid and base_mid != cur_mid:
        return {}
    return data if isinstance(data, dict) else {}


def _displays(kscreen_json: str | None = None,
              baseline: dict | None = None) -> dict | None:
    """Live connected display modes & refresh rates (kscreen-doctor primary,
    DRM sysfs fallback), flagging refresh-rate drops vs kscreen-baseline.json."""
    outs: list[dict] = []
    raw_ks = kscreen_json
    if raw_ks is None:
        xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip() or f"/run/user/{os.getuid()}"
        has_gui = bool(
            os.environ.get("WAYLAND_DISPLAY")
            or os.environ.get("DISPLAY")
            or os.path.exists(os.path.join(xdg, "wayland-0"))
        )
        if has_gui:
            try:
                raw_ks = subprocess.check_output(
                    ["kscreen-doctor", "-j"],
                    stderr=subprocess.DEVNULL, text=True, timeout=2,
                )
            except (OSError, subprocess.SubprocessError):
                raw_ks = None

    if raw_ks:
        try:
            kd = json.loads(_ANSI_RE.sub("", raw_ks))
            for o in kd.get("outputs", []):
                if not (o.get("connected") and o.get("enabled", True)):
                    continue
                name = str(o.get("name", "?"))
                cur_id = str(o.get("currentModeId", ""))
                w = h = hz = None
                for m in o.get("modes", []):
                    if str(m.get("id", "")) == cur_id:
                        sz = m.get("size") or {}
                        w = int(sz.get("width", 0) or 0)
                        h = int(sz.get("height", 0) or 0)
                        rr = m.get("refreshRate")
                        if rr is not None:
                            hz = int(round(float(rr)))
                        break
                outs.append({"name": name, "w": w, "h": h, "hz": hz})
        except (ValueError, TypeError, KeyError):
            outs = []

    if not outs:
        drm = "/sys/class/drm"
        if os.path.isdir(drm):
            for entry in sorted(os.listdir(drm)):
                if "-" not in entry:
                    continue
                st_p = os.path.join(drm, entry, "status")
                try:
                    if open(st_p, encoding="utf-8").read().strip() != "connected":
                        continue
                except OSError:
                    continue
                name = re.sub(r"^card\d+-", "", entry)
                w = h = None
                modes_p = os.path.join(drm, entry, "modes")
                try:
                    first_mode = open(modes_p, encoding="utf-8").readline().strip()
                    m = re.match(r"^(\d+)x(\d+)", first_mode)
                    if m:
                        w, h = int(m.group(1)), int(m.group(2))
                except OSError:
                    pass
                outs.append({"name": name, "w": w, "h": h, "hz": None})

    if not outs:
        return None

    base = baseline if baseline is not None else _read_kscreen_baseline()
    base_map: dict[str, int] = {}
    base_outs = base.get("outputs", {}) if isinstance(base, dict) else {}
    if isinstance(base_outs, dict):
        for k, v in base_outs.items():
            if isinstance(v, dict) and v.get("refresh"):
                try:
                    base_map[k] = int(round(float(v["refresh"])))
                except (TypeError, ValueError):
                    pass
    elif isinstance(base_outs, list):
        for v in base_outs:
            if isinstance(v, dict) and v.get("name") and v.get("refresh"):
                try:
                    base_map[str(v["name"])] = int(round(float(v["refresh"])))
                except (TypeError, ValueError):
                    pass

    sev = "ok"
    parts: list[str] = []
    for o in outs:
        res = _short_res(o["w"], o["h"]) if (o["w"] and o["h"]) else "?"
        exp_hz = base_map.get(o["name"])
        if o["hz"] is not None:
            if exp_hz and o["hz"] < exp_hz - 5:
                sev = "warn"
                parts.append(f"{o['name']} {res}@{o['hz']}!(<{exp_hz})")
            else:
                parts.append(f"{o['name']} {res}@{o['hz']}")
        else:
            parts.append(f"{o['name']} {res}")

    if base_map and len(outs) < len(base_map):
        sev = "warn"
        parts.append(f"({len(outs)}/{len(base_map)} out)")

    return {"count": len(outs), "sev": sev, "text": " · ".join(parts)}


# ── disk block ─────────────────────────────────────────────────────────
def _is_mounted(mp: str) -> bool:
    try:
        return os.path.ismount(mp)
    except OSError:
        return False


def _disk_mounts() -> list[dict]:
    """Mount usage for "/" (always) and "/home" (if a real mount point),
    mirroring conky.conf lines 166/168.  Math matches conky fs.cc:
    size=f_blocks*f_bsize, free=f_bfree*f_bsize, used=size-free,
    pct=(size-free)/size*100 (integer)."""
    mounts = []
    for mp in ("/", "/home"):
        if mp != "/" and not _is_mounted(mp):
            continue
        try:
            st = os.statvfs(mp)
        except OSError:
            continue
        size = st.f_blocks * st.f_bsize
        free = st.f_bfree * st.f_bsize
        used = size - free
        pct = int(used / size * 100) if size else 0
        mounts.append({"mount": mp, "used": _compact_si(used),
                       "size": _compact_si(size), "pct": pct})
    return mounts


def _diskio_totals() -> tuple[int, int]:
    """(read_bytes, write_bytes) summed over WHOLE-DISK devices only.

    Mirrors conky update_diskio(): it reads /proc/diskstats (falling back
    to /proc/diskio, whose layout differs — major:minor in one column).
    A device is kept only if it is a whole disk, i.e. /sys/block/<name>
    exists (conky's is_disk()) AND it is not a loop/ram/zram/dm-* pseudo
    device.  A partition (vda1) has no top-level /sys/block entry, so it
    is excluded — which is what stops double-counting (a partition's
    sectors are a subset of its parent disk's).

    /proc/diskstats columns (0-indexed after split): p[0]=major p[1]=minor
    p[2]=name p[5]=sectors read p[9]=sectors written.  sectors -> bytes
    ×512 (conky's "sectors/2 then ×1024" == ×512).
    """
    path = "/proc/diskstats" if os.path.exists("/proc/diskstats") \
        else "/proc/diskio"
    if not os.path.exists(path):
        return 0, 0
    try:
        with open(path) as f:
            raw = f.read()
    except OSError:
        return 0, 0
    diskio = path.endswith("diskio")   # combined "MAJ:MIN" as column 0
    read = write = 0
    for line in raw.splitlines():
        p = line.split()
        if diskio:
            if len(p) < 10:
                continue
            name, sr, sw = p[1], p[4], p[8]
        else:
            if len(p) < 11:
                continue
            name, sr, sw = p[2], p[5], p[9]
        if re.match(r"^(loop|ram|zram|dm-)", name):
            continue
        if not os.path.exists(os.path.join("/sys/block", name)):
            continue
        try:
            read += int(sr)
            write += int(sw)
        except ValueError:
            continue
    return read * 512, write * 512


def _disk_io(panel_dir: str) -> dict:
    """I/O rates (bytes/s) over the interval since the last tick, via a
    /proc/diskstats whole-disk counter cache (panel_dir/diskio.json).  Also
    emits pre-formatted `*_human` variants since the QML side formats
    nothing.  First tick has no baseline -> 0.0 rates (the poller's first
    document after boot)."""
    cur_r, cur_w = _diskio_totals()
    now = time.time()
    pf = os.path.join(panel_dir, "diskio.json")
    prev = {}
    try:
        with open(pf) as f:
            prev = json.load(f)
    except (OSError, ValueError):
        pass
    dt = now - float(prev.get("t", 0))
    read_bps = write_bps = 0.0
    if dt > 0:
        read_bps = max(0.0, (cur_r - float(prev.get("read", 0))) / dt)
        write_bps = max(0.0, (cur_w - float(prev.get("write", 0))) / dt)
    _atomic_write(pf, json.dumps({"t": now, "read": cur_r, "write": cur_w}))
    return {"read_bps": read_bps, "write_bps": write_bps,
            "read_human": _compact_si(read_bps) + "/s",
            "write_human": _compact_si(write_bps) + "/s"}


# ── per-section cadence collection ─────────────────────────────────────
def _read_cache(panel_dir: str) -> dict:
    try:
        with open(os.path.join(panel_dir, "aggregator.json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _collect_section(cache: dict, sec: str, now: float, fn,
                     force: bool = False) -> object:
    """Return `sec`'s value, re-collecting when cadence elapsed or forced
    by an event-driven wakeup from poller.py."""
    last = cache.get(sec, {}).get("value")
    last_ts = float(cache.get(sec, {}).get("ts", 0))
    if not force and (now - last_ts < CADENCE[sec]):
        return last
    try:
        val = fn()
    except Exception:
        val = last
    cache[sec] = {"ts": now, "value": val}
    return val


# ── document assembly ──────────────────────────────────────────────────
def build_doc(panel_dir: str) -> dict:
    now = time.time()
    cache = _read_cache(panel_dir)

    # Every tick (cheap / needs a fresh sample).
    system = _system_base()
    disk = {"mounts": _disk_mounts(), "io": _disk_io(panel_dir)}

    force_fast = os.environ.get("SECURITYPANEL_FORCE_FAST") == "1"
    fast_boot = os.environ.get("SECURITYPANEL_FAST_BOOT") == "1"
    once_mode = os.environ.get("SECURITYPANEL_ONCE") == "1"

    # Cadence-gated sections (event wakeups bypass cadence on fast real-time sections only;
    # heavy 39-check health.collect() stays on its 20s cadence so PipeWire/inotify bursts
    # never trap the poller in back-to-back 15s health runs).
    cpu_temp = _collect_section(cache, "cpu_temp", now, _cpu_temp)
    disp_val = _collect_section(cache, "displays", now, _displays, force=force_fast)
    cap_val = _collect_section(
        cache, "capture", now, lambda: capture_data.collect(panel_dir), force=force_fast)
    inbound_val = _collect_section(
        cache, "inbound", now, lambda: inbound_data.collect(panel_dir), force=force_fast)
    allowlists_val = _collect_section(
        cache, "allowlists", now, lambda: allowlists_data.collect(panel_dir), force=force_fast)
    gpu_val = _collect_section(cache, "gpu", now, gpu.collect)
    net_val = _collect_section(
        cache, "network", now, lambda: network.collect(panel_dir))
    conn_val = _collect_section(
        cache, "connections", now, lambda: netstat.collect(panel_dir), force=force_fast)
    listen_val = _collect_section(
        cache, "listening", now, lambda: listenports.collect(panel_dir), force=force_fast)
    clip_val = _collect_section(
        cache, "clipboard", now, clipboard_data.collect)
    if fast_boot and "health" not in cache:
        health_val = []
    else:
        health_val = _collect_section(
            cache, "health", now, lambda: health.collect(panel_dir), force=once_mode)

    _atomic_write(os.path.join(panel_dir, "aggregator.json"),
                  json.dumps(cache))

    # Defaults for sections that error out with no prior value.
    if net_val is None:
        net_val = []
    if conn_val is None:
        conn_val = {"summary": {"total": 0, "public": 0, "long": 0,
                                "new": 0, "beacon": 0, "bypass": 0,
                                "new_subnet": 0, "pivot": 0, "threat": 0},
                    "rows": [], "collapsed": [], "recent_closed": [], "truncated": 0}
    if listen_val is None:
        listen_val = []
    if clip_val is None:
        clip_val = {"sev": "dim", "text": "unknown"}
    if cap_val is None:
        cap_val = {"sev": "dim", "text": "  ● idle  mic · cam · screen clear",
                   "active": [], "bt_headsets": [], "recent": []}
    if inbound_val is None:
        inbound_val = {"sev": "ok", "summary_text": "  ● 0 probes (15m)  ·  ARP clean",
                       "blocked_15m": 0, "ssh_fails_15m": 0, "arp_status": "clean",
                       "ufw_active": False, "sources": []}
    if allowlists_val is None:
        allowlists_val = {"sev": "dim", "summary_text": "  ● allowlists unavailable",
                          "ledger_status": "uninitialized", "ledger_seq": 0,
                          "unacked_alerts": 0, "lan": [], "usb": [], "history": []}
    if health_val is None:
        health_val = []

    health_rows = []
    for r in health_val:
        cont = r.get("_cont") or []
        health_rows.append({
            "key": r["key"], "label": r["label"], "sev": r["sev"],
            "text": r["text"],
            "detail": "\n".join(cont) if cont else None,
            "cmd": r.get("cmd"),
        })

    system["cpu_temp_c"] = cpu_temp
    system["displays"] = _strip(disp_val) if disp_val is not None else None

    net_clean = _strip(net_val)
    gpu_clean = _strip(gpu_val) if gpu_val is not None else None
    _update_sparklines(panel_dir, system, gpu_clean, disk, net_clean)

    conn = _strip(conn_val)
    conn.pop("empty", None)
    conn["rows"] = [{
        "marker": r["marker"], "proto": r["proto"], "dir": r["dir"],
        "lport": int(r["lport"]) if str(r["lport"]).isdigit() else r["lport"],
        "raddr": r["raddr"], "full_remote": r.get("full_remote", r["raddr"]),
        "up_human": r["up_human"],
        "down_human": r["down_human"], "age_s": r["age_s"],
        "age_str": r["age_str"], "proc": r["proc"], "sev": r["sev"],
        "detail": r.get("detail"), "cmd": r.get("cmd"),
    } for r in conn.get("rows", [])]
    conn["recent_closed"] = conn.get("recent_closed") or []

    telemetry_mode = _pf.get_telemetry_mode() if _pf else "workstation"
    doc = {
        "version": 1,
        "ts": time.time(),
        "telemetry_mode": telemetry_mode,
        "system": system,
        "health": health_rows,
        "clipboard": _strip(clip_val),
        "capture": _strip(cap_val),
        "allowlists": _strip(allowlists_val),
        "inbound": _strip(inbound_val),
        "gpu": gpu_clean,
        "disk": disk,
        "network": net_clean,
        "listening": {"count": len(listen_val), "rows": _strip(listen_val)},
        "connections": conn,
    }
    doc["recent_events"] = _update_events_and_notify(panel_dir, doc, now)
    return doc


def _render_conky_recent(argv: list[str]) -> int:
    """Print Conky markup for any transient 90s alerts (empty stdout when quiet)."""
    now = time.time()
    xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip() or f"/run/user/{os.getuid()}"
    candidates = [
        os.path.join(_state_dir(argv), "alert_state.json"),
        os.path.join(xdg, "dotfiles", "securitypanel", "alert_state.json"),
        os.path.join(xdg, "dotfiles-sectop", "alert_state.json"),
    ]
    recent: list[dict] = []
    for path in candidates:
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            items = data.get("recent") if isinstance(data, dict) else None
            if isinstance(items, list):
                fresh = [e for e in items if isinstance(e, dict) and (now - float(e.get("ts", 0))) <= 90.0]
                if fresh:
                    recent = fresh[:4]
                    break
        except (OSError, ValueError):
            continue
    if not recent:
        return 0
    lines = [
        "${color5}  ⚡ RECENT ALERTS (90s)${color}",
        "${color4}──────────────────────────────${color}",
    ]
    for ev in recent:
        col = "${color5}" if ev.get("sev") == "bad" else "${color3}"
        ago = max(0, int(now - float(ev.get("ts", now))))
        raw_t = str(ev.get("text", ""))[:52].replace("\r", " ").replace("\n", " ").replace("\x00", "")
        safe_t = "".join(c if c.isprintable() else "?" for c in raw_t).replace("$", "$$").replace("#", "\\#")
        lines.append(f"{col}  ! {safe_t} ({ago}s)${{color}}")
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def main(argv: list[str]) -> int:
    if "--conky-recent" in argv[1:]:
        return _render_conky_recent([argv[0]])
    panel_dir = _state_dir(argv)
    doc = build_doc(panel_dir)
    sys.stdout.write(json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
