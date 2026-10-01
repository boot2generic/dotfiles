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


# ── cadence (seconds) ──────────────────────────────────────────────────
CADENCE = {
    "cpu_temp": 10,
    "network": 5,
    "connections": 6,
    "listening": 9,
    "clipboard": 10,
    "gpu": 5,
    "health": 30,
}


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


def _collect_section(cache: dict, sec: str, now: float, fn) -> object:
    """Return `sec`'s value, re-collecting only when its cadence has
    elapsed (else keep the last value — conky `execpi` semantics).  On a
    collection error the last value is kept rather than failing the whole
    document; the poller additionally keeps the last good file as a
    backstop if the aggregator process itself dies."""
    last = cache.get(sec, {}).get("value")
    last_ts = float(cache.get(sec, {}).get("ts", 0))
    if now - last_ts < CADENCE[sec]:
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

    # Cadence-gated sections (state files all live under panel_dir so the
    # i3 CLI's $XDG_RUNTIME_DIR/conky caches are never touched).
    cpu_temp = _collect_section(cache, "cpu_temp", now, _cpu_temp)
    gpu_val = _collect_section(cache, "gpu", now, gpu.collect)
    net_val = _collect_section(
        cache, "network", now, lambda: network.collect(panel_dir))
    conn_val = _collect_section(
        cache, "connections", now, lambda: netstat.collect(panel_dir))
    listen_val = _collect_section(
        cache, "listening", now, lambda: listenports.collect(panel_dir))
    clip_val = _collect_section(
        cache, "clipboard", now, clipboard_data.collect)
    health_val = _collect_section(
        cache, "health", now, lambda: health.collect(panel_dir))

    _atomic_write(os.path.join(panel_dir, "aggregator.json"),
                  json.dumps(cache))

    # Defaults for sections that error out with no prior value.
    if net_val is None:
        net_val = []
    if conn_val is None:
        conn_val = {"summary": {"total": 0, "public": 0, "long": 0,
                                "new": 0, "beacon": 0},
                    "rows": [], "collapsed": [], "truncated": 0}
    if listen_val is None:
        listen_val = []
    if clip_val is None:
        clip_val = {"sev": "dim", "text": "unknown"}
    if health_val is None:
        health_val = []

    # health: expose the contract {key,label,sev,text,detail}.  `detail`
    # carries continuation lines (suspicious-exe paths, anomaly pairs, …)
    # that conky prints as indented sub-lines — joined here so QML can
    # render them without any extra formatting.
    health_rows = []
    for r in health_val:
        cont = r.get("_cont") or []
        health_rows.append({
            "key": r["key"], "label": r["label"], "sev": r["sev"],
            "text": r["text"], "detail": "\n".join(cont) if cont else None,
        })

    system["cpu_temp_c"] = cpu_temp

    # connections: project to the exact CONTRACT fields.  `_strip` already
    # drops the renderer-internal _header/_row_lines/_collapsed_lines; the
    # `empty` control flag and the raw up_rate/down_rate are dropped too —
    # QML prints the *_human strings (no number formatting) and the schema
    # lists lport as a number, so it is coerced when digit-only.
    conn = _strip(conn_val)
    conn.pop("empty", None)
    conn["rows"] = [{
        "marker": r["marker"], "proto": r["proto"], "dir": r["dir"],
        "lport": int(r["lport"]) if str(r["lport"]).isdigit() else r["lport"],
        "raddr": r["raddr"], "up_human": r["up_human"],
        "down_human": r["down_human"], "age_s": r["age_s"],
        "age_str": r["age_str"], "proc": r["proc"], "sev": r["sev"],
    } for r in conn.get("rows", [])]

    return {
        "version": 1,
        "ts": now,
        "system": system,
        "health": health_rows,
        "clipboard": _strip(clip_val),
        "gpu": _strip(gpu_val) if gpu_val is not None else None,
        "disk": disk,
        "network": _strip(net_val),
        "listening": {"count": len(listen_val), "rows": _strip(listen_val)},
        "connections": conn,
    }


def main(argv: list[str]) -> int:
    panel_dir = _state_dir(argv)
    doc = build_doc(panel_dir)
    sys.stdout.write(json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
