#!/usr/bin/env python3
"""
Conky GPU section — nvidia-smi formatter.

Replaces the inline `${execpi 5 nvidia-smi … | awk '{printf "${color4}…"}'}`
block that used to live in conky.conf.  That inline pipeline had a real
bug: conky's execpi pre-parses `${…}` substitutions in the command
BEFORE handing to /bin/sh, which combined with awk's `$1`/`$2`
positional vars produced ~one "sh: Syntax error: Unterminated quoted
string" per render cycle — visible in conky's stderr but not on the
panel.  Worse, `${if_existing /proc/driver/nvidia/version}` only gates
DISPLAY of the resulting text, it does NOT prevent the execpi from
spawning the shell, so the bug fired even on machines (like the T14)
that have no nvidia hardware at all.

This script:
  • Returns nothing (and exits 0) if /proc/driver/nvidia/version is
    missing — replaces the old `if_existing` gate cleanly.
  • Otherwise runs nvidia-smi and emits conky-template-coloured lines
    in the same layout as the old inline awk pipeline.

Output format matches the old layout char-for-char so no panel-width
adjustments are needed in conky.conf.

Data-layer split (2026-09): collect() returns the structured GPU dict
(the contract shape, first card only — see its docstring) plus a
`_raws` field holding every card's raw nvidia-smi strings; that
underscore field is renderer-internal and stripped by the aggregator.
render_conky() rebuilds the exact markup from `_raws` (the raw strings,
not the rounded floats, so output stays char-for-char identical).
Module import stays side-effect-free — all IO lives in collect()/main()
(guard against module-level sys.exit() poisoning, per the earlier fix
noted below).
"""
from __future__ import annotations
import subprocess
from pathlib import Path

# Conky template colour aliases — match conky.conf's color0..color6.
C_LABEL = "${color4}"
C_VAL   = "${color}"


def _fmt(value: str, unit: str) -> str:
    """Render a numeric metric + unit, but skip the unit when the value
    is `[N/A]` (nvidia-smi's sentinel for "this GPU doesn't expose
    that field" — common for `power.draw` on laptops, Quadros, and some
    Tesla cards).  Renders `[N/A]°C` → just `[N/A]`, no orphan unit."""
    return value if value == "[N/A]" else f"{value}{unit}"


def _csv(query: str) -> list[str]:
    """Run one nvidia-smi CSV query; "" rows on any failure (no nvidia,
    nvidia-smi not on PATH, driver mismatch, query timeout).  Returns
    the list of data rows (no header)."""
    try:
        out = subprocess.check_output(
            ["nvidia-smi", f"--query-gpu={query}",
             "--format=csv,noheader,nounits"],
            stderr=subprocess.DEVNULL, text=True, timeout=3,
        ).strip()
    except (subprocess.SubprocessError, FileNotFoundError):
        # nvidia driver present but nvidia-smi failed (rare — driver
        # /utility version skew, container with /proc/driver/nvidia
        # bind-mounted but not nvidia-smi).  Stay silent rather than
        # panic the panel.
        return []
    return [ln for ln in out.splitlines() if ln]


def _num(value: str) -> float | None:
    """nvidia-smi CSV field → float; `[N/A]` (and junk) → None."""
    try:
        return float(value)
    except ValueError:
        return None


def _int(value: str) -> int | None:
    try:
        return int(float(value))
    except ValueError:
        return None


def _decode_throttle(raw_hex: str | None, power_w: float | None,
                     power_limit_w: float | None) -> tuple[str, str]:
    """Decode nvidia-smi clocks_throttle_reasons.active hex bitmask.
    Returns (label, sev): ("none", "ok"), ("pwr-cap", "warn"),
    ("THERMAL", "bad"), or ("HW-SLOW", "bad")."""
    if not raw_hex or raw_hex in ("[N/A]", "N/A", "Not Active"):
        return "none", "ok"
    try:
        mask = int(raw_hex.strip(), 16)
    except ValueError:
        return "none", "ok"
    # 0x20 = SwThermalSlowdown, 0x40 = HwThermalSlowdown
    if mask & (0x20 | 0x40):
        return "THERMAL", "bad"
    # 0x8 = HwSlowdown, 0x80 = HwPowerBrakeSlowdown
    if mask & (0x8 | 0x80):
        return "HW-SLOW", "bad"
    # 0x4 = SwPowerCap — only flag when actually near board power limit.
    if (mask & 0x4) and power_w is not None and power_limit_w and power_w >= 0.92 * power_limit_w:
        return "pwr-cap", "warn"
    return "none", "ok"


def _read_proc_comm(pid: int, fallback: str = "?") -> str:
    try:
        c = Path(f"/proc/{pid}/comm").read_text().strip()
        if c:
            return c[:36]
    except OSError:
        pass
    return (fallback or "?")[:36]


def _parse_pmon(pmon_out: str) -> list[dict]:
    """Parse `nvidia-smi pmon -c 1 -s m` lines into top VRAM PIDs.
    Detects the `fb` column index from the `#` header so both `-s m`
    (`gpu pid type fb ccpm command`) and full pmon outputs parse accurately."""
    by_pid: dict[int, tuple[int, str]] = {}
    fb_col: int | None = None
    for ln in pmon_out.splitlines():
        s = ln.strip()
        if not s:
            continue
        if s.startswith("#"):
            hdr = s.lstrip("#").split()
            if "fb" in hdr:
                fb_col = hdr.index("fb")
            continue
        parts = s.split()
        if len(parts) < 5:
            continue
        try:
            pid = int(parts[1])
        except ValueError:
            continue
        fb = None
        if fb_col is not None and fb_col < len(parts) and parts[fb_col].isdigit():
            fb = int(parts[fb_col])
        elif fb_col is None:
            for tok in parts[3:-1]:
                if tok.isdigit():
                    fb = int(tok)
                    break
        if fb is None or fb <= 0:
            continue
        cmd_hint = parts[-1]
        prev = by_pid.get(pid)
        if prev is None or fb > prev[0]:
            by_pid[pid] = (fb, cmd_hint)
    ranked = sorted(by_pid.items(), key=lambda kv: kv[1][0], reverse=True)
    return [
        {"pid": pid, "comm": _read_proc_comm(pid, hint), "vram_mb": fb}
        for pid, (fb, hint) in ranked[:6]
    ]


def _query_nvidia_procs() -> list[dict]:
    try:
        out = subprocess.check_output(
            ["nvidia-smi", "pmon", "-c", "1", "-s", "m"],
            stderr=subprocess.DEVNULL, text=True, timeout=2,
        )
        procs = _parse_pmon(out)
        if procs:
            return procs
    except (subprocess.SubprocessError, FileNotFoundError):
        pass
    try:
        out = subprocess.check_output(
            ["nvidia-smi", "--query-compute-apps=pid,used_gpu_memory",
             "--format=csv,noheader,nounits"],
            stderr=subprocess.DEVNULL, text=True, timeout=2,
        )
        res: list[dict] = []
        for ln in out.splitlines():
            parts = [p.strip() for p in ln.split(",")]
            if len(parts) >= 2 and parts[0].isdigit():
                mb = _int(parts[1])
                if mb and mb > 0:
                    pid = int(parts[0])
                    res.append({"pid": pid, "comm": _read_proc_comm(pid), "vram_mb": mb})
        res.sort(key=lambda x: x["vram_mb"], reverse=True)
        return res[:6]
    except (subprocess.SubprocessError, FileNotFoundError):
        return []


def _parse_nvidia_rows(rows: list[str], driver: str | None = None,
                       pmon_out: str | None = None,
                       procs: list[dict] | None = None) -> dict | None:
    """Parse nvidia-smi metric rows + optional pmon text into contract dict."""
    raws: list[dict] = []
    for row in rows:
        parts = [f.strip() for f in row.split(",")]
        if len(parts) >= 9:
            util_gpu, util_mem, mem_used, mem_total, temp, power, power_lim, throt_hex = parts[-8:]
            name = ",".join(parts[:-8]).strip() or "?"
        elif len(parts) >= 7:
            util_gpu, util_mem, mem_used, mem_total, temp, power = parts[-6:]
            power_lim, throt_hex = "[N/A]", "[N/A]"
            name = ",".join(parts[:-6]).strip() or "?"
        else:
            continue
        p_w = _num(power)
        p_lim = _num(power_lim)
        throt, throt_sev = _decode_throttle(throt_hex, p_w, p_lim)
        raws.append({
            "name": name, "util_gpu": util_gpu, "util_mem": util_mem,
            "mem_used": mem_used, "mem_total": mem_total, "temp": temp,
            "power": power, "power_limit": power_lim,
            "throttle": throt, "throttle_sev": throt_sev,
        })
    if not raws:
        return None

    first = raws[0]
    top_procs = procs if procs is not None else (_parse_pmon(pmon_out) if pmon_out else [])
    return {
        "name": first["name"],
        "driver": driver,
        "util_pct": _num(first["util_gpu"]),
        "util_mem_pct": _num(first["util_mem"]),
        "mem_used_mb": _int(first["mem_used"]),
        "mem_total_mb": _int(first["mem_total"]),
        "temp_c": _num(first["temp"]),
        "power_w": _num(first["power"]),
        "power_limit_w": _num(first["power_limit"]),
        "throttle": first["throttle"],
        "throttle_sev": first["throttle_sev"],
        "top_procs": top_procs,
        "_raws": raws,
    }


def _collect_drm_sysfs() -> dict | None:
    """Fallback for AMD / Intel GPUs exposing gpu_busy_percent in sysfs."""
    drm = Path("/sys/class/drm")
    if not drm.is_dir():
        return None
    for card in sorted(drm.glob("card[0-9]*")):
        if "-" in card.name:
            continue
        dev = card / "device"
        busy_f = dev / "gpu_busy_percent"
        if not busy_f.is_file():
            continue
        try:
            util = float(busy_f.read_text().strip())
        except (OSError, ValueError):
            continue
        mem_used = mem_total = None
        try:
            mem_used = int(int((dev / "mem_info_vram_used").read_text().strip()) // (1024 * 1024))
            mem_total = int(int((dev / "mem_info_vram_total").read_text().strip()) // (1024 * 1024))
        except (OSError, ValueError):
            pass
        temp_c = power_w = None
        for hw in sorted((dev / "hwmon").glob("hwmon*")) if (dev / "hwmon").is_dir() else []:
            if temp_c is None and (hw / "temp1_input").is_file():
                try:
                    temp_c = round(int((hw / "temp1_input").read_text().strip()) / 1000.0, 1)
                except (OSError, ValueError):
                    pass
            if power_w is None and (hw / "power1_average").is_file():
                try:
                    power_w = round(int((hw / "power1_average").read_text().strip()) / 1_000_000.0, 1)
                except (OSError, ValueError):
                    pass
        vendor = ""
        try:
            vid = (dev / "vendor").read_text().strip().lower()
            vendor = {"0x1002": "AMD Radeon", "0x8086": "Intel GPU"}.get(vid, "DRM GPU")
        except OSError:
            vendor = "DRM GPU"
        raw = {
            "name": vendor,
            "util_gpu": str(int(round(util))),
            "util_mem": "[N/A]",
            "mem_used": str(mem_used) if mem_used is not None else "[N/A]",
            "mem_total": str(mem_total) if mem_total is not None else "[N/A]",
            "temp": str(temp_c) if temp_c is not None else "[N/A]",
            "power": str(power_w) if power_w is not None else "[N/A]",
            "power_limit": "[N/A]",
            "throttle": "none",
            "throttle_sev": "ok",
        }
        return {
            "name": vendor,
            "driver": "drm-sysfs",
            "util_pct": util,
            "util_mem_pct": None,
            "mem_used_mb": mem_used,
            "mem_total_mb": mem_total,
            "temp_c": temp_c,
            "power_w": power_w,
            "power_limit_w": None,
            "throttle": "none",
            "throttle_sev": "ok",
            "top_procs": [],
            "_raws": [raw],
        }
    return None


def collect() -> dict | None:
    """Structured GPU data, or None when neither NVIDIA nor AMD/DRM busy
    counters are available (e.g. virtio-gpu VMs)."""
    if not Path("/proc/driver/nvidia/version").exists():
        return _collect_drm_sysfs()

    query = (
        "name,utilization.gpu,utilization.memory,"
        "memory.used,memory.total,temperature.gpu,power.draw,"
        "power.limit,clocks_throttle_reasons.active"
    )
    rows = _csv(query)
    if not rows:
        # Fallback to older driver without power.limit / throttle fields.
        rows = _csv(
            "name,utilization.gpu,utilization.memory,"
            "memory.used,memory.total,temperature.gpu,power.draw"
        )
    if not rows:
        return None

    driver_rows = _csv("driver_version")
    driver = driver_rows[0] if driver_rows else None
    procs = _query_nvidia_procs()
    return _parse_nvidia_rows(rows, driver=driver, procs=procs)


def _ce(val: object) -> str:
    s = str(val if val is not None else "").replace("\r", " ").replace("\n", " ").replace("\x00", "")
    return "".join(c if c.isprintable() else "?" for c in s).replace("$", "$$").replace("#", "\\#")


def render_conky(gpu: dict | None) -> str:
    """Rebuild the conky GPU block (4 core lines + optional throttle/Procs)."""
    if gpu is None:
        return ""
    lines: list[str] = []
    for idx, r in enumerate(gpu["_raws"]):
        lines.append(f"{C_LABEL}{'GPU':<7}{C_VAL}{_ce(r['name'])}")
        lines.append(f"{C_LABEL}{'Load':<7}{C_VAL}{_ce(_fmt(r['util_gpu'], '%'))} util  {_ce(_fmt(r['util_mem'], '%'))} mem")
        lines.append(f"{C_LABEL}{'VRAM':<7}{C_VAL}{_ce(r['mem_used'])}/{_ce(r['mem_total'])} MB")
        pwr = _ce(_fmt(r["power"], "W"))
        if r.get("power_limit") and r["power_limit"] != "[N/A]" and r["power"] != "[N/A]":
            pwr = f"{_ce(r['power'])}/{_ce(r['power_limit'])}W"
        throt_s = ""
        if r.get("throttle") and r["throttle"] != "none":
            tcol = "${color5}" if r.get("throttle_sev") == "bad" else "${color3}"
            throt_s = f"  {tcol}[{_ce(r['throttle'])}]{C_VAL}"
        lines.append(f"{C_LABEL}{'Temp':<7}{C_VAL}{_ce(_fmt(r['temp'], '°C'))}  {pwr}{throt_s}")
        if idx == 0 and gpu.get("top_procs"):
            pstr = " · ".join(f"{_ce(p['comm'])} {_ce(p['vram_mb'])}M" for p in gpu["top_procs"][:2])
            lines.append(f"{C_LABEL}{'Procs':<7}{C_VAL}{pstr}")
    return "\n".join(lines)


def main() -> int:
    import sys
    out = render_conky(collect())
    if out:
        if "--conky-section" in sys.argv[1:]:
            print("${color0}  GPU${color}")
            print("${color4}──────────────────────────────${color}")
        print(out)
    return 0


if __name__ == "__main__":
    # Guard against module-level sys.exit() poisoning — importing this
    # module from a test or another script previously killed the
    # interpreter via the module-top sys.exit(0).  All side-effecting
    # work now lives in main(), reachable only via direct invocation
    # (or `python -m`).
    raise SystemExit(main())
