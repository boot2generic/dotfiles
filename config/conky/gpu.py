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


def collect() -> dict | None:
    """Structured GPU data, or None when there is no nvidia driver
    (contract: `gpu` is null when /proc/driver/nvidia is absent — this
    VM has a virtio GPU, so collect() returns None here and the conky
    section stays empty, as before).

    Contract fields (first card on multi-GPU rigs):
        name, driver, util_pct, util_mem_pct, mem_used_mb,
        mem_total_mb, temp_c, power_w     (None where nvidia-smi says
                                          [N/A])
    plus the renderer-internal `_raws`: one entry per card with the
    raw CSV strings (name, util_gpu, util_mem, mem_used, mem_total,
    temp, power).  render_conky() formats from `_raws` verbatim so the
    conky output is char-for-char what the old inline pipeline made;
    the aggregator strips the underscore field before emitting JSON.
    (The contract schema has no util_mem_pct; it is carried anyway
    because the conky Load line needs it — additive, documented.)
    """
    if not Path("/proc/driver/nvidia/version").exists():
        return None

    query = (
        "name,utilization.gpu,utilization.memory,"
        "memory.used,memory.total,temperature.gpu,power.draw"
    )
    rows = _csv(query)
    if not rows:
        return None

    # Parse each row from the RIGHT: the last 6 fields are always the
    # numeric metrics (util_gpu, util_mem, mem_used, mem_total, temp,
    # power), so everything BEFORE that is the GPU name.  This way a
    # name containing a comma (theoretical today but possible on
    # future devices or in localised firmware strings) doesn't silently
    # truncate or skip the row — we rejoin the name parts.
    raws: list[dict] = []
    for row in rows:
        parts = [f.strip() for f in row.split(",")]
        if len(parts) < 7:
            continue
        util_gpu, util_mem, mem_used, mem_total, temp, power = parts[-6:]
        name = ",".join(parts[:-6]).strip() or "?"
        raws.append({"name": name, "util_gpu": util_gpu,
                     "util_mem": util_mem, "mem_used": mem_used,
                     "mem_total": mem_total, "temp": temp,
                     "power": power})
    if not raws:
        return None

    # driver_version is NOT in the metric query above (it would shift
    # the parts layout); fetch it separately, best-effort.
    driver_rows = _csv("driver_version")
    driver = driver_rows[0] if driver_rows else None

    first = raws[0]
    return {
        "name": first["name"],
        "driver": driver,
        "util_pct": _num(first["util_gpu"]),
        "util_mem_pct": _num(first["util_mem"]),
        "mem_used_mb": _int(first["mem_used"]),
        "mem_total_mb": _int(first["mem_total"]),
        "temp_c": _num(first["temp"]),
        "power_w": _num(first["power"]),
        "_raws": raws,
    }


def render_conky(gpu: dict | None) -> str:
    """Rebuild the old conky markup, one 4-line block per card:
        GPU    <name>
        Load   <gpu%> util  <mem%> mem
        VRAM   <used>/<total> MB
        Temp   <temp>°C  <power>W
    Empty string when gpu is None (no nvidia → section prints nothing,
    same as the original's silent exit)."""
    if gpu is None:
        return ""
    lines: list[str] = []
    for r in gpu["_raws"]:
        lines.append(f"{C_LABEL}{'GPU':<7}{C_VAL}{r['name']}")
        lines.append(f"{C_LABEL}{'Load':<7}{C_VAL}{_fmt(r['util_gpu'], '%')} util  {_fmt(r['util_mem'], '%')} mem")
        lines.append(f"{C_LABEL}{'VRAM':<7}{C_VAL}{r['mem_used']}/{r['mem_total']} MB")
        lines.append(f"{C_LABEL}{'Temp':<7}{C_VAL}{_fmt(r['temp'], '°C')}  {_fmt(r['power'], 'W')}")
    return "\n".join(lines)


def main() -> int:
    out = render_conky(collect())
    if out:
        print(out)
    return 0


if __name__ == "__main__":
    # Guard against module-level sys.exit() poisoning — importing this
    # module from a test or another script previously killed the
    # interpreter via the module-top sys.exit(0).  All side-effecting
    # work now lives in main(), reachable only via direct invocation
    # (or `python -m`).
    raise SystemExit(main())
