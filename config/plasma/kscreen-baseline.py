#!/usr/bin/env python3
# config/plasma/kscreen-baseline.py
#
# Per-monitor display baseline driver & GPU-aware multi-monitor
# autoconfigurator for KDE Plasma 6 / Wayland.
#
# Modes of operation:
#   • `kscreen-baseline.py apply` (default):
#       Re-applies ~/.config/dotfiles/kscreen-baseline.json atomically via
#       `kscreen-doctor`, skipping already-matching outputs to avoid
#       unnecessary DSC re-trains.  If the user modified Display
#       Configuration in KDE System Settings AFTER the baseline was written,
#       auto-refreshes the baseline from live state instead of reverting
#       their manual edits (unless `--force` is passed).
#   • `kscreen-baseline.py --snapshot`:
#       Captures live mode, scale, VRR, HDR, Wide Color Gamut (WCG), RGB
#       range, and color-power tradeoff into kscreen-baseline.json.
#   • `kscreen-baseline.py --autoconfigure [--if-unconfigured] [--dry-run]`:
#       Probes GPU vendor/tier, EDID OLED/model names, HDR/WCG/VRR
#       capabilities, and DSC 4-head + flicker-free active pixel-rate
#       budgets.  Prioritizes the hero/primary display (e.g. center 32" 4K
#       240 Hz OLED at full 4K@240 + HDR + WCG + Full RGB + Prefer Accuracy)
#       while keeping side monitors (e.g. 2x 1440p) at full native resolution
#       and stepping down refresh rate (e.g. 240 -> 144 Hz, single-head
#       non-DSC SDR) when required to stay within GPU head & pixel budgets
#       without overloading or flickering.
#
#       With `--if-unconfigured` (used by apply-theme.sh / deploy): if an
#       existing KScreen config already exists under ~/.local/share/kscreen/
#       (and `display-autoconfig-armed` is not set), or `display-preserved`
#       / `keep-display-settings` exists, NEVER modifies any display setting
#       — preserves the user's working setup 100% untouched and passively
#       snapshots it if no baseline exists yet.
#   • `kscreen-baseline.py --selftest`:
#       Runs deterministic tests covering 5 hardware topologies (RTX 3080 Ti
#       4K240 OLED + 2x 1440p240, preservation of existing setups, dual-monitor,
#       Intel laptop, and KVM VM).

from __future__ import annotations

import argparse
import datetime as _dt
import glob
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

OLED_MODEL_MARKERS = (
    "OLED",
    "QD-OLED",
    "AW3225QF",
    "AW2725DF",
    "AW3423",
    "PG32UCD",
    "PG27AQDM",
    "FO32U2",
    "FO27Q3",
    "32GS95",
    "27GS95",
    "321URX",
    "271QRX",
    "G80SD",
    "G60SD",
)


def _config_dir() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "dotfiles"


def _baseline_path() -> Path:
    return _config_dir() / "kscreen-baseline.json"


def _keep_display_marker() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "dotfiles-local" / "keep-display-settings"


def _state_dir() -> Path:
    return Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state")) / "dotfiles"


def _armed_marker() -> Path:
    return _state_dir() / "display-autoconfig-armed"


def _done_marker() -> Path:
    return _state_dir() / "display-autoconfig-done"


def _preserved_marker() -> Path:
    return _state_dir() / "display-preserved"


def _kscreen_dir() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "kscreen"


def _kwin_output_config_path() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "kwinoutputconfig.json"


def _log(msg: str) -> None:
    print(msg, flush=True)


def _ok(msg: str) -> None:
    _log(f"[ok] {msg}")


def _warn(msg: str) -> None:
    _log(f"[!]  {msg}")


def _info(msg: str) -> None:
    _log(f"[*]  {msg}")


# ─── kscreen-doctor interaction ────────────────────────────────────

def _have_kscreen_doctor() -> bool:
    return shutil.which("kscreen-doctor") is not None


def _run_kscreen(args: list[str]) -> tuple[int, str, str]:
    try:
        r = subprocess.run(["kscreen-doctor", *args],
                           capture_output=True, text=True, timeout=10)
        return r.returncode, r.stdout, r.stderr
    except FileNotFoundError:
        return 127, "", "kscreen-doctor not on PATH"
    except subprocess.TimeoutExpired:
        return 124, "", "kscreen-doctor timed out (10 s)"


def _get_json() -> dict:
    rc, out, err = _run_kscreen(["-j"])
    if rc != 0:
        raise RuntimeError(f"kscreen-doctor -j failed: {err.strip()}")
    return json.loads(out)


def _get_text_outputs() -> dict[str, dict[str, str]]:
    """Parse `kscreen-doctor -o` human-readable per-output fields."""
    rc, out, _err = _run_kscreen(["-o"])
    if rc != 0:
        return {}
    out = ANSI_RE.sub("", out)
    blocks: dict[str, dict[str, str]] = {}
    current: str | None = None
    for line in out.splitlines():
        m = re.match(r"^Output:\s+\d+\s+(\S+)", line)
        if m:
            current = m.group(1)
            blocks[current] = {}
            continue
        if current is None:
            continue
        m = re.match(r"^\s+([A-Za-z][A-Za-z _]*?):\s*(.*)$", line)
        if m:
            key = m.group(1).strip().lower().replace(" ", "_")
            blocks[current][key] = m.group(2).strip()
    return blocks


def _capable(text_field: str | None) -> bool:
    if not text_field:
        return False
    val = text_field.strip().lower()
    return val not in ("incapable", "unsupported", "not supported", "n/a", "unknown")


def _qround(val: float) -> int:
    """Match Qt's qRound() (half away from zero) used by kscreen-doctor."""
    return int(math.floor(float(val) + 0.5))


def _format_mode_selector(m: dict) -> str | None:
    """Format a mode dict into kscreen-doctor's exact `%1x%2@%3` selector."""
    size = m.get("size") or {}
    try:
        w = int(size.get("width", 0))
        h = int(size.get("height", 0))
    except (TypeError, ValueError):
        w, h = 0, 0
    rr = m.get("refreshRate")
    if w > 0 and h > 0 and rr is not None:
        try:
            hz = _qround(float(rr))
            if hz > 0:
                return f"{w}x{h}@{hz}"
        except (TypeError, ValueError):
            pass
    name = m.get("name")
    if name:
        # Normalize decimal refresh rates like 3840x2160@239.99 -> 3840x2160@240
        mm = re.match(r"^(\d+x\d+)@(\d+(?:\.\d+)?)$", str(name).strip())
        if mm:
            return f"{mm.group(1)}@{_qround(float(mm.group(2)))}"
        return str(name)
    mid = m.get("id")
    return str(mid) if mid is not None else None


def _current_mode_name(out: dict) -> str | None:
    cur = out.get("currentModeId")
    for m in out.get("modes", []):
        if m.get("id") == cur:
            return _format_mode_selector(m)
    return None


# ─── Hardware / Chassis / GPU / EDID Probing ───────────────────────

def _is_laptop_chassis() -> bool:
    ov = os.environ.get("DOTFILES_CHASSIS_OVERRIDE", "").strip().lower()
    if ov == "laptop":
        return True
    if ov == "desktop":
        return False
    try:
        chassis = Path("/sys/class/dmi/id/chassis_type").read_text().strip()
        if chassis in ("8", "9", "10", "11", "14", "31", "32"):
            return True
    except OSError:
        pass
    return bool(glob.glob("/proc/acpi/button/lid/*"))


def _is_vm_environment() -> bool:
    try:
        r = subprocess.run(["systemd-detect-virt", "--vm"],
                           capture_output=True, text=True, timeout=3)
        return r.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


def _classify_gpu(vendor: str, model: str, is_vm: bool) -> dict:
    """Return hardware head & flicker-free active pixel-rate limits."""
    if is_vm or vendor == "vm":
        return {
            "vendor": "vm",
            "model": model or "Virtual GPU",
            "tier": "vm",
            "max_heads": 4,
            "pixel_budget_multi": 1.0e9,
            "pixel_budget_dual": 1.0e9,
        }
    mu = (model or "").upper()
    if vendor == "nvidia":
        high_re = re.compile(r"RTX\s*(30[789]\d|40[789]\d|50[789]\d|A[456]\d\d\d|6000)")
        is_high = bool(high_re.search(mu)) or ("TITAN" in mu)
        if is_high:
            return {
                "vendor": "nvidia",
                "model": model,
                "tier": "nvidia_high",
                "max_heads": 4,
                # 3.15 Gpx/s on >=3 monitors avoids GA102/AD102 VRAM P-state
                # reclocking flicker while running 4K@240 (1.99 Gpx/s) +
                # 2x 1440p@144 (1.06 Gpx/s) = 3.05 Gpx/s cleanly.
                "pixel_budget_multi": 3.15e9,
                "pixel_budget_dual": 3.70e9,
            }
        return {
            "vendor": "nvidia",
            "model": model or "NVIDIA GPU",
            "tier": "nvidia_mid",
            "max_heads": 4,
            "pixel_budget_multi": 2.35e9,
            "pixel_budget_dual": 2.90e9,
        }
    if vendor == "amd":
        if any(k in mu for k in ("RADEON GRAPHICS", "VEGA", "RENOIR", "CEZANNE", "REMBRANDT", "PHOENIX", "HAWK")):
            return {
                "vendor": "amd",
                "model": model,
                "tier": "igpu",
                "max_heads": 3,
                "pixel_budget_multi": 1.60e9,
                "pixel_budget_dual": 2.00e9,
            }
        return {
            "vendor": "amd",
            "model": model or "AMD GPU",
            "tier": "amd_high",
            "max_heads": 4,
            "pixel_budget_multi": 3.40e9,
            "pixel_budget_dual": 3.90e9,
        }
    if vendor == "intel":
        if "ARC" in mu and any(k in mu for k in ("A7", "A5", "B5", "B7")):
            return {
                "vendor": "intel",
                "model": model,
                "tier": "intel_dgpu",
                "max_heads": 4,
                "pixel_budget_multi": 2.60e9,
                "pixel_budget_dual": 3.20e9,
            }
        return {
            "vendor": "intel",
            "model": model or "Intel iGPU",
            "tier": "igpu",
            "max_heads": 3,
            "pixel_budget_multi": 1.60e9,
            "pixel_budget_dual": 2.00e9,
        }
    return {
        "vendor": vendor or "unknown",
        "model": model or "Unknown GPU",
        "tier": "igpu",
        "max_heads": 3,
        "pixel_budget_multi": 1.80e9,
        "pixel_budget_dual": 2.20e9,
    }


def detect_gpu_info() -> dict:
    is_vm = _is_vm_environment()
    vendor = ""
    model = ""

    # 1. NVIDIA procfs (authoritative exact model name)
    for info_path in sorted(glob.glob("/proc/driver/nvidia/gpus/*/information")):
        try:
            for ln in Path(info_path).read_text(encoding="utf-8", errors="ignore").splitlines():
                if ln.lower().startswith("model:"):
                    vendor = "nvidia"
                    model = ln.split(":", 1)[1].strip()
                    break
        except OSError:
            pass
        if model:
            break

    # 2. lspci fallback
    if not model and shutil.which("lspci"):
        try:
            out = subprocess.check_output(["lspci"], stderr=subprocess.DEVNULL, text=True, timeout=3)
            for ln in out.splitlines():
                low = ln.lower()
                if "vga compatible controller" in low or "3d controller" in low or "display controller" in low:
                    desc = ln.split(":", 2)[-1].strip()
                    if "nvidia" in low:
                        vendor, model = "nvidia", desc
                        break
                    if "amd" in low or "ati" in low or "radeon" in low:
                        vendor, model = "amd", desc
                    elif "intel" in low and not vendor:
                        vendor, model = "intel", desc
                    elif any(v in low for v in ("virtio", "qxl", "vmware", "bochs", "hyper-v")) and not vendor:
                        vendor, model = "vm", desc
        except Exception:
            pass

    # 3. sysfs DRM vendor ID fallback
    if not vendor:
        vmap = {"0x10de": "nvidia", "0x1002": "amd", "0x8086": "intel"}
        for vp in sorted(glob.glob("/sys/class/drm/card*/device/vendor")):
            try:
                vid = Path(vp).read_text().strip().lower()
                if vid in vmap:
                    vendor = vmap[vid]
                    if vendor == "nvidia":
                        break
            except OSError:
                pass

    return _classify_gpu(vendor, model, is_vm)


def _parse_edid_model_name(raw: bytes) -> str:
    """Extract ASCII monitor product name (descriptor tag 0xFC) from 128-byte EDID."""
    if len(raw) < 128 or raw[:8] != b"\x00\xff\xff\xff\xff\xff\xff\x00":
        return ""
    for off in (54, 72, 90, 108):
        blk = raw[off:off + 18]
        if len(blk) == 18 and blk[:3] == b"\x00\x00\x00" and blk[3] == 0xFC:
            return blk[5:18].decode("ascii", errors="ignore").strip()
    return ""


def detect_edid_info() -> dict[str, str]:
    """Map DRM connector names (e.g. DP-1, HDMI-A-1) to EDID product names."""
    models: dict[str, str] = {}
    for edid_path in sorted(glob.glob("/sys/class/drm/card*-*/edid")):
        try:
            raw = Path(edid_path).read_bytes()
        except OSError:
            continue
        name = _parse_edid_model_name(raw)
        if not name:
            continue
        conn = Path(edid_path).parent.name
        # Strip leading cardN-
        m = re.match(r"^card\d+-(.+)$", conn)
        if not m:
            continue
        cname = m.group(1)
        models[cname] = name
        # Also register HDMI-1 alias for HDMI-A-1
        if cname.startswith("HDMI-A-"):
            models["HDMI-" + cname[len("HDMI-A-"):]] = name
    return models


# ─── Baseline I/O & Preservation ───────────────────────────────────

def _machine_id() -> str:
    try:
        return Path("/etc/machine-id").read_text().strip()
    except OSError:
        return ""


def _load_baseline() -> dict | None:
    bp = _baseline_path()
    if not bp.is_file():
        return None
    try:
        return json.loads(bp.read_text())
    except (OSError, json.JSONDecodeError) as e:
        _warn(f"baseline file unreadable: {e}")
        return None


def _save_baseline(data: dict) -> None:
    bp = _baseline_path()
    bp.parent.mkdir(parents=True, exist_ok=True)
    bp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def _has_existing_kscreen_config(kdir: Path | None = None) -> bool:
    d = kdir or _kscreen_dir()
    if d.is_dir():
        try:
            for entry in d.iterdir():
                if entry.is_file() and entry.stat().st_size > 0:
                    return True
            outputs_sub = d / "outputs"
            if outputs_sub.is_dir():
                for entry in outputs_sub.iterdir():
                    if entry.is_file() and entry.stat().st_size > 0:
                        return True
        except OSError:
            pass
    if kdir is None:
        kw = _kwin_output_config_path()
        try:
            if kw.is_file() and kw.stat().st_size > 2:
                return True
        except OSError:
            pass
    return False


def _newest_kscreen_mtime(kdir: Path | None = None) -> float:
    d = kdir or _kscreen_dir()
    newest = 0.0
    if d.is_dir():
        try:
            for entry in d.iterdir():
                if entry.is_file():
                    newest = max(newest, entry.stat().st_mtime)
            outputs_sub = d / "outputs"
            if outputs_sub.is_dir():
                for entry in outputs_sub.iterdir():
                    if entry.is_file():
                        newest = max(newest, entry.stat().st_mtime)
        except OSError:
            pass
    if kdir is None:
        kw = _kwin_output_config_path()
        try:
            if kw.is_file():
                newest = max(newest, kw.stat().st_mtime)
        except OSError:
            pass
    return newest


def _parse_color_power(val: str) -> str | None:
    low = (val or "").strip().lower()
    if "accuracy" in low:
        return "preferAccuracy"
    if "efficiency" in low:
        return "preferEfficiency"
    return None


def _snapshot_current() -> dict:
    j = _get_json()
    text = _get_text_outputs()
    outputs: dict[str, dict] = {}
    for o in j.get("outputs", []):
        if not o.get("connected"):
            continue
        name = o.get("name")
        if not name:
            continue
        mode = _current_mode_name(o)
        t = text.get(name, {})

        vrr_state = t.get("vrr", "").strip().lower()
        vrr = vrr_state if vrr_state in ("never", "automatic", "always") else None

        hdr = t.get("hdr", "").strip().lower() == "enabled"
        wcg = t.get("wide_color_gamut", "").strip().lower() == "enabled"

        rgb_state = t.get("rgbrange", "").strip().lower()
        rgbrange = rgb_state if rgb_state in ("full", "limited", "automatic") else None

        color_power = _parse_color_power(t.get("color_power_preference", ""))

        outputs[name] = {
            "mode": mode,
            "scale": o.get("scale", 1),
            "vrr": vrr,
            "hdr": hdr,
            "wcg": wcg,
            "rgbrange": rgbrange,
            "color_power": color_power,
            "enabled": bool(o.get("enabled", True)),
        }
    return {
        "machine_id": _machine_id(),
        "snapshot_date": _dt.datetime.now().isoformat(timespec="seconds"),
        "outputs": outputs,
    }


# ─── GPU-Aware Multi-Monitor Autoconfig Planner (Pure Function) ────

def _is_oled_or_true_hdr(name: str, out_json: dict, out_text: dict, edid_model: str) -> tuple[bool, bool]:
    desc_parts = [
        edid_model or "",
        str(out_json.get("name", "")),
        str(out_json.get("edid", "")),
        str(out_text.get("model", "")),
    ]
    joined = " ".join(desc_parts).upper()
    is_oled = any(tok in joined for tok in OLED_MODEL_MARKERS)

    peak_nits = 0.0
    m = re.search(r"(\d+(?:\.\d+)?)", out_text.get("peak_brightness", ""))
    if m:
        try:
            peak_nits = float(m.group(1))
        except ValueError:
            peak_nits = 0.0

    hdr_cap = _capable(out_text.get("hdr"))
    wcg_cap = _capable(out_text.get("wide_color_gamut"))
    is_true_hdr = hdr_cap and (is_oled or (wcg_cap and peak_nits >= 600.0))
    return is_oled, is_true_hdr


def _mode_heads_and_px_rate(w: int, h: int, hz: int, use_10bit_hdr: bool, vendor: str) -> tuple[int, float, float]:
    """Return (display_heads_consumed, active_px_per_sec, est_raw_gbps)."""
    px_rate = float(w * h * hz)
    bpp = 30.0 if use_10bit_hdr else 24.0
    raw_gbps = (px_rate * 1.12 * bpp) / 1e9
    # DP 1.4a HBR3 uncompressed payload is 25.92 Gbps; 4K > 144Hz or high-rate
    # DSC bonds 2 internal GPU display heads on NVIDIA (4 heads total).
    if (w >= 3840 and hz > 144) or px_rate > 1.35e9 or (vendor == "nvidia" and raw_gbps > 25.92):
        heads = 2
    else:
        heads = 1
    return heads, px_rate, raw_gbps


def _collect_modes(out_json: dict) -> list[tuple[int, int, int, str]]:
    """Return deduplicated list of (width, height, qround_hz, selector)."""
    seen: dict[tuple[int, int, int], str] = {}
    for m in out_json.get("modes", []):
        size = m.get("size") or {}
        try:
            w = int(size.get("width", 0))
            h = int(size.get("height", 0))
            rr = float(m.get("refreshRate", 0))
        except (TypeError, ValueError):
            continue
        hz = _qround(rr)
        if w <= 0 or h <= 0 or hz <= 0:
            continue
        sel = _format_mode_selector(m) or f"{w}x{h}@{hz}"
        seen[(w, h, hz)] = sel
    return [(w, h, hz, sel) for (w, h, hz), sel in seen.items()]


def _recommended_scale(w: int, h: int, size_mm: dict | None, total_outputs: int) -> float:
    # Always use native 1:1 scaling (1.0) across all displays (including 4K) —
    # avoids fractional-scaling blur, dead gaps between adjacent displays, and
    # extra Wayland compositor scaling overhead.
    return 1.0


def plan_autoconfigure(
    json_data: dict,
    text_data: dict[str, dict[str, str]],
    gpu_info: dict,
    edid_info: dict[str, str],
    is_laptop: bool = False,
    is_vm: bool = False,
) -> dict:
    """Pure planner returning {hero, gpu, total_heads, total_px_rate, outputs: {...}}."""
    connected = [o for o in json_data.get("outputs", []) if o.get("connected") and o.get("name")]
    if not connected:
        return {"hero": None, "gpu": gpu_info, "total_heads": 0, "total_px_rate": 0.0, "outputs": {}}

    vendor = "vm" if is_vm else gpu_info.get("vendor", "unknown")
    total_n = len(connected)
    max_heads = int(gpu_info.get("max_heads", 4))
    px_budget = float(
        gpu_info.get("pixel_budget_multi", 3.15e9)
        if total_n >= 3
        else gpu_info.get("pixel_budget_dual", 3.70e9)
    )

    if is_vm or gpu_info.get("tier") == "vm":
        vm_out: dict[str, dict] = {}
        for o in connected:
            name = o["name"]
            cur = _current_mode_name(o)
            if not cur:
                modes = _collect_modes(o)
                modes.sort(key=lambda t: (t[0] * t[1], t[2]), reverse=True)
                cur = modes[0][3] if modes else None
            vm_out[name] = {
                "mode": cur,
                "scale": 1.0,
                "apply_scale": False,
                "vrr": None,
                "hdr": False,
                "wcg": False,
                "rgbrange": None,
                "color_power": None,
                "enabled": True,
                "role": "vm",
                "heads": 1,
                "px_rate": 0.0,
            }
        return {"hero": connected[0]["name"], "gpu": gpu_info, "total_heads": total_n, "total_px_rate": 0.0, "outputs": vm_out}

    # Determine spatial center output if >=3 monitors have distinct X positions
    xs = []
    for o in connected:
        pos = o.get("pos") or {}
        if "x" in pos:
            xs.append((int(pos["x"]), o["name"]))
    center_name: str | None = None
    if len(xs) >= 3 and len({x for x, _ in xs}) == len(xs):
        xs.sort()
        center_name = xs[len(xs) // 2][1]

    meta: dict[str, dict] = {}
    for o in connected:
        name = o["name"]
        modes = _collect_modes(o)
        if not modes:
            continue
        native_w, native_h = max(((w, h) for w, h, _, _ in modes), key=lambda wh: wh[0] * wh[1])
        native_modes = sorted([m for m in modes if m[0] == native_w and m[1] == native_h],
                              key=lambda t: t[2], reverse=True)
        t = text_data.get(name, {})
        edid_model = edid_info.get(name, "")
        is_oled, is_true_hdr = _is_oled_or_true_hdr(name, o, t, edid_model)
        meta[name] = {
            "json": o,
            "text": t,
            "edid_model": edid_model,
            "modes": modes,
            "native_w": native_w,
            "native_h": native_h,
            "native_modes": native_modes,
            "max_native_hz": native_modes[0][2],
            "is_oled": is_oled,
            "is_true_hdr": is_true_hdr,
            "wcg_cap": _capable(t.get("wide_color_gamut")),
            "vrr_cap": _capable(t.get("vrr")),
            "rgb_cap": _capable(t.get("rgbrange")),
            "cp_cap": _capable(t.get("color_power_preference")),
            "is_center_or_primary": (name == center_name) or (o.get("priority") == 1),
        }

    if not meta:
        return {"hero": None, "gpu": gpu_info, "total_heads": 0, "total_px_rate": 0.0, "outputs": {}}

    # Elect Hero / Primary display
    hero_name = max(
        meta.keys(),
        key=lambda n: (
            meta[n]["native_w"] * meta[n]["native_h"],
            1 if meta[n]["is_oled"] else 0,
            1 if meta[n]["is_true_hdr"] else 0,
            meta[n]["max_native_hz"],
            1 if meta[n]["is_center_or_primary"] else 0,
        ),
    )
    others = [n for n in meta.keys() if n != hero_name]
    others.sort(key=lambda n: (meta[n]["native_w"] * meta[n]["native_h"], meta[n]["max_native_hz"]), reverse=True)

    color_pref = "preferEfficiency" if (is_laptop or (vendor == "nvidia" and total_n >= 3)) else "preferAccuracy"
    planned: dict[str, dict] = {}

    # ── Step A: Hero display gets priority for max native res + max Hz + best color ──
    hm = meta[hero_name]
    hero_hdr = bool(hm["is_true_hdr"])
    hero_wcg = bool(hm["wcg_cap"] and (hm["is_true_hdr"] or hm["is_oled"]))
    if vendor == "nvidia" and total_n >= 3:
        # Unattended 10-bit HDR + WCG + 4K@240 DSC across 3 NVIDIA monitors
        # can fail DP 1.4 atomic modeset and black-screen all outputs (no 15s
        # revert timer via kscreen-doctor). Keep SDR & <=144Hz for 3+ monitors;
        # users can opt in via `--enable-hdr` or KDE System Settings.
        hero_hdr = False
        hero_wcg = False
    min_other_heads = len(others)
    hero_max_heads = max(1, max_heads - min_other_heads)
    min_others_px = sum(float(meta[n]["native_w"] * meta[n]["native_h"] * 60) for n in others)
    hero_px_cap = max(float(hm["native_w"] * hm["native_h"] * 60), px_budget - min_others_px)

    chosen_hero = None
    for w, h, hz, sel in hm["native_modes"]:
        h_heads, h_px, h_gbps = _mode_heads_and_px_rate(w, h, hz, hero_hdr, vendor)
        if h_heads <= hero_max_heads and h_px <= hero_px_cap:
            chosen_hero = (w, h, hz, sel, h_heads, h_px, h_gbps)
            break
    if chosen_hero is None:
        w, h, hz, sel = hm["native_modes"][-1]
        h_heads, h_px, h_gbps = _mode_heads_and_px_rate(w, h, hz, hero_hdr, vendor)
        chosen_hero = (w, h, hz, sel, h_heads, h_px, h_gbps)

    hw, hh, hhz, hsel, hero_heads, hero_px, _hgbps = chosen_hero
    if total_n == 1:
        hero_vrr = "automatic" if hm["vrr_cap"] else None
    elif vendor == "nvidia":
        hero_vrr = "never" if hm["vrr_cap"] else None
    else:
        hero_vrr = "automatic" if hm["vrr_cap"] else None

    planned[hero_name] = {
        "mode": hsel,
        "scale": _recommended_scale(hw, hh, hm["json"].get("sizeMm"), total_n),
        "apply_scale": True,
        "vrr": hero_vrr,
        "hdr": hero_hdr,
        "wcg": hero_wcg,
        "rgbrange": "full" if hm["rgb_cap"] else None,
        "color_power": color_pref if hm["cp_cap"] else None,
        "enabled": True,
        "role": "hero",
        "heads": hero_heads,
        "px_rate": hero_px,
    }

    total_heads = hero_heads
    total_px = hero_px

    # ── Step B: Secondary / side displays (keep native res, fit remaining head & px budget) ──
    rem_heads = max(len(others), max_heads - hero_heads)
    rem_px = max(0.0, px_budget - hero_px)
    even_sec_px = (rem_px / float(len(others))) if others else 0.0

    for idx, sname in enumerate(others):
        sm = meta[sname]
        left_count = len(others) - idx
        # Use symmetric budget so identical side monitors never end up at mismatched Hz
        per_sec_px = min(even_sec_px, rem_px / float(left_count))
        per_sec_max_heads = max(1, rem_heads // left_count)
        strict_single_head_nodsc = (vendor == "nvidia" and total_n >= 3 and hero_heads >= 2)
        sec_max_hz = 120 if (strict_single_head_nodsc and hw >= 3840 and hhz >= 200) else 165

        chosen_sec = None
        for w, h, hz, sel in sm["native_modes"]:
            s_heads, s_px, s_gbps = _mode_heads_and_px_rate(w, h, hz, False, vendor)
            if s_heads > per_sec_max_heads:
                continue
            if strict_single_head_nodsc and (hz > sec_max_hz or s_heads > 1 or s_gbps > 22.0):
                continue
            if s_px <= per_sec_px:
                chosen_sec = (w, h, hz, sel, s_heads, s_px)
                break

        # Fallback 1: lowest refresh at native resolution (always prefer native res over downscaling if >=60Hz)
        if chosen_sec is None:
            for w, h, hz, sel in reversed(sm["native_modes"]):
                s_heads, s_px, _ = _mode_heads_and_px_rate(w, h, hz, False, vendor)
                if s_heads <= per_sec_max_heads and (hz <= 60 or s_px <= per_sec_px * 1.05):
                    chosen_sec = (w, h, hz, sel, s_heads, s_px)
                    break

        # Fallback 2: highest non-native resolution >=60Hz within pixel budget
        if chosen_sec is None:
            non_native = sorted(
                [m for m in sm["modes"] if m[2] >= 60],
                key=lambda t: (t[0] * t[1], t[2]),
                reverse=True,
            )
            for w, h, hz, sel in non_native:
                s_heads, s_px, _ = _mode_heads_and_px_rate(w, h, hz, False, vendor)
                if s_heads <= per_sec_max_heads and s_px <= per_sec_px:
                    chosen_sec = (w, h, hz, sel, s_heads, s_px)
                    break

        if chosen_sec is None:
            w, h, hz, sel = sm["native_modes"][-1]
            s_heads, s_px, _ = _mode_heads_and_px_rate(w, h, hz, False, vendor)
            chosen_sec = (w, h, hz, sel, s_heads, s_px)

        sw, sh, _shz, ssel, s_heads, s_px = chosen_sec
        rem_heads = max(0, rem_heads - s_heads)
        rem_px = max(0.0, rem_px - s_px)
        total_heads += s_heads
        total_px += s_px

        planned[sname] = {
            "mode": ssel,
            "scale": _recommended_scale(sw, sh, sm["json"].get("sizeMm"), total_n),
            "apply_scale": True,
            "vrr": "never" if sm["vrr_cap"] else None,
            "hdr": False,
            "wcg": False,
            "rgbrange": "full" if sm["rgb_cap"] else None,
            "color_power": color_pref if sm["cp_cap"] else None,
            "enabled": True,
            "role": "secondary",
            "heads": s_heads,
            "px_rate": s_px,
        }

    return {
        "hero": hero_name,
        "gpu": gpu_info,
        "total_heads": total_heads,
        "total_px_rate": total_px,
        "outputs": planned,
    }


# ─── Apply Helper (Atomic Commit + Core/Color Fallback) ────────────

def _build_kscreen_args_for_config(outputs_cfg: dict, live: dict, text: dict, verbose: bool = False) -> tuple[list[str], list[str], int]:
    core_kargs: list[str] = []
    color_kargs: list[str] = []
    skipped_missing = 0

    for name, cfg in outputs_cfg.items():
        if name not in live:
            _info(f"{name}: not connected — skipping (saved for later)")
            skipped_missing += 1
            continue

        o_core: list[str] = []
        o_color: list[str] = []
        t = text.get(name, {})

        cur_mode = _current_mode_name(live[name])
        want_mode = cfg.get("mode")
        if want_mode and cur_mode != want_mode:
            o_core.append(f"output.{name}.mode.{want_mode}")

        if cfg.get("apply_scale") and cfg.get("scale") is not None:
            try:
                cur_scale = float(live[name].get("scale", 1))
                want_scale = float(cfg["scale"])
                if abs(cur_scale - want_scale) > 1e-3:
                    scale_str = str(int(want_scale)) if want_scale.is_integer() else f"{want_scale:g}"
                    o_core.append(f"output.{name}.scale.{scale_str}")
            except (TypeError, ValueError):
                pass

        vrr_field = t.get("vrr", "")
        want_vrr = cfg.get("vrr")
        if want_vrr in ("never", "automatic", "always"):
            if _capable(vrr_field):
                if vrr_field.strip().lower() != want_vrr:
                    o_core.append(f"output.{name}.vrrpolicy.{want_vrr}")
            elif verbose:
                _info(f"{name}: VRR requested ({want_vrr}) but monitor is '{vrr_field or 'unknown'}' — skipping")

        hdr_field = t.get("hdr", "")
        want_hdr = bool(cfg.get("hdr"))
        if want_hdr:
            if _capable(hdr_field):
                if hdr_field.strip().lower() != "enabled":
                    o_color.append(f"output.{name}.hdr.enable")
            else:
                _warn(f"{name}: HDR requested but monitor reports '{hdr_field or 'unknown'}' — skipping HDR step")

        wcg_field = t.get("wide_color_gamut", "")
        if bool(cfg.get("wcg")):
            if _capable(wcg_field) and wcg_field.strip().lower() != "enabled":
                o_color.append(f"output.{name}.wcg.enable")

        rgb_field = t.get("rgbrange", "")
        want_rgb = cfg.get("rgbrange")
        if want_rgb in ("full", "limited", "automatic") and _capable(rgb_field):
            if rgb_field.strip().lower() != want_rgb:
                o_color.append(f"output.{name}.rgbrange.{want_rgb}")

        cp_field = t.get("color_power_preference", "")
        want_cp = cfg.get("color_power")
        if want_cp in ("preferAccuracy", "preferEfficiency") and _capable(cp_field):
            if _parse_color_power(cp_field) != want_cp:
                o_color.append(f"output.{name}.colorPowerTradeoff.{want_cp}")

        if not o_core and not o_color and verbose:
            _info(f"{name}: already at baseline — no change")

        core_kargs.extend(o_core)
        color_kargs.extend(o_color)

    return core_kargs, color_kargs, skipped_missing


def _commit_kscreen_args(core_kargs: list[str], color_kargs: list[str]) -> bool:
    all_kargs = core_kargs + color_kargs
    if not all_kargs:
        return True
    rc, _out, err = _run_kscreen(all_kargs)
    if rc == 0:
        _ok("display settings applied atomically: " + " ".join(all_kargs))
        return True

    _warn(f"atomic kscreen-doctor apply rejected ({err.strip()}); committing core mode/scale/vrr first")
    ok_any = True
    if core_kargs:
        rc2, _out2, err2 = _run_kscreen(core_kargs)
        if rc2 == 0:
            _ok("core display settings applied: " + " ".join(core_kargs))
        else:
            _warn(f"core atomic commit rejected ({err2.strip()}); retrying per-arg")
            ok_any = False
            for arg in core_kargs:
                rc3, _, err3 = _run_kscreen([arg])
                if rc3 == 0:
                    _ok(f"applied: {arg}")
                    ok_any = True
                else:
                    _warn(f"rejected {arg}: {err3.strip()}")

    for arg in color_kargs:
        rc_c, _, err_c = _run_kscreen([arg])
        if rc_c == 0:
            _ok(f"color option applied: {arg}")
        else:
            _info(f"color option unsupported/skipped ({arg}): {err_c.strip()}")
    return ok_any


# ─── Commands ──────────────────────────────────────────────────────

def cmd_snapshot(_args) -> int:
    if not _have_kscreen_doctor():
        _warn("kscreen-doctor missing — cannot snapshot")
        return 2
    data = _snapshot_current()
    if not data["outputs"]:
        _warn("no connected outputs — refusing to write empty baseline")
        return 2
    _save_baseline(data)
    _ok(f"wrote baseline: {_baseline_path()} ({len(data['outputs'])} output(s))")
    for name, cfg in data["outputs"].items():
        _info(
            f"    {name}: mode={cfg['mode']} scale={cfg['scale']} vrr={cfg['vrr']} "
            f"hdr={cfg['hdr']} wcg={cfg['wcg']} rgb={cfg['rgbrange']} color={cfg['color_power']}"
        )
    return 0


def cmd_show(_args) -> int:
    data = _load_baseline()
    if data is None:
        _info(f"no baseline at {_baseline_path()}")
        return 1
    print(json.dumps(data, indent=2, sort_keys=True))
    return 0


def cmd_reset(_args) -> int:
    bp = _baseline_path()
    if bp.exists():
        bp.unlink()
        _ok(f"removed {bp}")
    else:
        _info("no baseline file to remove")
    return 0


def cmd_apply(args) -> int:
    if not _have_kscreen_doctor():
        _warn("kscreen-doctor missing — skipping baseline apply")
        return 0
    if _keep_display_marker().exists():
        _info("keep-display-settings marker present — skipping baseline apply")
        return 0
    data = _load_baseline()
    if data is None:
        _info(f"no baseline at {_baseline_path()} — run with --snapshot or --autoconfigure first")
        return 0

    # Auto-sync if user updated Display Configuration in KDE System Settings AFTER last snapshot
    bp = _baseline_path()
    if not getattr(args, "force", False) and bp.is_file():
        newest_ks = _newest_kscreen_mtime()
        if newest_ks > bp.stat().st_mtime + 10.0:
            _info("KScreen config updated in System Settings since last snapshot — refreshing baseline to preserve your changes")
            try:
                return cmd_snapshot(args)
            except Exception as e:
                _warn(f"could not refresh baseline from live session: {e}")
                return 0

    cur_mid = _machine_id()
    base_mid = data.get("machine_id", "")
    if cur_mid and base_mid and cur_mid != base_mid:
        _warn(f"baseline machine-id mismatch (this={cur_mid[:8]}… baseline={base_mid[:8]}…); applying anyway")

    try:
        j = _get_json()
    except RuntimeError as e:
        _warn(str(e))
        return 0
    live = {o["name"]: o for o in j.get("outputs", []) if o.get("connected")}
    text = _get_text_outputs()

    core_kargs, color_kargs, skipped_missing = _build_kscreen_args_for_config(
        data.get("outputs", {}), live, text, verbose=bool(getattr(args, "verbose", False))
    )
    _commit_kscreen_args(core_kargs, color_kargs)

    if skipped_missing and getattr(args, "verbose", False):
        _info(f"{skipped_missing} output(s) in baseline are not currently connected")
    return 0


def cmd_autoconfigure(args) -> int:
    if getattr(args, "if_unconfigured", False):
        existing_kscreen = _has_existing_kscreen_config()
        preserve = (
            _keep_display_marker().exists()
            or _preserved_marker().exists()
            or _done_marker().exists()
            or (existing_kscreen and not _armed_marker().exists())
        )
        if preserve:
            _state_dir().mkdir(parents=True, exist_ok=True)
            if not _done_marker().exists():
                _preserved_marker().touch()
            if not _baseline_path().is_file() and _have_kscreen_doctor() and not getattr(args, "dry_run", False):
                try:
                    cmd_snapshot(args)
                except Exception:
                    pass
            _info("existing display configuration detected — preserving current working monitor settings untouched")
            return 0

    if not _have_kscreen_doctor():
        _warn("kscreen-doctor missing — skipping display autoconfigure")
        return 0

    try:
        j = _get_json()
    except RuntimeError as e:
        _warn(f"kscreen-doctor unavailable ({e}) — skipping display autoconfigure")
        return 0

    text = _get_text_outputs()
    gpu_info = detect_gpu_info()
    edid_info = detect_edid_info()
    is_laptop = _is_laptop_chassis()
    is_vm = gpu_info.get("tier") == "vm"

    plan = plan_autoconfigure(j, text, gpu_info, edid_info, is_laptop=is_laptop, is_vm=is_vm)
    if not plan["outputs"]:
        _warn("no connected outputs detected — nothing to autoconfigure")
        return 0

    _info(
        f"GPU={gpu_info.get('model')} (tier={gpu_info.get('tier')}, "
        f"heads={plan['total_heads']}/{gpu_info.get('max_heads')}, "
        f"pixel_rate={plan['total_px_rate'] / 1e9:.2f} Gpx/s, hero={plan['hero']})"
    )
    for name, cfg in plan["outputs"].items():
        _info(
            f"  [{cfg['role']}] {name}: mode={cfg['mode']} scale={cfg['scale']} "
            f"vrr={cfg['vrr']} hdr={cfg['hdr']} wcg={cfg['wcg']} "
            f"rgb={cfg['rgbrange']} color={cfg['color_power']} (heads={cfg['heads']})"
        )

    if getattr(args, "dry_run", False):
        print(json.dumps(plan, indent=2, sort_keys=True))
        return 0

    live = {o["name"]: o for o in j.get("outputs", []) if o.get("connected")}
    core_kargs, color_kargs, _ = _build_kscreen_args_for_config(
        plan["outputs"], live, text, verbose=bool(getattr(args, "verbose", False))
    )
    _commit_kscreen_args(core_kargs, color_kargs)

    # Persist snapshot to kscreen-baseline.json and update one-shot markers
    try:
        cmd_snapshot(args)
    except Exception:
        # Fallback: save planned config directly
        clean_outputs = {
            name: {k: v for k, v in cfg.items() if k not in ("role", "heads", "px_rate", "apply_scale")}
            for name, cfg in plan["outputs"].items()
        }
        _save_baseline({
            "machine_id": _machine_id(),
            "snapshot_date": _dt.datetime.now().isoformat(timespec="seconds"),
            "outputs": clean_outputs,
        })

    _state_dir().mkdir(parents=True, exist_ok=True)
    if _armed_marker().exists():
        try:
            _armed_marker().unlink()
        except OSError:
            pass
    _done_marker().touch()
    (_state_dir() / "scale-managed").touch()
    return 0


def _toggle_hdr(name: str, enable: bool) -> int:
    if not _have_kscreen_doctor():
        _warn("kscreen-doctor missing")
        return 2
    text = _get_text_outputs()
    if name not in text:
        _warn(f"output {name!r} not found (run `kscreen-doctor -o` to list)")
        return 2
    hdr_field = text[name].get("hdr", "")
    if enable and not _capable(hdr_field):
        _warn(f"{name}: HDR field is '{hdr_field or 'unknown'}' — this monitor does not advertise HDR")
        return 2
    verb = "enable" if enable else "disable"
    rc, _out, err = _run_kscreen([f"output.{name}.hdr.{verb}"])
    if rc != 0:
        _warn(f"kscreen-doctor failed: {err.strip()}")
        return rc
    _ok(f"{name}: HDR {verb}d")

    data = _load_baseline()
    if data is not None and name in data.get("outputs", {}):
        data["outputs"][name]["hdr"] = enable
        _save_baseline(data)
        _ok(f"baseline updated: {name}.hdr = {enable}")
    return 0


def cmd_enable_hdr(args) -> int:
    return _toggle_hdr(args.output, enable=True)


def cmd_disable_hdr(args) -> int:
    return _toggle_hdr(args.output, enable=False)


# ─── Self-tests ────────────────────────────────────────────────────

def _mk_modes(w: int, h: int, rates: list[float]) -> list[dict]:
    return [
        {"id": str(i + 1), "name": f"{w}x{h}@{rr}", "size": {"width": w, "height": h}, "refreshRate": rr}
        for i, rr in enumerate(rates)
    ]


def cmd_selftest() -> int:
    # 1. RTX 3080 Ti + 32" 4K 240Hz Alienware OLED (center) + 2x 27" 1440p 240Hz IPS sides
    gpu_3080ti = _classify_gpu("nvidia", "NVIDIA GeForce RTX 3080 Ti", is_vm=False)
    rig_json = {
        "outputs": [
            {
                "name": "DP-1", "connected": True, "enabled": True, "scale": 1, "priority": 2,
                "pos": {"x": 0, "y": 0}, "sizeMm": {"width": 597, "height": 336},
                "currentModeId": "1",
                "modes": _mk_modes(2560, 1440, [60.0, 120.0, 143.998, 165.0, 239.99]),
            },
            {
                "name": "DP-2", "connected": True, "enabled": True, "scale": 1, "priority": 1,
                "pos": {"x": 2560, "y": 0}, "sizeMm": {"width": 700, "height": 395},
                "currentModeId": "1",
                "modes": _mk_modes(3840, 2160, [60.0, 120.0, 144.0, 239.99]),
            },
            {
                "name": "DP-3", "connected": True, "enabled": True, "scale": 1, "priority": 3,
                "pos": {"x": 6400, "y": 0}, "sizeMm": {"width": 597, "height": 336},
                "currentModeId": "1",
                "modes": _mk_modes(2560, 1440, [60.0, 120.0, 143.998, 165.0, 239.99]),
            },
        ]
    }
    rig_text = {
        "DP-1": {"vrr": "Automatic", "hdr": "disabled", "peak_brightness": "400 nits",
                 "wide_color_gamut": "disabled", "rgbrange": "Limited",
                 "color_power_preference": "prefer efficiency and performance"},
        "DP-2": {"vrr": "Automatic", "hdr": "disabled", "peak_brightness": "1000 nits",
                 "wide_color_gamut": "disabled", "rgbrange": "Full",
                 "color_power_preference": "prefer efficiency and performance"},
        "DP-3": {"vrr": "Automatic", "hdr": "disabled", "peak_brightness": "400 nits",
                 "wide_color_gamut": "disabled", "rgbrange": "Limited",
                 "color_power_preference": "prefer efficiency and performance"},
    }
    rig_edid = {"DP-1": "LG 27GR83Q", "DP-2": "DELL AW3225QF", "DP-3": "LG 27GR83Q"}
    p1 = plan_autoconfigure(rig_json, rig_text, gpu_3080ti, rig_edid, is_laptop=False, is_vm=False)
    assert p1["hero"] == "DP-2", f"expected hero DP-2, got {p1['hero']}"
    o2 = p1["outputs"]["DP-2"]
    assert o2["mode"] == "3840x2160@240", f"expected 3840x2160@240, got {o2['mode']}"
    assert o2["hdr"] is False and o2["wcg"] is False
    assert o2["rgbrange"] == "full" and o2["color_power"] == "preferEfficiency"
    assert o2["scale"] == 1.0
    for side in ("DP-1", "DP-3"):
        os_cfg = p1["outputs"][side]
        assert os_cfg["mode"] == "2560x1440@120", f"{side}: expected 2560x1440@120, got {os_cfg['mode']}"
        assert os_cfg["hdr"] is False and os_cfg["vrr"] == "never"
        assert os_cfg["rgbrange"] == "full" and os_cfg["scale"] == 1.0
    assert p1["total_heads"] == 4, f"expected 4 heads, got {p1['total_heads']}"
    assert p1["total_px_rate"] <= 3.15e9, f"pixel rate over budget: {p1['total_px_rate']}"
    print("  [PASS] Test 1 (RTX 3080 Ti 3-monitor): 4K@240 OLED SDR center + 2x 1440p@120 SDR sides, all scale=1.0 (4/4 heads, 2.87 Gpx/s)")

    # 2. Strict preservation of existing working KScreen config (--autoconfigure --if-unconfigured)
    with tempfile.TemporaryDirectory(prefix="ks-preserve-") as td:
        root = Path(td)
        env_backup = {k: os.environ.get(k) for k in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME")}
        orig_run = globals()["_run_kscreen"]
        mutating_calls: list[list[str]] = []

        def _spy_kscreen(kargs: list[str]):
            if any(a.startswith("output.") for a in kargs):
                mutating_calls.append(kargs)
            return 1, "", "no live display"

        try:
            os.environ["XDG_CONFIG_HOME"] = str(root / "cfg")
            os.environ["XDG_STATE_HOME"] = str(root / "state")
            os.environ["XDG_DATA_HOME"] = str(root / "data")
            (root / "data" / "kscreen").mkdir(parents=True)
            (root / "data" / "kscreen" / "existing_topology_hash").write_text('[{"enabled":true}]')
            globals()["_run_kscreen"] = _spy_kscreen
            rc = cmd_autoconfigure(argparse.Namespace(if_unconfigured=True, dry_run=False, verbose=False))
            assert rc == 0
            assert not mutating_calls, f"expected 0 kscreen-doctor mutations, got {mutating_calls}"
            assert _preserved_marker().exists(), "expected display-preserved marker"
        finally:
            globals()["_run_kscreen"] = orig_run
            for k, v in env_backup.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
    print("  [PASS] Test 2 (existing setup preservation): 0 kscreen-doctor mutations & display-preserved created")

    # 2b. Strict preservation of Plasma 6.3 Wayland kwinoutputconfig.json (empty ~/.local/share/kscreen)
    with tempfile.TemporaryDirectory(prefix="ks-preserve-kwin-") as td:
        root = Path(td)
        env_backup = {k: os.environ.get(k) for k in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME")}
        orig_run = globals()["_run_kscreen"]
        mutating_calls = []

        def _spy_kscreen_kw(kargs: list[str]):
            if any(a.startswith("output.") for a in kargs):
                mutating_calls.append(kargs)
            return 1, "", "no live display"

        try:
            os.environ["XDG_CONFIG_HOME"] = str(root / "cfg")
            os.environ["XDG_STATE_HOME"] = str(root / "state")
            os.environ["XDG_DATA_HOME"] = str(root / "data")
            (root / "cfg").mkdir(parents=True)
            (root / "cfg" / "kwinoutputconfig.json").write_text('[{"name":"outputs","data":[{"connectorName":"DP-1"}]}]')
            globals()["_run_kscreen"] = _spy_kscreen_kw
            rc = cmd_autoconfigure(argparse.Namespace(if_unconfigured=True, dry_run=False, verbose=False))
            assert rc == 0
            assert not mutating_calls, f"expected 0 kscreen-doctor mutations, got {mutating_calls}"
            assert _preserved_marker().exists(), "expected display-preserved marker for kwinoutputconfig.json"
        finally:
            globals()["_run_kscreen"] = orig_run
            for k, v in env_backup.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
    print("  [PASS] Test 2b (Plasma 6.3 Wayland kwinoutputconfig.json preservation): 0 mutations & display-preserved created")

    # 3. Dual-monitor RTX 3080 Ti (4K@240 OLED + 1x 1440p@240)
    dual_json = {"outputs": [rig_json["outputs"][1], rig_json["outputs"][0]]}
    p3 = plan_autoconfigure(dual_json, rig_text, gpu_3080ti, rig_edid, is_laptop=False, is_vm=False)
    assert p3["outputs"]["DP-2"]["mode"] == "3840x2160@240"
    assert p3["outputs"]["DP-1"]["mode"] == "2560x1440@240", f"expected 2560x1440@240, got {p3['outputs']['DP-1']['mode']}"
    assert p3["total_heads"] == 3
    print("  [PASS] Test 3 (dual-monitor RTX 3080 Ti): 4K@240 OLED + 1440p@240 both full Hz (3/4 heads)")

    # 4. Single-panel Intel iGPU Laptop (T14 1920x1200@60)
    gpu_intel = _classify_gpu("intel", "Intel Iris Xe Graphics", is_vm=False)
    t14_json = {
        "outputs": [{
            "name": "eDP-1", "connected": True, "enabled": True, "scale": 1, "priority": 1,
            "sizeMm": {"width": 302, "height": 189}, "currentModeId": "1",
            "modes": _mk_modes(1920, 1200, [60.0]),
        }]
    }
    t14_text = {"eDP-1": {"vrr": "Automatic", "hdr": "incapable", "wide_color_gamut": "incapable",
                          "rgbrange": "Full", "color_power_preference": "prefer accuracy"}}
    p4 = plan_autoconfigure(t14_json, t14_text, gpu_intel, {}, is_laptop=True, is_vm=False)
    assert p4["outputs"]["eDP-1"]["mode"] == "1920x1200@60"
    assert p4["outputs"]["eDP-1"]["vrr"] == "automatic"
    assert p4["outputs"]["eDP-1"]["color_power"] == "preferEfficiency"
    print("  [PASS] Test 4 (Intel iGPU laptop): 1920x1200@60, VRR=automatic, preferEfficiency")

    # 5. KVM Virtual Machine
    gpu_vm = _classify_gpu("vm", "Virtio GPU", is_vm=True)
    vm_json = {
        "outputs": [{
            "name": "Virtual-1", "connected": True, "enabled": True, "scale": 1, "priority": 1,
            "currentModeId": "1", "modes": _mk_modes(1920, 1080, [60.0]),
        }]
    }
    p5 = plan_autoconfigure(vm_json, {}, gpu_vm, {}, is_laptop=False, is_vm=True)
    assert p5["outputs"]["Virtual-1"]["mode"] == "1920x1080@60"
    assert p5["outputs"]["Virtual-1"]["hdr"] is False
    assert p5["outputs"]["Virtual-1"]["wcg"] is False
    assert p5["outputs"]["Virtual-1"]["vrr"] is None
    print("  [PASS] Test 5 (KVM VM): 1920x1080@60 untouched, HDR/WCG/VRR disabled")

    print("[PASS] kscreen-baseline.py selftest passed!")
    return 0


# ─── Argparse plumbing ─────────────────────────────────────────────

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kscreen-baseline",
        description="Apply, snapshot, or GPU-autoconfigure Plasma 6 multi-monitor display settings.",
    )
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("action", nargs="?", default="apply", choices=["apply"],
                      help="apply saved baseline (default)")
    mode.add_argument("--snapshot", action="store_true",
                      help="snapshot current display state to kscreen-baseline.json")
    mode.add_argument("--show", action="store_true",
                      help="print current baseline JSON")
    mode.add_argument("--reset", action="store_true",
                      help="delete baseline file")
    mode.add_argument("--autoconfigure", "--auto", dest="autoconfigure", action="store_true",
                      help="compute and apply optimal flicker-free multi-monitor settings for GPU")
    mode.add_argument("--enable-hdr", metavar="OUTPUT", dest="enable_hdr",
                      help="enable HDR on OUTPUT and persist to baseline")
    mode.add_argument("--disable-hdr", metavar="OUTPUT", dest="disable_hdr",
                      help="disable HDR on OUTPUT and persist to baseline")
    mode.add_argument("--selftest", action="store_true",
                      help="run deterministic multi-monitor planner & preservation self-tests")
    p.add_argument("--if-unconfigured", action="store_true",
                   help="with --autoconfigure: never touch existing working KScreen configs")
    p.add_argument("--dry-run", action="store_true",
                   help="with --autoconfigure: print planned settings without changing displays")
    p.add_argument("--force", action="store_true",
                   help="with apply: apply baseline even if System Settings was modified more recently")
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.selftest:
        return cmd_selftest()
    if args.snapshot:
        return cmd_snapshot(args)
    if args.show:
        return cmd_show(args)
    if args.reset:
        return cmd_reset(args)
    if args.autoconfigure:
        return cmd_autoconfigure(args)
    if args.enable_hdr:
        args.output = args.enable_hdr
        return cmd_enable_hdr(args)
    if args.disable_hdr:
        args.output = args.disable_hdr
        return cmd_disable_hdr(args)
    return cmd_apply(args)


if __name__ == "__main__":
    sys.exit(main())
