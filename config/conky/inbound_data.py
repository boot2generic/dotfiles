#!/usr/bin/env python3
"""
inbound_data.py — External probe, port-scan, SSH brute-force, TCP SYN-RECV,
and LAN ARP-spoof detector.

Combines:
  1. Zero-arg privileged `/usr/local/lib/dotfiles/net-defense-probe` (UFW BLOCK
     kernel logs + sshd failed auth / banner grabs over the last 15 minutes).
  2. Unprivileged live kernel/LAN introspection (always works without root):
       - `ip neigh` duplicate-MAC ARP spoofing & default-gateway MAC flip check
       - `/proc/net/tcp` + `/proc/net/tcp6` live `TCP_SYN_RECV` half-open probes
  3. Optional `DOTFILES_INBOUND_FIXTURE` JSON path for deterministic testing.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

try:
    import threat_intel as _ti
except Exception:
    _ti = None  # type: ignore

C_OK   = "${color2}"
C_WARN = "${color3}"
C_BAD  = "${color5}"
C_DIM  = "${color4}"
C_RST  = "${color}"

_SENSITIVE_PORTS = {22, 23, 139, 445, 2375, 3306, 3389, 5432, 5900, 5985, 6379, 8006, 8080}


def _state_dir(state_dir: str | None = None) -> Path:
    if state_dir:
        d = Path(state_dir)
    else:
        xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip() or f"/run/user/{os.getuid()}"
        d = Path(xdg) / "conky"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _is_lan_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr.strip("[]").split("%", 1)[0])
        return ip.is_private and not ip.is_loopback
    except ValueError:
        return False


def _fmt_ago(ts: float, now: float) -> str:
    if ts <= 0:
        return "now"
    d = max(0, int(now - ts))
    if d < 60:
        return f"{d}s"
    if d < 3600:
        return f"{d // 60}m"
    return f"{d // 3600}h"


def _scan_syn_recv() -> list[dict]:
    """Decode live TCP_SYN_RECV (state 03) half-open sockets from /proc/net/tcp*."""
    hits: dict[str, dict] = {}
    for path, is_v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        try:
            lines = Path(path).read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
        except OSError:
            continue
        for ln in lines:
            parts = ln.split()
            if len(parts) < 4 or parts[3].upper() != "03":
                continue
            try:
                lport = int(parts[1].split(":")[1], 16)
                rhex = parts[2].split(":")[0]
                if not is_v6 and len(rhex) == 8:
                    ip = socket.inet_ntoa(struct.pack("<L", int(rhex, 16)))
                elif is_v6 and len(rhex) == 32:
                    raw = b"".join(struct.pack("<L", int(rhex[i:i + 8], 16)) for i in range(0, 32, 8))
                    ip = socket.inet_ntop(socket.AF_INET6, raw)
                else:
                    continue
            except Exception:
                continue
            rec = hits.setdefault(ip, {"ip": ip, "hits": 0, "ports": set()})
            rec["hits"] += 1
            if lport > 0:
                rec["ports"].add(lport)
    return [
        {"ip": r["ip"], "hits": r["hits"], "ports": sorted(r["ports"])[:20]}
        for r in hits.values()
    ]


def _check_arp(sdir: Path, neigh_override: str | None = None,
               gw_override: tuple[str, str] | None = None) -> list[dict]:
    """Detect duplicate MACs (ARP spoofing) and default-gateway MAC flips."""
    alerts: list[dict] = []
    gw_iface = gw_ip = ""
    if gw_override is not None:
        gw_iface, gw_ip = gw_override
    else:
        try:
            rt = subprocess.check_output(
                ["ip", "-o", "-4", "route", "show", "default"],
                stderr=subprocess.DEVNULL, text=True, timeout=2,
            )
            m = re.search(r"via\s+([0-9.]+)\s+dev\s+(\S+)", rt)
            if m:
                gw_ip, gw_iface = m.group(1), m.group(2)
        except Exception:
            pass

    if neigh_override is not None:
        nout = neigh_override
    else:
        try:
            nout = subprocess.check_output(
                ["ip", "-4", "neigh", "show"],
                stderr=subprocess.DEVNULL, text=True, timeout=2,
            )
        except Exception:
            nout = ""

    mac_to_ips: dict[tuple[str, str], list[str]] = {}
    gw_mac = ""
    for ln in nout.splitlines():
        parts = ln.split()
        if "lladdr" not in parts:
            continue
        state = parts[-1].upper()
        if state in ("FAILED", "INCOMPLETE"):
            continue
        ip = parts[0]
        try:
            dev = parts[parts.index("dev") + 1]
            mac = parts[parts.index("lladdr") + 1].lower()
        except (ValueError, IndexError):
            continue
        if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            continue
        mac_to_ips.setdefault((dev, mac), []).append(ip)
        if dev == gw_iface and ip == gw_ip:
            gw_mac = mac

    # 1. Duplicate MAC across two distinct IPv4 hosts on same interface
    for (dev, mac), ips in mac_to_ips.items():
        uniq = sorted(set(ips))
        if len(uniq) >= 2:
            alerts.append({
                "ip": uniq[0],
                "is_lan": True,
                "kind": "ARP-SPOOF",
                "hits": len(uniq),
                "ports": [],
                "last_ago": "now",
                "sev": "bad",
                "detail": f"Duplicate MAC {mac} on {dev} claimed by {', '.join(uniq)}",
                "cmd": "ip neigh show",
            })

    # 2. Default-gateway MAC address changed mid-session
    if gw_iface and gw_ip and gw_mac:
        gw_f = sdir / "gw-arp.json"
        key = f"{gw_iface}:{gw_ip}"
        saved: dict[str, str] = {}
        try:
            saved = json.loads(gw_f.read_text(encoding="utf-8"))
        except Exception:
            saved = {}
        old_mac = saved.get(key)
        if old_mac and old_mac != gw_mac:
            alerts.append({
                "ip": gw_ip,
                "is_lan": True,
                "kind": "ARP-SPOOF",
                "hits": 1,
                "ports": [],
                "last_ago": "now",
                "sev": "bad",
                "detail": f"Gateway {gw_ip} ({gw_iface}) MAC flipped {old_mac} → {gw_mac}",
                "cmd": "ip neigh show",
            })
        elif not old_mac:
            saved[key] = gw_mac
            try:
                _atomic_write(gw_f, json.dumps(saved))
            except OSError:
                pass
    return alerts


def _get_probe(sdir: Path, fixture_path: str | None = None) -> dict:
    fpath = fixture_path or os.environ.get("DOTFILES_INBOUND_FIXTURE", "").strip()
    if fpath:
        try:
            return json.loads(Path(fpath).read_text(encoding="utf-8"))
        except Exception:
            return {}

    now = time.time()
    cache_f = sdir / "net-defense-probe.json"
    deny_f = sdir / "net-defense-denied"
    try:
        if cache_f.exists() and (now - cache_f.stat().st_mtime) < 6:
            return json.loads(cache_f.read_text(encoding="utf-8"))
    except Exception:
        pass

    helper = Path("/usr/local/lib/dotfiles/net-defense-probe")
    data: dict = {}
    if helper.is_file() and os.access(helper, os.X_OK):
        denied_recently = False
        try:
            if deny_f.exists() and (now - deny_f.stat().st_mtime) < 300:
                denied_recently = True
        except OSError:
            pass
        if not denied_recently:
            try:
                r = subprocess.run(
                    ["sudo", "-n", str(helper)],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    text=True, timeout=4,
                )
                if r.returncode == 0 and r.stdout:
                    data = json.loads(r.stdout)
                else:
                    try:
                        _atomic_write(deny_f, str(int(now)))
                    except OSError:
                        pass
            except Exception:
                pass
    if data:
        try:
            _atomic_write(cache_f, json.dumps(data))
        except OSError:
            pass
    return data


def collect(state_dir: str | None = None, fixture_path: str | None = None) -> dict:
    """Return structured inbound probe / scan / brute-force / ARP-spoof report."""
    sdir = _state_dir(state_dir)
    now = time.time()
    probe = _get_probe(sdir, fixture_path=fixture_path)

    arp_alerts = _check_arp(
        sdir,
        neigh_override=probe.get("neigh_text"),
        gw_override=tuple(probe["gw"]) if isinstance(probe.get("gw"), list) and len(probe["gw"]) == 2 else None,
    )
    syn_hits = probe.get("syn_recv") if "syn_recv" in probe else _scan_syn_recv()

    ufw_blocks = probe.get("ufw_blocks") or []
    ssh_probes = probe.get("ssh_probes") or []
    ufw_active = bool(probe.get("ufw_active", False))

    sources: list[dict] = list(arp_alerts)
    total_blocked = 0
    total_ssh = 0

    by_ip: dict[str, dict] = {}
    for b in ufw_blocks:
        ip = str(b.get("ip", "?"))
        hits = int(b.get("hits", 0) or 0)
        ports = [int(p) for p in (b.get("ports") or []) if str(p).isdigit()]
        ts = float(b.get("last_ts", 0) or 0)
        total_blocked += hits
        rec = by_ip.setdefault(ip, {"ip": ip, "hits": 0, "ssh_hits": 0, "syn_hits": 0, "ports": set(), "last_ts": 0.0})
        rec["hits"] += hits
        rec["ports"].update(ports)
        rec["last_ts"] = max(rec["last_ts"], ts)

    for s in ssh_probes:
        ip = str(s.get("ip", "?"))
        hits = int(s.get("hits", 0) or 0)
        ts = float(s.get("last_ts", 0) or 0)
        total_ssh += hits
        rec = by_ip.setdefault(ip, {"ip": ip, "hits": 0, "ssh_hits": 0, "syn_hits": 0, "ports": set(), "last_ts": 0.0})
        rec["ssh_hits"] += hits
        rec["ports"].add(22)
        rec["last_ts"] = max(rec["last_ts"], ts)

    for syn in syn_hits:
        ip = str(syn.get("ip", "?"))
        hits = int(syn.get("hits", 0) or 0)
        ports = [int(p) for p in (syn.get("ports") or []) if str(p).isdigit()]
        rec = by_ip.setdefault(ip, {"ip": ip, "hits": 0, "ssh_hits": 0, "syn_hits": 0, "ports": set(), "last_ts": 0.0})
        rec["syn_hits"] += hits
        rec["ports"].update(ports)
        rec["last_ts"] = max(rec["last_ts"], now)

    for ip, rec in by_ip.items():
        ports = sorted(rec["ports"])
        is_lan = _is_lan_ip(ip)
        tot = rec["hits"] + rec["ssh_hits"] + rec["syn_hits"]
        if rec["syn_hits"] >= 5:
            kind, sev = "SYN-FLOOD", "bad"
        elif len(ports) >= 4:
            kind, sev = "SCAN", "bad"
        elif rec["ssh_hits"] >= 3:
            kind, sev = "SSH-BRUTE", "bad"
        elif rec["ssh_hits"] > 0:
            kind, sev = "SSH-PROBE", "warn"
        elif is_lan and (set(ports) & _SENSITIVE_PORTS) and tot >= 2:
            kind, sev = "PROBE", "bad"
        else:
            kind, sev = "BLOCK", "warn"

        ti_hit = _ti.lookup_ip(ip) if (_ti is not None and not is_lan) else None
        if ti_hit is not None and int(ti_hit.get("tier", 3)) == 1:
            sev = "bad"
        ti_badge = str(ti_hit["badge"]) if ti_hit else ""
        disp_kind = kind
        if ti_badge:
            short_tag = ti_badge.replace("[TI:", "[").replace("!]", "]")
            disp_kind = f"{kind}{short_tag}"

        port_str = ",".join(str(p) for p in ports[:8]) + ("…" if len(ports) > 8 else "")
        scope = "LAN host" if is_lan else "External host"
        detail_parts = [f"{scope} {ip} — {disp_kind}"]
        if ti_hit is not None:
            detail_parts.append(
                f"Threat intel: {ti_hit['badge']} {ti_hit['desc']} (matched {ti_hit['matched']})"
            )
        if rec["hits"]:
            detail_parts.append(f"UFW blocked: {rec['hits']} pkt(s) on ports [{port_str or 'n/a'}]")
        if rec["ssh_hits"]:
            detail_parts.append(f"SSH auth/banner failures: {rec['ssh_hits']} attempt(s)")
        if rec["syn_hits"]:
            detail_parts.append(f"Live SYN_RECV half-open: {rec['syn_hits']} socket(s)")
        import shlex as _shlex
        cmd_ip = _shlex.quote(str(ip))
        sources.append({
            "ip": ip,
            "is_lan": is_lan,
            "kind": disp_kind,
            "threat_badge": ti_badge or None,
            "hits": tot,
            "ports": ports[:12],
            "ports_str": port_str,
            "last_ago": _fmt_ago(rec["last_ts"], now),
            "sev": sev,
            "detail": "\n".join(detail_parts),
            "cmd": f"sudo ufw insert 1 deny from {cmd_ip}",
        })

    sources.sort(key=lambda x: (0 if x["sev"] == "bad" else 1, -x["hits"], x["ip"]))
    sources = sources[:8]

    arp_status = "SPOOF!" if arp_alerts else "clean"
    if any(s["sev"] == "bad" for s in sources):
        sev = "bad"
    elif sources:
        sev = "warn"
    else:
        sev = "ok"

    if not sources:
        ufw_tag = "UFW armed" if ufw_active else "LAN/SYN live"
        summary_text = f"  ● 0 probes (15m)  ·  ARP clean  ·  {ufw_tag}"
    else:
        n_scans = sum(1 for s in sources if str(s.get("kind", "")).startswith("SCAN"))
        n_lan = sum(1 for s in sources if s["is_lan"])
        n_ti = sum(1 for s in sources if s.get("threat_badge"))
        bits = [f"{len(sources)} source(s) (15m)"]
        if n_scans:
            bits.append(f"{n_scans} scan")
        if n_ti:
            bits.append(f"{n_ti} known-bad")
        if total_ssh:
            bits.append(f"{total_ssh} ssh-fail")
        if total_blocked:
            bits.append(f"{total_blocked} ufw-blk")
        if n_lan:
            bits.append(f"{n_lan} LAN!")
        if arp_alerts:
            bits.append("ARP SPOOF!")
        summary_text = ("  ⚠ " if sev == "bad" else "  ● ") + "  ·  ".join(bits)

    try:
        import seclog
        if sev == "bad":
            seclog.note("inbound_probe", "bad", summary_text.strip(),
                        {"sources": sources[:5]}, dedup=f"inbound:{len(sources)}:{sources[0]['ip']}")
        elif sev == "ok":
            seclog.note("inbound_probe", "ok", "no inbound probes")
    except Exception:
        pass

    return {
        "sev": sev,
        "summary_text": summary_text,
        "blocked_15m": total_blocked,
        "ssh_fails_15m": total_ssh,
        "arp_status": arp_status,
        "ufw_active": ufw_active,
        "sources": sources,
    }


def _ce(val: object) -> str:
    s = str(val if val is not None else "").replace("\r", " ").replace("\n", " ").replace("\x00", "")
    return "".join(c if c.isprintable() else "?" for c in s).replace("$", "$$").replace("#", "\\#")


def render_conky(data: dict) -> str:
    col = {"bad": C_BAD, "warn": C_WARN, "ok": C_OK}.get(data.get("sev", "ok"), C_DIM)
    lines = [f"{col}{_ce(data.get('summary_text', ''))}{C_RST}"]
    for s in (data.get("sources") or [])[:4]:
        scol = C_BAD if s["sev"] == "bad" else C_WARN
        lan_tag = "[LAN!] " if s.get("is_lan") else ""
        pts = f" :{_ce(s['ports_str'])}" if s.get("ports_str") else ""
        lines.append(
            f"{scol}   ▸ {lan_tag}{_ce(str(s['kind']).ljust(9))} {_ce(str(s['ip']).ljust(16))} "
            f"{_ce(s['hits'])}×{pts} ({_ce(s['last_ago'])}){C_RST}"
        )
    return "\n".join(lines)


def main() -> int:
    print(render_conky(collect()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
