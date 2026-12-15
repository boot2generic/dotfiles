#!/usr/bin/env python3
"""
allowlists_data.py — Live LAN & USB allowlist + tamper-proof ledger feed for
Plasma `org.dotfiles.securitypanel`, i3 Conky, `sectop` TUI, and `health.py`.

Consumes the root-verified `allowlists` payload from `/usr/local/lib/dotfiles/net-defense-probe`
(backed by `/usr/local/lib/dotfiles/allowlist-ledgerctl` + ext4 `+a` HMAC-chained
`/var/log/dotfiles/allowlist-ledger.jsonl`), and cross-checks a user-side high-water
mark (`~/.local/state/dotfiles/allowlist-mirror.json`) to catch root ledger rollbacks.

Degrades gracefully on unhardened / pre-upgrade hosts by inspecting readable
`/etc/dotfiles/{trusted-lan,usb-allowlist}.conf`, default gateway, and `/sys/bus/usb/devices`.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)


def _run(cmd: list[str], timeout: int = 2) -> str:
    try:
        return subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True, timeout=timeout)
    except Exception:
        return ""


def _mirror_path(state_dir: str | None = None) -> Path:
    if state_dir:
        return Path(state_dir) / "allowlist-mirror.json"
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "dotfiles" / "allowlist-mirror.json"


def _load_mirror(p: Path) -> dict:
    try:
        obj = json.loads(p.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_mirror(p: Path, data: dict) -> None:
    try:
        p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = p.with_suffix(".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, separators=(",", ":")))
        os.replace(tmp, p)
    except OSError:
        pass


def _get_probe(state_dir: str | None) -> dict:
    try:
        import health  # type: ignore
        return health._get_net_defense_probe(state_dir)
    except Exception:
        return {}


def _detect_gateway() -> str:
    out = _run(["ip", "-o", "-4", "route", "show", "default"])
    parts = out.split()
    for i, tok in enumerate(parts):
        if tok == "via" and i + 1 < len(parts):
            try:
                return str(ipaddress.ip_address(parts[i + 1]))
            except ValueError:
                pass
    return ""


def _unpriv_fallback(mirror_p: Path) -> dict:
    """User-space fallback when root `allowlist-ledgerctl` is not yet deployed."""
    lan_rows: list[dict] = []
    lan_set: list[str] = []
    tpath = Path("/etc/dotfiles/trusted-lan.conf")
    if tpath.is_file():
        try:
            for raw in tpath.read_text(encoding="utf-8", errors="ignore").splitlines():
                tok = raw.split("#", 1)[0].strip()
                if not tok:
                    continue
                try:
                    net = str(ipaddress.ip_network(tok, strict=False))
                    lan_set.append(net)
                    lan_rows.append({
                        "target": net,
                        "role": "trusted",
                        "source": "trusted-lan.conf",
                        "sev": "ok",
                        "detail": f"Allowed outbound LAN SSH/SMB/RDP target: {net}\nSource: /etc/dotfiles/trusted-lan.conf",
                        "cmd": "./local_setup.sh lan-allow",
                    })
                except ValueError:
                    pass
        except OSError:
            pass
    gw = _detect_gateway()
    if gw:
        lan_rows.append({
            "target": gw,
            "role": "gateway (DNS/NTP)",
            "source": "default route",
            "sev": "dim",
            "detail": f"Default gateway {gw}: UDP 53/67/68/123 & TCP 53/853 allowed; SSH/SMB/RDP blocked",
            "cmd": "ip -4 route show default",
        })

    usb_rows: list[dict] = []
    usb_seen: set[str] = set()
    upath = Path("/etc/dotfiles/usb-allowlist.conf")
    if upath.is_file():
        try:
            st = os.lstat(upath)
            if st.st_uid == 0 and (st.st_mode & 0o022) == 0:
                for raw in upath.read_text(encoding="utf-8", errors="ignore").splitlines():
                    parts = raw.split("#", 1)[0].strip().lower().split()
                    tok = parts[0] if parts else ""
                    if re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{4}", tok) and tok not in usb_seen:
                        usb_seen.add(tok)
                        usb_rows.append({
                            "id": tok,
                            "name": "pre-approved",
                            "cls": "allowlist",
                            "source": "usb-allowlist.conf",
                            "sev": "ok",
                            "detail": f"Pre-approved USB vid:pid {tok}\nSource: /etc/dotfiles/usb-allowlist.conf",
                            "cmd": "./local_setup.sh usb-allow",
                        })
        except OSError:
            pass

    sysfs = Path("/sys/bus/usb/devices")
    if sysfs.is_dir():
        for dev in sorted(sysfs.iterdir(), key=lambda x: x.name):
            try:
                vid = (dev / "idVendor").read_text().strip().lower()
                pid = (dev / "idProduct").read_text().strip().lower()
            except OSError:
                continue
            if not (re.fullmatch(r"[0-9a-f]{4}", vid) and re.fullmatch(r"[0-9a-f]{4}", pid)):
                continue
            vp = f"{vid}:{pid}"
            if vp in usb_seen:
                continue
            auth = "1"
            try:
                auth = (dev / "authorized").read_text().strip()
            except OSError:
                pass
            if auth == "0":
                continue
            prod = ""
            for fn in ("product", "manufacturer"):
                try:
                    prod = (dev / fn).read_text(errors="ignore").strip()
                    if prod:
                        break
                except OSError:
                    pass
            classes = set()
            for sub in dev.iterdir():
                if sub.is_dir() and ":" in sub.name:
                    try:
                        c = (sub / "bInterfaceClass").read_text().strip().lower().zfill(2)
                        if re.fullmatch(r"[0-9a-f]{2}", c):
                            classes.add(c)
                    except OSError:
                        pass
            cls_tag = "HID" if "03" in classes else ("HUB" if classes == {"09"} else (",".join(sorted(classes)) or "USB"))
            usb_seen.add(vp)
            usb_rows.append({
                "id": vp,
                "name": (prod or "USB device")[:96],
                "cls": cls_tag,
                "source": "sysfs (run: harden)",
                "sev": "dim",
                "detail": f"Attached USB device {vp} ({prod or 'unknown'}); run `./local_setup.sh harden` to arm USBGuard + root ledger",
                "cmd": "./local_setup.sh harden",
            })

    return {
        "status": "uninitialized",
        "reason": "",
        "seq": 0,
        "ack_seq": 0,
        "unacked_alerts": 0,
        "lan": lan_rows,
        "usb": usb_rows,
        "history": [],
    }


def collect(state_dir: str | None = None, *, probe_override: dict | None = None) -> dict:
    probe = probe_override if probe_override is not None else _get_probe(state_dir)
    mirror_p = _mirror_path(state_dir)
    mirror = _load_mirror(mirror_p)

    raw = probe.get("allowlists") if isinstance(probe, dict) else None
    if not isinstance(raw, dict):
        raw = _unpriv_fallback(mirror_p)

    status = str(raw.get("status", "uninitialized"))
    reason = str(raw.get("reason", ""))
    seq = int(raw.get("seq", 0) or 0)
    unacked = int(raw.get("unacked_alerts", 0) or 0)
    lan_rows = list(raw.get("lan") or [])
    usb_rows = list(raw.get("usb") or [])
    history = list(raw.get("history") or [])

    # Cross-check monotonic high-water seq against user-side mirror to catch root rollback!
    prev_max = int(mirror.get("max_seq", 0) or 0)
    if seq > 0 and prev_max > 0 and seq < prev_max:
        status = "tampered"
        reason = f"LEDGER ROLLBACK: seq dropped {prev_max} → {seq}!"
        history.insert(0, {
            "seq": seq,
            "ago": "now",
            "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "authorized": False,
            "kind": "rollback",
            "action": "LEDGER ROLLBACK",
            "summary": f"TAMPERED: ledger seq rolled back ({prev_max} → {seq})!",
            "sev": "bad",
            "detail": (
                f"Previous observed ledger seq was #{prev_max}, now #{seq}.\n"
                "Root-level truncation or replacement of /var/log/dotfiles/allowlist-ledger.jsonl suspected!"
            ),
            "cmd": "sudo /usr/local/lib/dotfiles/allowlist-ledgerctl verify",
        })
    elif seq > prev_max:
        mirror["max_seq"] = seq
        mirror["updated_at"] = round(time.time(), 1)
        _save_mirror(mirror_p, mirror)

    if status == "tampered" and not any(h.get("action") in ("LEDGER TAMPER", "LEDGER ROLLBACK") for h in history):
        history.insert(0, {
            "seq": seq,
            "ago": "now",
            "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "authorized": False,
            "kind": "tamper",
            "action": "LEDGER TAMPER",
            "summary": f"TAMPERED LEDGER: {reason or 'HMAC/chattr +a broken'}",
            "sev": "bad",
            "detail": f"Append-only allowlist ledger failed cryptographic/VFS verification:\n{reason}",
            "cmd": "sudo /usr/local/lib/dotfiles/allowlist-ledgerctl verify",
        })

    lan_trusted_cnt = sum(1 for r in lan_rows if r.get("role") != "gateway (DNS/NTP)")
    has_bad_row = any(r.get("sev") == "bad" for r in lan_rows + usb_rows + history)
    if status in ("tampered", "transient_alert") or unacked > 0 or has_bad_row:
        sev = "bad"
    elif status == "intact":
        sev = "ok"
    else:
        sev = "dim"

    if status == "tampered":
        summary = f"  ⚠ LEDGER TAMPERED: {reason[:140]}"
    elif unacked > 0 or status == "transient_alert":
        summary = f"  ⚠ {unacked} UNAUTH allowlist change(s)  ·  LAN:{lan_trusted_cnt}  USB:{len(usb_rows)}"
    elif status == "intact":
        summary = f"  ● LAN: {lan_trusted_cnt} trusted (+gw DNS)  ·  USB: {len(usb_rows)} allowed  ·  ledger #{seq}"
    else:
        summary = f"  ● LAN: {lan_trusted_cnt} trusted (+gw DNS)  ·  USB: {len(usb_rows)} seen  ·  ledger off (run: harden)"

    return {
        "sev": sev,
        "summary_text": summary,
        "ledger_status": status,
        "ledger_reason": reason,
        "ledger_seq": seq,
        "unacked_alerts": unacked,
        "lan": lan_rows[:32],
        "usb": usb_rows[:48],
        "history": history[:12],
    }


def _ce(val: object) -> str:
    s = str(val if val is not None else "").replace("\r", " ").replace("\n", " ").replace("\x00", "")
    return "".join(c if c.isprintable() else "?" for c in s).replace("$", "$$").replace("#", "\\#")


def render_conky(doc: dict) -> str:
    col_map = {"ok": "${color2}", "warn": "${color3}", "bad": "${color5}", "dim": "${color4}"}
    c = col_map.get(doc.get("sev", "dim"), "${color4}")
    lines = [f"{c}{_ce(str(doc.get('summary_text', '')).strip())}${{color}}"]
    for h in (doc.get("history") or [])[:3]:
        hc = col_map.get(h.get("sev", "warn"), "${color3}")
        lines.append(f"{hc}  ⚡ {_ce(str(h.get('summary', ''))[:52])}${{color}}")
    for r in (doc.get("lan") or [])[:4]:
        rc = col_map.get(r.get("sev", "ok"), "${color2}")
        lines.append(f"{rc}  LAN  {_ce(str(r.get('target', '')).ljust(18))} {_ce(str(r.get('role', ''))[:24])}${{color}}")
    for u in (doc.get("usb") or [])[:5]:
        uc = col_map.get(u.get("sev", "ok"), "${color2}")
        lines.append(f"{uc}  USB  {_ce(str(u.get('id', '')).ljust(10))} {_ce(str(u.get('name', ''))[:24])} [{_ce(u.get('cls', 'USB'))}]${{color}}")
    return "\n".join(lines)


_render_conky = render_conky


def main() -> int:
    doc = collect()
    if "--json" in sys.argv[1:]:
        print(json.dumps(doc, indent=2))
    else:
        print(_render_conky(doc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
