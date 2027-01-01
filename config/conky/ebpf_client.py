#!/usr/bin/env python3
"""
ebpf_client.py — Client for the first-party zero-telemetry `dotfiles-ebpf-guard`
daemon (`/run/dotfiles-ebpf/events.sock`) with probe-cache fallback.

Security properties:
  - Connects ONLY over local `AF_UNIX` to `/run/dotfiles-ebpf/events.sock`.
  - Never parses untrusted JSON from world-writable locations.
  - Tolerates absent/inactive daemon gracefully so pre-harden hosts degrade cleanly.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

DEFAULT_SOCK_PATH = "/run/dotfiles-ebpf/events.sock"

_CACHE: tuple[float, dict] | None = None


def query_socket(sock_path: str = DEFAULT_SOCK_PATH, timeout: float = 1.0) -> dict | None:
    """Query `dotfiles-ebpf-guard` directly over its SO_PEERCRED-authenticated AF_UNIX socket."""
    if os.environ.get("DOTFILES_NO_EBPF_SOCKET", "").strip() == "1":
        return None
    if not sock_path or not os.path.exists(sock_path):
        return None
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(sock_path)
        chunks: list[bytes] = []
        total = 0
        while total < 131072:
            buf = s.recv(8192)
            if not buf:
                break
            chunks.append(buf)
            total += len(buf)
        if not chunks:
            return None
        obj = json.loads(b"".join(chunks).decode("utf-8", "replace"))
        return obj if isinstance(obj, dict) else None
    except (OSError, ValueError):
        return None
    finally:
        try:
            s.close()
        except OSError:
            pass


def get_status(
    state_dir: str | None = None,
    *,
    sock_path: str = DEFAULT_SOCK_PATH,
    probe: dict | None = None,
    ttl: float = 2.0,
    allow_socket: bool = True,
) -> dict:
    """Return latest eBPF guard telemetry dict (prefers root net-defense-probe payload,
    falling back to direct SO_PEERCRED AF_UNIX query when authorized)."""
    global _CACHE
    if isinstance(probe, dict) and isinstance(probe.get("ebpf"), dict):
        return probe["ebpf"]

    now = time.time()
    if _CACHE is not None and (now - _CACHE[0]) < ttl and sock_path == DEFAULT_SOCK_PATH:
        return _CACHE[1]

    # Try cached root net-defense-probe.json first (avoids extra socket connects)
    if state_dir:
        cand = Path(state_dir) / "net-defense-probe.json"
        if cand.is_file():
            try:
                if (now - cand.stat().st_mtime) < 15:
                    obj = json.loads(cand.read_text(encoding="utf-8"))
                    if isinstance(obj, dict) and isinstance(obj.get("ebpf"), dict):
                        _CACHE = (now, obj["ebpf"])
                        return obj["ebpf"]
            except (OSError, ValueError):
                pass

    if not allow_socket:
        return {}

    # Production socket /run/dotfiles-ebpf/events.sock is root-only (SO_PEERCRED
    # cred->uid == 0) so uid=1000 processes cannot spoof /proc/<pid>/cmdline to
    # sniff raw eBPF telemetry; unprivileged callers consume root net-defense-probe's
    # cached JSON instead of connecting directly and tripping TAMPER_SNIFF.
    if sock_path == DEFAULT_SOCK_PATH and os.geteuid() != 0:
        return {}

    res = query_socket(sock_path=sock_path)
    if isinstance(res, dict):
        if sock_path == DEFAULT_SOCK_PATH:
            _CACHE = (now, res)
        return res
    return {}


def main(argv: list[str] | None = None) -> int:
    """CLI status probe (runs directly as sealed ~/.config/conky/ebpf_client.py)."""
    args = argv if argv is not None else sys.argv[1:]
    cache_only = "--cache-only" in args
    xdg = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    st = get_status(
        os.path.join(xdg, "dotfiles", "securitypanel"),
        allow_socket=not cache_only,
    )
    if st:
        summary = {
            "active": st.get("active"),
            "enforce": st.get("enforce"),
            "hooks_attached": st.get("hooks_attached"),
            "ioc_v4": st.get("ioc_v4"),
            "ioc_v6": st.get("ioc_v6"),
            "connects_total": st.get("connects_total"),
            "execs_total": st.get("execs_total"),
            "blocked_total": st.get("blocked_total"),
            "sniff_total": st.get("sniff_total"),
        }
        print("  stream:  " + json.dumps(summary))
        return 0
    print("  stream:  unavailable (daemon inactive or peer not in collector-hashes.sha256)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
