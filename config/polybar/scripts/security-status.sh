#!/usr/bin/env bash
# ~/.config/polybar/scripts/security-status.sh
# Live security posture pill for Polybar (i3 desktop).
#   Left-click  → toggles floating `sectop` forensic console (Mod+Shift+s)
#   Right-click → --toggle-conky (hides/shows desktop Conky HUD)
set -euo pipefail

if [[ "${1:-}" == "--toggle-conky" ]]; then
  if pgrep -u "$UID" -x conky >/dev/null 2>&1; then
    pkill -u "$UID" -x conky 2>/dev/null || true
  elif [[ -x "$HOME/.config/conky/launch.sh" ]]; then
    "$HOME/.config/conky/launch.sh" >/dev/null 2>&1 &
  fi
  exit 0
fi

PY_HELPERS="$HOME/.config/conky"
/usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - "$PY_HELPERS" <<'PYEOF'
import json, os, sys, time
from pathlib import Path

hdir = sys.argv[1]
if hdir not in sys.path:
    sys.path.insert(0, hdir)

hardened = os.path.isfile("/etc/dotfiles-hardened")
bad_reasons = []
warn_reasons = []

# 1. Fast check: cached poller / sectop JSON if fresh (<15s)
xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip() or f"/run/user/{os.getuid()}"
doc = None
for cand in (
    Path(xdg) / "dotfiles" / "security-panel.json",
    Path(xdg) / "dotfiles" / "securitypanel" / "aggregator.json",
):
    try:
        if cand.is_file() and (time.time() - cand.stat().st_mtime) < 15.0:
            raw = json.loads(cand.read_text(encoding="utf-8"))
            if "health" in raw and isinstance(raw["health"], list):
                doc = raw
                break
    except Exception:
        pass

if doc:
    cap = doc.get("capture") or {}
    if cap.get("sev") == "bad":
        bad_reasons.append("CAM/SCR")
    elif cap.get("sev") == "warn":
        warn_reasons.append("MIC")
    inb = doc.get("inbound") or {}
    if inb.get("sev") == "bad":
        bad_reasons.append("INB")
    elif inb.get("sev") == "warn":
        warn_reasons.append("INB")
    csum = (doc.get("connections") or {}).get("summary") or {}
    if csum.get("pivot"):
        bad_reasons.append("PIVOT")
    if csum.get("bypass"):
        bad_reasons.append("BYP")
    n_bad = sum(1 for r in (doc.get("health") or []) if r.get("sev") == "bad")
    n_warn = sum(1 for r in (doc.get("health") or []) if r.get("sev") == "warn")
    if n_bad:
        bad_reasons.append(f"{n_bad}BAD")
    if n_warn:
        warn_reasons.append(f"{n_warn}W")
else:
    # Fast unprivileged live probe (<60ms) when poller isn't running (i3 default)
    try:
        import capture_data
        cap = capture_data.collect()
        if cap.get("sev") == "bad":
            bad_reasons.append("CAM/SCR")
        elif cap.get("sev") == "warn":
            warn_reasons.append("MIC")
    except Exception:
        pass
    try:
        import inbound_data
        inb = inbound_data.collect()
        if inb.get("sev") == "bad":
            bad_reasons.append("INB")
        elif inb.get("sev") == "warn":
            warn_reasons.append("INB")
    except Exception:
        pass

if not hardened:
    warn_reasons.append("INST")

if bad_reasons:
    print(f"%{{F#ff0055}}ǃ SEC {'+'.join(bad_reasons[:2])}%{{F-}}")
elif warn_reasons:
    print(f"%{{F#ffcc00}}⚠ SEC {'+'.join(warn_reasons[:2])}%{{F-}}")
else:
    print("%{F#00ff41}✓ SEC%{F-}")
PYEOF
