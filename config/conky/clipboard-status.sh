#!/bin/sh
# clipboard-status.sh — conky readout for the clipboard auto-clear watcher
# (~/.config/plasma/clipboard-autoclear.sh).  Invoked from conky.conf via
# ${execpi N sh ~/.config/conky/clipboard-status.sh}.
#
# Data-layer split (2026-09): the three-state logic (Wayland+watcher →
# green, Wayland+no-watcher → red, X11/i3 → dim) and the timeout
# resolution (env → environment.d → 30) now live in the Python sibling
# clipboard_data.py, whose collect()/render_conky() the Plasma
# aggregator imports.  This script is a one-line wrapper that execs the
# sibling, so the i3/X11 CLI output is byte-identical to the pre-split
# shell logic.  `dirname "$0"` resolves the sibling from conky's
# invocation path (conky calls `sh ~/.config/conky/clipboard-status.sh`,
# so $0 is the full path and the sibling sits alongside it).

exec /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc "$(dirname "$0")/clipboard_data.py" "$@"
