#!/usr/bin/env bash
# scripts/lib/plasma-widgets.sh
# Sourced by local_setup.sh — Plasma securitypanel & cybernotes widget deploy,
# cache flushing, conky retirement, and containment seeding.

# ============================================================
# Plasma security panel — org.dotfiles.securitypanel widget
# ============================================================
# On the plasma path the top-right dashboard is a native Plasma
# desktop widget, not an XWayland conky window.  The data layer is
# the same refactored helpers deployed to ~/.config/conky/
# (CONFIG_MAP_COMMON) — a poller user service aggregates them every
# 5 s into $XDG_RUNTIME_DIR/dotfiles/security-panel.json plus per-
# cell QML wrapper documents that the widget's Loader re-reads
# (one unique file path per document: the QQmlEngine caches compiled
# wrappers by resolved path).  Full docs: readme/plasma.md →
# "Security panel widget".
SECURITY_PANEL_PLASMID="org.dotfiles.securitypanel"
SECURITY_PANEL_UNIT="dotfiles-security-panel"

sp_user_bus() {
  # Best-effort: make the user systemd/dbus bus reachable from this
  # context.  A graphical terminal already has DBUS_SESSION_BUS_ADDRESS;
  # an ssh/tty or long-lived tmux context may lack XDG_RUNTIME_DIR or hold
  # a stale socket path from an older session — point at logind's live bus.
  local _uid _rt _bus
  _uid="$(id -u)"
  _rt="/run/user/${_uid}"
  _bus="${_rt}/bus"
  if [[ ( -z "${XDG_RUNTIME_DIR:-}" || ! -d "${XDG_RUNTIME_DIR:-}" ) && -d "$_rt" ]]; then
    export XDG_RUNTIME_DIR="$_rt"
  fi
  if [[ -S "$_bus" ]]; then
    if [[ -z "${DBUS_SESSION_BUS_ADDRESS:-}" ]]; then
      export DBUS_SESSION_BUS_ADDRESS="unix:path=${_bus}"
    elif [[ "${DBUS_SESSION_BUS_ADDRESS}" == unix:path=* ]]; then
      local _cur_sock="${DBUS_SESSION_BUS_ADDRESS#unix:path=}"
      _cur_sock="${_cur_sock%%,*}"
      if [[ ! -S "$_cur_sock" ]]; then
        export DBUS_SESSION_BUS_ADDRESS="unix:path=${_bus}"
      fi
    fi
  fi
  [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]]
}

flush_security_panel_caches() {
  # Clear ephemeral securitypanel runtime caches so updated collectors,
  # root helpers, and telemetry policies take effect immediately on the next tick.
  # Never touches persistent baselines (~/.config/conky/baseline-*.txt).
  [[ "${HOME:-}" != "/etc/skel" ]] || return 0
  local _rt="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
  local _sp_dir="${_rt}/dotfiles/securitypanel"
  rm -f "${_sp_dir}/aggregator.json" \
        "${_sp_dir}/net-defense-probe.json" \
        "${_sp_dir}/net-defense-denied" \
        "${_sp_dir}/alert_state.json" \
        "${_sp_dir}/netstat_bw" \
        "${_rt}/conky/netstat_bw" \
        "${_rt}/dotfiles-appimage-cache.json" \
        "${HOME}/.cache/conky/dotfiles-appimage-cache.json" 2>/dev/null || true
}

sp_shell_unit() {
  # Name of the user unit running plasmashell, or nothing.  Plasma
  # ships plasma-plasmashell.service as a user unit.  If we can't
  # identify one we refuse to restart the compositor blind (the
  # grid-step measurement falls back to the standard matrix instead).
  if ! sp_user_bus; then return 0; fi
  local u
  u="$(systemctl --user list-unit-files 2>/dev/null | awk '{print $1}' \
       | grep -E '^(plasma-plasmashell|plasmashell)\.service$' | head -1)"
  printf '%s\n' "${u:-}"
}

sp_shell_down() {
  # Stop plasmashell (user unit $1).  appletsrc is owned by the
  # running session — every offline write happens while it is down
  # (mid-session edits race the session writer; on the VM test rig
  # layout reloads crashed the shell).  Returns 1 if the shell is
  # still up after 15 s — caller must NOT write appletsrc then.
  local u="${1:-}"
  if [[ -z "$u" ]]; then return 1; fi
  systemctl --user stop "$u" 2>/dev/null || true
  local _i
  for _i in $(seq 1 30); do
    if ! have pgrep || ! pgrep -x plasmashell >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

sp_shell_up() {
  # Start plasmashell (user unit $1) and wait for it to settle
  # (desktop containment loaded, lock screen gone).  No-op success
  # if no unit is given (session was down — nothing to bring up).
  local u="${1:-}"
  if [[ -z "$u" ]]; then return 0; fi
  systemctl --user reset-failed "$u" 2>/dev/null || true
  systemctl --user start "$u" 2>/dev/null || true
  local _i
  for _i in $(seq 1 60); do
    if have pgrep && pgrep -x plasmashell >/dev/null 2>&1; then break; fi
    sleep 0.5
  done
  if ! have pgrep || ! pgrep -x plasmashell >/dev/null 2>&1; then
    return 1
  fi
  sleep 6
  return 0
}

sp_screenshot() {
  # Full-screen shot to $1.  Wayland → spectacle (`-b -n -f -o`). Never
  # fall back to X11 `import` on a Wayland session (captures black/Xwayland).
  local out="$1"
  if [[ -n "${WAYLAND_DISPLAY:-}" ]]; then
    if have spectacle && spectacle -b -n -f -o "$out" 2>/dev/null; then
      return 0
    fi
    return 1
  fi
  if [[ -n "${DISPLAY:-}" ]] && have import; then
    if import -window root "$out" 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

sp_unlock() {
  # Best-effort ksmserver unlock before shots ONLY if currently active.
  # Never pkill kscreenlocker_greet directly (can break PAM/logind lock state).
  local q active=""
  for q in qdbus6 qdbus-qt6 qdbus; do
    if have "$q"; then
      active="$("$q" org.freedesktop.ScreenSaver /ScreenSaver GetActive 2>/dev/null || true)"
      if [[ "$active" == "true" ]]; then
        "$q" org.kde.ksmserver /ScreenSaver SetActive false 2>/dev/null || true
        sleep 2
      fi
      break
    fi
  done
  return 0
}

install_cybernotes_widget() {
  # Deploy the theme-native org.dotfiles.cybernotes Plasma 6 sticky-note widget
  # (backed by KDE's pure-C++ NoteManager + ~/.local/share/plasma_notes 0700).
  local src="${DOTFILES_DIR}/plasma/plasmoids/org.dotfiles.cybernotes"
  local dest="${HOME}/.local/share/plasma/plasmoids/org.dotfiles.cybernotes"
  [[ -d "$src" ]] || return 0

  # Ensure KDE's plasma-widgets-addons (provides org.kde.plasma.private.notes
  # C++ NoteManager for live 2-way ~/.local/share/plasma_notes sync) is present
  # on existing machines running `./local_setup.sh deploy --plasma`.
  local pkg_installed_now=0
  if [[ "$HOME" != "/etc/skel" ]] && ! dpkg -s plasma-widgets-addons >/dev/null 2>&1; then
    log "Installing plasma-widgets-addons (org.kde.plasma.private.notes backend for Cyber Notes) …"
    if sudo DEBIAN_FRONTEND=noninteractive apt-get install -y plasma-widgets-addons >/dev/null 2>&1 \
       || (sudo apt-get update -qq >/dev/null 2>&1 \
           && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y plasma-widgets-addons >/dev/null 2>&1); then
      ok "plasma-widgets-addons installed (org.kde.plasma.private.notes ready)"
      pkg_installed_now=1
    else
      warn "could not auto-install plasma-widgets-addons — Cyber Notes will use local config fallback until \`sudo apt install -y plasma-widgets-addons\`"
    fi
  fi

  local cn_changed=0
  if [[ ! -d "$dest" ]]; then
    cn_changed=1
  else
    local _r
    while IFS= read -r -d '' _r; do
      if [[ ! -f "${dest}/${_r}" ]] || ! cmp -s "${src}/${_r}" "${dest}/${_r}" 2>/dev/null; then
        cn_changed=1; break
      fi
    done < <(cd "$src" && find . -type f ! -path '*/__pycache__/*' ! -name '*.pyc' -printf '%P\0')
  fi

  rm -rf "$dest"
  if have kpackagetool6; then
    kpackagetool6 -t Plasma/Applet -i "$src" >/dev/null 2>&1 || true
  fi
  local rel failed=0
  while IFS= read -r -d '' rel; do
    install -D -m 0644 "${src}/${rel}" "${dest}/${rel}" || failed=1
  done < <(cd "$src" && find . -type f ! -path '*/__pycache__/*' ! -name '*.pyc' -printf '%P\0')
  if [[ "$failed" -eq 0 ]]; then
    ok "plasmoid org.dotfiles.cybernotes → .local/share/plasma/plasmoids/"
  else
    warn "plasmoid org.dotfiles.cybernotes copied with errors"
  fi

  # Reload plasmashell cleanly if QML changed or backend package was just
  # installed, purging stale QML cache first so prior import errors clear.
  local appletsrc="${HOME}/.config/plasma-org.kde.plasma.desktop-appletsrc"
  if [[ "$cn_changed" -eq 1 || "$pkg_installed_now" -eq 1 ]] \
     && grep -q 'plugin=org.dotfiles.cybernotes' "$appletsrc" 2>/dev/null \
     && have pgrep && pgrep -x plasmashell >/dev/null 2>&1; then
    rm -rf "${HOME}/.cache/plasmashell/qmlcache" 2>/dev/null || true
    local _ps_unit; _ps_unit="$(sp_shell_unit)"
    if [[ -n "$_ps_unit" ]] && systemctl --user restart "$_ps_unit" >/dev/null 2>&1; then
      ok "reloaded ${_ps_unit} (updated Cyber Notes QML active; Edit-Mode geometry preserved)"
    fi
  fi
}

seed_cybernotes_placement() {
  # One-time non-overlapping placement of org.dotfiles.cybernotes just to the
  # left of org.dotfiles.securitypanel.  Guarded by ~/.local/state/dotfiles/
  # cybernotes-seeded so moving, resizing, or removing the widget in Edit Mode
  # is permanently respected on future deploys.
  [[ "$HOME" != "/etc/skel" ]] || return 0
  local appletsrc="${HOME}/.config/plasma-org.kde.plasma.desktop-appletsrc"
  local marker="${HOME}/.local/state/dotfiles/cybernotes-seeded"

  if grep -q 'plugin=org.dotfiles.cybernotes' "$appletsrc" 2>/dev/null; then
    mkdir -p "$(dirname "$marker")"
    touch "$marker"
    ok "cybernotes placement already present — preserving your Edit-Mode position & size"
    return 0
  fi
  if [[ -f "$marker" ]]; then
    return 0
  fi
  if [[ ! -f "$appletsrc" ]]; then
    return 0
  fi

  local unit; unit="$(sp_shell_unit)"
  local shell_up=0
  if have pgrep && pgrep -x plasmashell >/dev/null 2>&1; then
    shell_up=1
  fi
  if [[ "$shell_up" -eq 1 ]]; then
    if [[ -z "$unit" ]] || ! sp_shell_down "$unit"; then
      log "plasmashell up and not stoppable — add Cyber Notes via Edit Mode → Add Widgets"
      return 0
    fi
  fi

  python3 - "$appletsrc" <<'PYCN'
import os, re, sys

path = sys.argv[1]
lines = open(path, encoding="utf-8", errors="ignore").read().splitlines()
if any(l.strip() == "plugin=org.dotfiles.cybernotes" for l in lines):
    sys.exit(0)

# Prefer the containment already holding securitypanel, else primary folder containment
cid = None
sp_id = None
cur_cid = None
in_app_cid = None
in_app_id = None
c_plugin = {}
c_screen = {}
cont_re = re.compile(r"^\[Containments\]\[(\d+)\]$")
app_re = re.compile(r"^\[Containments\]\[(\d+)\]\[Applets\]\[(\d+)\]$")
for l in lines:
    s = l.strip()
    m = cont_re.match(s)
    if m:
        cur_cid = int(m.group(1))
        in_app_cid = in_app_id = None
        continue
    am = app_re.match(s)
    if am:
        cur_cid = None
        in_app_cid = int(am.group(1))
        in_app_id = int(am.group(2))
        continue
    if s.startswith("["):
        cur_cid = in_app_cid = in_app_id = None
        continue
    if in_app_cid is not None and s == "plugin=org.dotfiles.securitypanel":
        cid = in_app_cid
        sp_id = in_app_id
    if cur_cid is not None:
        if s.startswith("plugin="):
            c_plugin[cur_cid] = s.split("=", 1)[1].strip()
        elif s.startswith("lastScreen="):
            try:
                c_screen[cur_cid] = int(s.split("=", 1)[1].strip())
            except ValueError:
                pass

if cid is None:
    folders = [c for c, pl in c_plugin.items()
               if pl in ("org.kde.plasma.folder", "org.kde.desktopcontainment")]
    if folders:
        folders.sort(key=lambda c: (0 if c_screen.get(c, 99) == 0 else 1, c_screen.get(c, 99), c))
        cid = folders[0]
    else:
        cid = 1

allids = [int(m) for m in re.findall(r"^\[Containments\]\[\d+\]\[Applets\]\[(\d+)\]$", "\n".join(lines), re.M)]
nid = (max(allids) + 1) if allids else 1
cont_tag = "[Containments][%d]" % cid

# Place 368x432 sticky note neatly to the left of securitypanel on every ItemGeometries row
W_NOTE, H_NOTE = 368, 432
out = []
in_c = False
placed_rows = 0
for l in lines:
    s = l.strip()
    if s == cont_tag:
        in_c = True
    elif s.startswith("["):
        in_c = False
    if in_c and s.startswith("ItemGeometries"):
        pre, _, body = s.partition("=")
        entries = [e for e in body.split(";") if e]
        x = 32
        if sp_id is not None:
            for e in entries:
                if e.startswith("Applet-%d:" % sp_id):
                    try:
                        sp_x = int(e.split(":", 1)[1].split(",")[0])
                        x = max(16, sp_x - W_NOTE - 16)
                    except (ValueError, IndexError):
                        pass
                    break
        entries.append("Applet-%d:%d,16,%d,%d,0" % (nid, x, W_NOTE, H_NOTE))
        out.append(pre + "=" + ";".join(entries) + ";")
        placed_rows += 1
        continue
    out.append(l)

if placed_rows == 0:
    # No ItemGeometries rows yet under cont_tag: seed a Horizontal fallback
    ins = None
    for k, l in enumerate(out):
        if l.strip() == cont_tag:
            ins = k + 1
            while ins < len(out) and not out[ins].strip().startswith("["):
                ins += 1
            break
    if ins is not None:
        out.insert(ins, "ItemGeometriesHorizontal=Applet-%d:32,16,%d,%d,0;" % (nid, W_NOTE, H_NOTE))

last_c = -1
cur_c = False
for k, l in enumerate(out):
    s = l.strip()
    if s.startswith("["):
        cur_c = s.startswith(cont_tag)
    if cur_c:
        last_c = k

block = [
    "",
    "%s[Applets][%d]" % (cont_tag, nid),
    "immutability=1",
    "plugin=org.dotfiles.cybernotes",
    "",
    "%s[Applets][%d][Configuration][General]" % (cont_tag, nid),
    "bgStyle=glass",
    "fontSize=10",
    "noteId=quicknotes.md",
]
if last_c >= 0:
    out = out[:last_c + 1] + block + out[last_c + 1:]
else:
    out = out + block

tmp = path + ".tmp.%d" % os.getpid()
with open(tmp, "w", encoding="utf-8") as f:
    f.write("\n".join(out) + "\n")
os.replace(tmp, path)
PYCN

  mkdir -p "$(dirname "$marker")"
  touch "$marker"
  if [[ "$shell_up" -eq 1 ]]; then
    sp_shell_up "$unit" || warn "plasmashell did not come back up cleanly"
  fi
  ok "cybernotes sticky-note widget placed beside Security Panel (drag/resize anytime in Edit Mode)"
}

retire_conky_plasma() {
  # Plasma-path conky retirement (user requirement): when (re)installing
  # on the plasma path, if conky is DETECTED at the place the
  # securitypanel widget should occupy, DELETE conky's desktop
  # integration and install the widget instead.  "Deleting conky" is
  # the integration ONLY — the conky-all package stays in
  # BASE_PACKAGES (the python helpers under ~/.config/conky/ are the
  # widget's data layer, and a later --desktop=i3 switch works without
  # package surgery).  Idempotent: a second run detects nothing and
  # is a no-op.
  local detected=()
  # our_conky = evidence THIS repo's conky integration exists (any of
  # detectors 1–3).  Detector 4 alone (a running conky) may be the
  # user's OWN custom conky — the pkill below must not fire on that.
  local our_conky=0
  local conky_running=0

  # 1) XDG autostart entries — classify by CONTENT, not filename (the
  #    user may have renamed ours).  Scan every autostart entry;
  #    OURS = Exec references conky AND our conky.conf
  #    (Exec=…(@HOME@|~)/.config/conky/…, as the old deploy shipped), or
  #    carries the old "cyberpunk dotfiles" Name → remove.  A conky
  #    entry pointing elsewhere (another tool's) is DETECTED (so the
  #    user sees it) but is not ours → warn, leave, and it must NOT set
  #    our_conky (no pkill on it).
  local c
  local -a autostarts=()          # ours → removed below
  local -a foreign_autostarts=()  # foreign conky → warn, leave
  for c in "${HOME}"/.config/autostart/*.desktop; do
    [[ -e "$c" ]] || continue
    if grep -qEi '^[[:space:]]*exec=.*((\.config/|@HOME@/)conky/|conky.*/conky\.conf)' "$c" 2>/dev/null \
       || { grep -qi 'conky' "$c" 2>/dev/null && grep -qi 'cyberpunk dotfiles' "$c" 2>/dev/null; }; then
      detected+=("autostart/$(basename "$c")")
      autostarts+=("$c"); our_conky=1
    elif grep -qi 'conky' "$c" 2>/dev/null; then
      detected+=("autostart/$(basename "$c") (foreign conky)")
      foreign_autostarts+=("$c")
    fi
  done
  # System-wide autostart — the repo never installs here; if one exists
  # it is foreign/pre-existing.  Detect + warn only, never delete a
  # root-owned system file.
  for c in /etc/xdg/autostart/conky*.desktop; do
    [[ -e "$c" ]] || continue
    detected+=("autostart /etc/xdg (system-wide), warn only: $(basename "$c")")
  done
  # 2) KWin pin rule in the live kwinrulesrc (shipped by the old deploy;
  #    the repo file carries ONLY this rule — evidence: full-repo grep
  #    2026-09 — so nothing else depends on the file existing)
  local kwinrulesrc="${HOME}/.config/kwinrulesrc"
  if [[ -f "$kwinrulesrc" ]] \
     && grep -q 'conky-desktop-pin' "$kwinrulesrc" 2>/dev/null; then
    detected+=("kwinrulesrc conky-desktop-pin rule")
    our_conky=1
  fi
  # 3) conky.conf still carrying the old plasma patch
  #    (own_window_type='normal' was the plasma marker this script's
  #    previous version wrote)
  local conf="${HOME}/.config/conky/conky.conf"
  if [[ -f "$conf" ]] \
     && grep -q "own_window_type[[:space:]]*=[[:space:]]*'normal'" "$conf" 2>/dev/null; then
    detected+=("conky.conf own_window_type='normal' (pre-patch residue)")
    our_conky=1
  fi
  # 4) running conky process(es) — on Plasma, ANY running conky window
  # (including `/usr/bin/conky --daemonize --pause=1` respawned by KDE
  # fallback session restore from /usr/share/applications/conky.desktop)
  # must be stopped unconditionally.
  if have pgrep && pgrep -u "${UID:-$(id -u)}" -x conky >/dev/null 2>&1; then
    conky_running=1
    detected+=("running conky process(es)")
    our_conky=1
  fi
  # 5) KDE session-restore files (X11 ksmserverrc + Plasma 6 Wayland
  # plasmasessionrestore + ~/.config/session/*conky*) carrying saved conky
  local ksmrc="${HOME}/.config/ksmserverrc"
  local psr_state="${HOME}/.local/state/plasmasessionrestore"
  if [[ -f "$ksmrc" ]] && grep -qi 'conky' "$ksmrc" 2>/dev/null \
     && ! grep -qiE '^excludeApps=.*conky' "$ksmrc" 2>/dev/null; then
    detected+=("ksmserverrc saved conky session")
    our_conky=1
  elif [[ -f "$ksmrc" ]] && grep -qiE '^(command|program|restartCommand)[0-9]+=.*conky' "$ksmrc" 2>/dev/null; then
    detected+=("ksmserverrc saved conky session")
    our_conky=1
  fi
  if [[ -f "$psr_state" ]] && grep -qi 'conky' "$psr_state" 2>/dev/null; then
    detected+=("plasmasessionrestore saved conky entry")
    our_conky=1
  fi
  if compgen -G "${HOME}/.config/session/*conky*" >/dev/null 2>&1; then
    detected+=("session/*conky* residue")
    our_conky=1
  fi
  # 6) Mask /usr/share/applications/conky.desktop for KDE if conky.desktop
  # exists system-wide (prevents KService / plasma-fallback-session-restore
  # from ever launching conky even if conky-all is installed on a multi-WM box).
  local user_conky_app="${HOME}/.local/share/applications/conky.desktop"
  if [[ -f /usr/share/applications/conky.desktop ]] \
     && ! grep -q '^Hidden=true$' "$user_conky_app" 2>/dev/null; then
    detected+=("unmasked system conky.desktop")
    our_conky=1
  fi

  if [[ ${#detected[@]} -eq 0 ]]; then
    ok "conky: no desktop integration detected on plasma path (already retired)"
    return 0
  fi

  log "retiring conky desktop integration on plasma path: ${detected[*]}"

  # (1) XDG autostart entries — remove OURS (they keep conky launching
  # at every boot); leave foreign conky autostarts with a warning.
  local c
  for c in "${autostarts[@]}"; do
    [[ -e "$c" ]] || continue
    rm -f "$c" && ok "removed autostart/$(basename "$c")"
  done
  for c in "${foreign_autostarts[@]}"; do
    warn "foreign conky autostart present, left alone: $c"
  done

  # (2) kwinrulesrc pin — surgical two-pass removal: drop the
  # [conky-desktop-pin] section, remove the name from rules=,
  # decrement count=, preserve every other rule.  The file stays
  # valid KConfig (KWin reads count= + rules=); if the pin was the
  # only rule the file ends up `[General] count=0 rules=` — a valid
  # empty ruleset.
  if [[ -f "$kwinrulesrc" ]] \
     && grep -q 'conky-desktop-pin' "$kwinrulesrc" 2>/dev/null; then
    # Token-aware, not line-aware: KConfig may carry count=/rules=
    # one-per-line (repo state) or combined (count=1 rules=...) —
    # rewrite only the matching tokens, preserve the rest of the
    # line.  count= is decremented only in [General] (where KWin
    # keeps it) and only if the pin was actually listed.
    if python3 - "$kwinrulesrc" <<'PYEOF'
import re, sys
path = sys.argv[1]
NAME = "conky-desktop-pin"
lines = open(path).read().splitlines()
has_block = any(l.strip() == "[" + NAME + "]" for l in lines)
RULES_RE = re.compile(r"\brules=([^\s=]*)")
def rule_names(l):
    m = RULES_RE.search(l)
    if not m:
        return None
    return [r for r in m.group(1).split(";") if r]
has_rule = any(NAME in (rule_names(l) or []) for l in lines)
if not (has_block or has_rule):
    print("absent (race — removed between detect and surgery)")
    sys.exit(0)
section = ""
skip = False
out = []
for l in lines:
    s = l.strip()
    if s.startswith("["):
        section = s.strip("[]")
        skip = (section == NAME)
        if skip:
            continue  # drop the section header entirely
        out.append(l)
        continue
    if skip:
        continue
    names = rule_names(l)
    if has_rule and names is not None and NAME in names:
        names = [n for n in names if n != NAME]
        l = RULES_RE.sub("rules=" + ";".join(names), l, count=1)
    if has_rule and section == "General" and re.search(r"\bcount=\d+", l):
        l = re.sub(r"\bcount=(\d+)",
                   lambda m: "count=" + str(max(0, int(m.group(1)) - 1)),
                   l, count=1)
    out.append(l)
open(path, "w").write("\n".join(out) + "\n")
print("removed block=%s rule=%s" % (has_block, has_rule))
PYEOF
    then
      ok "removed conky-desktop-pin from kwinrulesrc"
    else
      warn "kwinrulesrc surgery failed — inspect ${HOME}/.config/kwinrulesrc"
    fi
  fi

  # (3) restore conky.conf to the repo state ('override') so a manual
  # `conky` launch on this box (or a future --desktop=i3 re-run) gets
  # the correct type.  The repo deploys 'override'; only the old
  # plasma patch could have turned it into 'normal'.
  if [[ -f "$conf" ]] \
     && grep -q "own_window_type[[:space:]]*=[[:space:]]*'normal'" "$conf" 2>/dev/null; then
    sed -i "s/own_window_type[[:space:]]*=[[:space:]]*'normal'/own_window_type    = 'override'/" "$conf"
    ok "conky.conf own_window_type restored to 'override'"
  fi

  # (4) unconditionally stop ANY running conky owned by this user on Plasma
  # (including `/usr/bin/conky --daemonize --pause=1` from KDE session restore).
  if [[ "$conky_running" -eq 1 ]]; then
    pkill -u "${UID:-$(id -u)}" -x conky 2>/dev/null || true
    ok "stopped running conky process(es)"
  fi

  # (5) clean BOTH KDE session-restore files (X11 ksmserverrc AND Plasma 6
  # Wayland ~/.local/state/plasmasessionrestore) + ~/.config/session/*conky*
  # so neither Plasma X11 nor Plasma Wayland ever respawns conky on reboot.
  rm -f "${HOME}/.config/session/"*conky* 2>/dev/null || true
  if [[ -f "$ksmrc" ]] && grep -qiE '^(command|program|restartCommand)[0-9]+=.*conky' "$ksmrc" 2>/dev/null; then
    if python3 - "$ksmrc" <<'PYEOF'
import sys
from pathlib import Path
p = Path(sys.argv[1])
lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
sections, cur_hdr, cur_body = [], None, []
for ln in lines:
    s = ln.strip()
    if s.startswith("[") and s.endswith("]"):
        sections.append((cur_hdr, cur_body))
        cur_hdr, cur_body = s, []
    else:
        cur_body.append(ln)
sections.append((cur_hdr, cur_body))
out_sections, general_found = [], False
for hdr, body in sections:
    if hdr and "session:" in hdr.lower() and any("conky" in b.lower() for b in body):
        continue
    if hdr == "[General]":
        general_found = True
        nb, has_excl = [], False
        for b in body:
            if b.startswith("excludeApps="):
                has_excl = True
                vals = [x.strip() for x in b.split("=", 1)[1].split(",") if x.strip()]
                for tok in ("conky", "/usr/bin/conky"):
                    if tok not in vals:
                        vals.append(tok)
                nb.append("excludeApps=" + ",".join(vals))
            else:
                nb.append(b)
        if not has_excl:
            nb.append("excludeApps=conky,/usr/bin/conky")
        out_sections.append((hdr, nb))
    else:
        out_sections.append((hdr, body))
if not general_found:
    out_sections.insert(0, ("[General]", ["excludeApps=conky,/usr/bin/conky"]))
out_lines = []
for hdr, body in out_sections:
    if hdr is not None:
        out_lines.append(hdr)
    out_lines.extend(body)
p.write_text("\n".join(out_lines).rstrip("\n") + "\n", encoding="utf-8")
PYEOF
    then
      ok "removed saved conky session entries from ksmserverrc"
    else
      warn "could not clean saved conky entries from ksmserverrc"
    fi
  fi
  if [[ -f "$psr_state" ]] && grep -qi 'conky' "$psr_state" 2>/dev/null; then
    if python3 - "$psr_state" <<'PYEOF'
import sys
from pathlib import Path
p = Path(sys.argv[1])
lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
sections, cur_hdr, cur_body = [], None, []
for ln in lines:
    s = ln.strip()
    if s.startswith("[") and s.endswith("]"):
        sections.append((cur_hdr, cur_body))
        cur_hdr, cur_body = s, []
    else:
        cur_body.append(ln)
sections.append((cur_hdr, cur_body))
out_lines = []
for hdr, body in sections:
    if hdr and any("conky" in b.lower() for b in body):
        # Drop any saved app group referencing conky; filter individual keys in shared groups
        if any(k in hdr.lower() for k in ("app", "window", "client")) or any(b.lower().startswith("appid=") and "conky" in b.lower() for b in body):
            continue
        body = [b for b in body if "conky" not in b.lower()]
    if hdr is not None:
        out_lines.append(hdr)
    out_lines.extend(body)
p.write_text("\n".join(out_lines).rstrip("\n") + "\n", encoding="utf-8")
PYEOF
    then
      ok "removed saved conky entries from ~/.local/state/plasmasessionrestore"
    else
      warn "could not clean saved conky entries from ~/.local/state/plasmasessionrestore"
    fi
  fi

  # (6) Mask /usr/share/applications/conky.desktop under KDE so KService /
  # plasma-fallback-session-restore never resolves appId=conky on Plasma.
  if [[ -f /usr/share/applications/conky.desktop ]]; then
    mkdir -p "${HOME}/.local/share/applications"
    cat > "$user_conky_app" <<'EOF'
[Desktop Entry]
Type=Application
Name=conky
Exec=/bin/true
Hidden=true
NoDisplay=true
NotShowIn=KDE;
EOF
    chmod 0644 "$user_conky_app"
    ok "masked conky.desktop for KDE (${user_conky_app})"
  fi

  return 0
}

install_security_panel_widget() {
  # Deploy the securitypanel plasmoid + poller + user service on the
  # plasma path.  Every step is idempotent and non-fatal: a failure
  # here must not abort the rest of the deploy (validate_phase flags
  # whatever is missing).
  local src="${DOTFILES_DIR}/plasma/plasmoids/${SECURITY_PANEL_PLASMID}"
  local sp_src="${DOTFILES_DIR}/plasma/securitypanel"
  local dest="${HOME}/.local/share/plasma/plasmoids/${SECURITY_PANEL_PLASMID}"
  local shell_reload_needed=0

  # --- plasmoid package
  if [[ -d "$src" ]]; then
    # ~/.local/share/plasma/plasmoids/ is SHARED with every other
    # installed plasmoid — never rsync --delete at that level.  We
    # own exactly this subdirectory: remove it wholesale, then copy
    # per file — orphan-free AND idempotent (a repo revision that
    # deletes a plasmoid file must not leave the orphan behind; the
    # old additive-only loop never pruned).  kpackagetool6 -i
    # (kde-cli-tools, in DESKTOP_PLASMA_PACKAGES) is the proper
    # registration path — it is additive, so the per-file copy is
    # the source of truth.
    # Compare installed plasmoid tree before replacing so we only restart
    # plasmashell when QML/metadata actually changed (cleanly reloading QML
    # while letting plasmashell flush the user's saved Edit-Mode geometry).
    local plasmoid_changed=0
    if [[ ! -d "${dest}" ]]; then
      plasmoid_changed=1
    else
      local _rel_chk _src_f _dst_f
      while IFS= read -r -d '' _rel_chk; do
        _src_f="${src}/${_rel_chk}"
        _dst_f="${dest}/${_rel_chk}"
        if [[ ! -f "$_dst_f" ]]; then
          plasmoid_changed=1; break
        fi
        if [[ "$_rel_chk" == "contents/ui/dataconstants.qml" ]]; then
          if ! diff -q <(sed "s|@XDG_RUNTIME_DIR@|/run/user/$(id -u)|g" "$_src_f") "$_dst_f" >/dev/null 2>&1; then
            plasmoid_changed=1; break
          fi
        elif ! cmp -s "$_src_f" "$_dst_f" 2>/dev/null; then
          plasmoid_changed=1; break
        fi
      done < <(cd "$src" && find . -type f ! -path '*/__pycache__/*' ! -name '*.pyc' -printf '%P\0')
    fi

    if [[ "$plasmoid_changed" -eq 1 ]]; then
      shell_reload_needed=1
    elif have pgrep && [[ -d "${dest}" ]]; then
      local _cur_ps_pid _ps_start _newest_qml
      _cur_ps_pid="$(pgrep -u "$(id -u)" -x plasmashell 2>/dev/null | head -1 || true)"
      if [[ -n "$_cur_ps_pid" && -d "/proc/${_cur_ps_pid}" ]]; then
        _ps_start="$(stat -c '%Y' "/proc/${_cur_ps_pid}" 2>/dev/null || echo 0)"
        _newest_qml="$(find "${dest}" -type f -printf '%T@\n' 2>/dev/null | sort -nr | head -1 | cut -d. -f1 || echo 0)"
        if [[ "${_newest_qml:-0}" =~ ^[0-9]+$ && "${_ps_start:-0}" =~ ^[0-9]+$ && "$_newest_qml" -gt "$_ps_start" ]]; then
          shell_reload_needed=1
        fi
      fi
    fi
    rm -rf "${dest}"
    if have kpackagetool6; then
      kpackagetool6 -t Plasma/Applet -i "$src" >/dev/null 2>&1 \
        || warn "kpackagetool6 install failed — per-file copy still runs"
    fi
    local rel failed=0
    while IFS= read -r -d '' rel; do
      # Guarded: this function is called bare under set -e — an
      # unguarded per-file failure would abort the whole deploy, and
      # a `|| true` variant would fall through to the ok below.
      install -D -m 0644 "${src}/${rel}" "${dest}/${rel}" \
        || { warn "plasmoid copy failed: ${rel}"; failed=1; }
    done < <(cd "$src" && find . -type f \
                  ! -path '*/__pycache__/*' ! -name '*.pyc' -printf '%P\0')
    if [[ "$failed" -eq 0 ]]; then
      ok "plasmoid ${SECURITY_PANEL_PLASMID} → .local/share/plasma/plasmoids/"
    else
      warn "plasmoid ${SECURITY_PANEL_PLASMID} copied with errors — validate will flag the missing files"
    fi
    # The repo ships contents/ui/dataconstants.qml with an
    # @XDG_RUNTIME_DIR@ placeholder (QML cannot read env vars — one
    # load-bearing occurrence in dataDir, one cosmetic in a comment).
    # Rewrite the INSTALLED copy, after the install so re-deploys
    # can't clobber it.  Compute the runtime dir from `id` rather
    # than $XDG_RUNTIME_DIR: a setup run from ssh/tty may not have
    # that variable, and /run/user/<uid> is the logind-guaranteed
    # location.
    local dc="${dest}/contents/ui/dataconstants.qml"
    if [[ -f "$dc" ]] && grep -q '@XDG_RUNTIME_DIR@' "$dc" 2>/dev/null; then
      sed -i "s|@XDG_RUNTIME_DIR@|/run/user/$(id -u)|g" "$dc"
      ok "dataconstants.qml @XDG_RUNTIME_DIR@ → /run/user/$(id -u)"
    fi
  else
    warn "plasmoid source ${src} not found in repo — widget install skipped"
  fi

  # --- poller: the widget's data source.  Aggregates the helpers that
  # CONFIG_MAP_COMMON deployed to ~/.config/conky/ — that whole set
  # MUST be present or every 5 s tick fails.
  if [[ -f "${sp_src}/poller.py" ]]; then
    install -D -m 0755 "${sp_src}/poller.py" \
      "${HOME}/.local/share/dotfiles/securitypanel/poller.py"
    ok ".local/share/dotfiles/securitypanel/poller.py (0755)"
  else
    warn "poller.py missing from ${sp_src} — widget will sit on 'waiting for data'"
  fi
  if [[ -f "${sp_src}/auto_baseline.py" ]]; then
    install -D -m 0755 "${sp_src}/auto_baseline.py" \
      "${HOME}/.local/share/dotfiles/securitypanel/auto_baseline.py"
    ok ".local/share/dotfiles/securitypanel/auto_baseline.py (0755)"
  fi
  # Purge any stale Python bytecode caches so collectors never execute cached .pyc
  rm -rf "${HOME}/.config/conky/__pycache__" "${HOME}/.local/share/dotfiles/securitypanel/__pycache__" 2>/dev/null || true

  # --- remove legacy plasmashell XHR drop-in if present ---
  # DataProvider.qml now uses the 0700 per-cell Loader directly (with bounded
  # .qmlc pruning in poller.py), so we do NOT weaken plasmashell with a global
  # local file:// XMLHttpRequest override.
  local ps_drop="${HOME}/.config/systemd/user/plasma-plasmashell.service.d/securitypanel.conf"
  if [[ -f "$ps_drop" ]]; then
    rm -f "$ps_drop" 2>/dev/null || true
    rmdir "$(dirname "$ps_drop")" 2>/dev/null || true
    shell_reload_needed=1
    ok "removed legacy plasma-plasmashell.service.d/securitypanel.conf (XHR file:// restriction restored)"
  fi
  if [[ -d "${HOME}/.cache/plasmashell/qmlcache" ]]; then
    rm -rf "${HOME}/.cache/plasmashell/qmlcache" 2>/dev/null || true
    ok "purged legacy ~/.cache/plasmashell/qmlcache"
  fi
  mkdir -p -m 0700 "${HOME}/.cache/plasmashell"
  chmod 0700 "${HOME}/.cache/plasmashell" 2>/dev/null || true
  if [[ -f "${HOME}/.config/plasma-org.kde.plasma.desktop-appletsrc" ]]; then
    chmod 0600 "${HOME}/.config/plasma-org.kde.plasma.desktop-appletsrc" 2>/dev/null || true
  fi

  # --- systemd user unit.  Bound to plasma-workspace.target via a
  # relative symlink (`../dotfiles-security-panel.service`) so it works
  # cleanly in /etc/skel as well as real homes, and remove any legacy
  # default.target.wants symlink.
  local unit="${SECURITY_PANEL_UNIT}.service"
  local unit_src="${sp_src}/${unit}"
  local unit_dst="${HOME}/.config/systemd/user/${unit}"
  if [[ -f "$unit_src" ]]; then
    deploy_templated_file "$unit_src" "$unit_dst" 0644
    rm -f "${HOME}/.config/systemd/user/default.target.wants/${unit}" 2>/dev/null || true
    local wants="${HOME}/.config/systemd/user/plasma-workspace.target.wants"
    mkdir -p "$wants"
    ln -sf "../${unit}" "${wants}/${unit}"
    # Provenance-verified boot auto-baseliner oneshot (runs before poller on login)
    local ab_unit="dotfiles-auto-baseline.service"
    if [[ -f "${sp_src}/${ab_unit}" ]]; then
      deploy_templated_file "${sp_src}/${ab_unit}" "${HOME}/.config/systemd/user/${ab_unit}" 0644
      ln -sf "../${ab_unit}" "${wants}/${ab_unit}"
    fi
    if sp_user_bus && systemctl --user daemon-reload >/dev/null 2>&1; then
      if systemctl --user enable "$unit" >/dev/null 2>&1; then
        ok "user service ${SECURITY_PANEL_UNIT} enabled"
      else
        warn "systemctl --user enable failed — wants symlink written anyway"
      fi
      flush_security_panel_caches
      if systemctl --user restart "$unit" >/dev/null 2>&1; then
        sleep 1   # Type=simple — let the first tick settle before judging
        if systemctl --user is-active --quiet "$unit"; then
          ok "poller running — the widget gets data within ~5 s"
        else
          warn "poller did not come up — journalctl --user -u ${SECURITY_PANEL_UNIT}"
        fi
      else
        log "poller start skipped in this context — it will start at next login"
      fi
      # Reload plasmashell cleanly when plasmoid QML/metadata, legacy drop-in,
      # or QML mtime vs running plasmashell start time indicates stale in-memory QML.
      # Stop plasmashell FIRST, then purge qmlcache while stopped so shutdown cannot
      # rewrite stale .qmlc files, then restart cleanly (preserving Edit-Mode geometry).
      if [[ "${shell_reload_needed:-0}" -eq 1 ]] && have pgrep && pgrep -u "$(id -u)" -x plasmashell >/dev/null 2>&1; then
        local _ps_unit _old_ps_pid _new_ps_pid _i
        _ps_unit="$(sp_shell_unit)"
        _old_ps_pid="$(pgrep -u "$(id -u)" -x plasmashell 2>/dev/null | head -1 || true)"
        if [[ -n "$_ps_unit" ]]; then
          systemctl --user stop "$_ps_unit" >/dev/null 2>&1 || true
        fi
        for _i in 1 2 3 4 5 6 7 8; do
          pgrep -u "$(id -u)" -x plasmashell >/dev/null 2>&1 || break
          sleep 0.5
        done
        if pgrep -u "$(id -u)" -x plasmashell >/dev/null 2>&1 && have kquitapp6; then
          kquitapp6 plasmashell >/dev/null 2>&1 || true
          for _i in 1 2 3 4 5 6; do
            pgrep -u "$(id -u)" -x plasmashell >/dev/null 2>&1 || break
            sleep 0.5
          done
        fi
        rm -rf "${HOME}/.cache/plasmashell/qmlcache" 2>/dev/null || true
        if [[ -n "$_ps_unit" ]]; then
          systemctl --user start "$_ps_unit" >/dev/null 2>&1 || true
        fi
        for _i in 1 2 3 4 5 6 7 8 9 10; do
          _new_ps_pid="$(pgrep -u "$(id -u)" -x plasmashell 2>/dev/null | head -1 || true)"
          [[ -n "$_new_ps_pid" ]] && break
          sleep 0.5
        done
        if [[ -z "${_new_ps_pid:-}" ]] && have plasmashell; then
          nohup plasmashell >/dev/null 2>&1 &
          sleep 2
          _new_ps_pid="$(pgrep -u "$(id -u)" -x plasmashell 2>/dev/null | head -1 || true)"
        fi
        if [[ -n "${_new_ps_pid:-}" && "$_new_ps_pid" != "$_old_ps_pid" ]]; then
          ok "reloaded plasmashell (pid ${_old_ps_pid:-?} → ${_new_ps_pid}; updated widget QML active; Edit-Mode geometry preserved)"
        elif [[ -n "${_new_ps_pid:-}" ]]; then
          warn "plasmashell stayed on pid ${_new_ps_pid} — run \`systemctl --user restart plasma-plasmashell.service\` if widget UI looks stale"
        else
          warn "plasmashell did not come back automatically — run \`systemctl --user start plasma-plasmashell.service\`"
        fi
      fi
    else
      log "no user dbus in this context — ${SECURITY_PANEL_UNIT} enabled via wants symlink (starts at login)"
    fi
  else
    warn "unit ${unit_src} not found in repo — poller will not autostart"
  fi

  return 0
}

sp_seed_python() {
  # Single source for the offline appletsrc seeder — piped to python3
  # by sp_seed_offline and written to disk by sp_seed_helper_files
  # (the first-login helper runs the SAME program).
  cat <<'PYEOF'
"""Offline appletsrc seeder for the org.dotfiles.securitypanel
desktop widget.  Generated by local_setup.sh (deploy time or
first-login helper) — do not hand-edit the generator.

Usage: seed_placement <appletsrc> <Sx> <Sy> <liveW> <liveH>
  Sx, Sy : desktop grid step in px per grid unit (measured by
           local_setup.sh when a live session allows it, else 1 1).
  liveW, liveH : px size of the display the seeder runs against
           (0 0 = unknown, e.g. session down — no live row written).

Writes, idempotently:
  1. [Containments][1][Applets][N] block (immutability=1,
     plugin=org.dotfiles.securitypanel) +
     [Configuration][General] mockMode=false — reuses the existing
     applet id when present (re-deploys never create duplicates).
  2. ItemGeometries rows: SET semantics — our Applet-N entry is
     replaced on every matching row and added where missing; other
     applets' entries on those rows are preserved verbatim.

Geometry (pre-normalized fixed points — the shell's restart
normalization round-trips these unchanged, verified in the VM):
  right_units = round_half_up(W / (16*Sx)) * 16
  gh_units    = floor((H - 88) / (16*Sy)) * 16
  w_units     = round_half_up(528 / Sx / 16) * 16
  entry       = (right_units - w_units, 0, w_units, gh_units, 0)
88 px = 28 px top desktop margin + 60 px bottom panel.
WINDOW WIDTH is 528, not the 496 the content wants: the desktop
containment insets the applet CONTENT box by ~28 px (14 px shadow +
14 px frame margin, verified live 2026-09-30 on the X11 test stack —
a 496 window settled to a 468 px availableWidth, position-
independent).  528-28 = 500 px content holds the full 75-slot conky
layout at the 100-DPI 6.59 px advance; on boxes with a smaller (or
zero) inset the content is simply wider and the sections' runtime
slot budgets (SlotMeter.qml) keep the table aligned.  528 = 33*16,
so every entry stays a grid-normalization fixed point.  At
Sx = Sy = 1 this reproduces the VM-verified matrix verbatim:
  1280x720:752,0,528,624,0   1280x800:752,0,528,704,0
  1366x768:832,0,528,672,0   1600x900:1072,0,528,800,0
  1920x1080:1392,0,528,992,0 2560x1440:2032,0,528,1344,0
  3440x1440:2912,0,528,1344,0 3840x2160:3312,0,528,2064,0
"""
import math
import os
import re
import sys

PLUGIN = "org.dotfiles.securitypanel"
COMMON = [(1280, 720), (1280, 800), (1366, 768), (1600, 900),
          (1920, 1080), (1920, 1200), (2048, 1280), (2560, 1440),
          (2560, 1600), (2880, 1800), (3440, 1440), (3840, 2160),
          (1440, 2560), (2160, 3840)]
WIDTH = 528          # applet WINDOW width (px) — see docstring: the
                     # ~28 px containment inset leaves ~500 px of
                     # content, the width the table layout wants
MARGIN = 88          # 28px top + 60px bottom panel (px)
SNAP = 16            # shell normalization quantum (grid units)


def rhu(v):
    # round half-up (the shell's tie-break, per live observation)
    return int(math.floor(v + 0.5))


def entry_units(W, H, Sx, Sy):
    right = rhu(W / (SNAP * Sx)) * SNAP
    gh = ((H - MARGIN) // (SNAP * Sy)) * SNAP
    w = rhu((WIDTH / Sx) / SNAP) * SNAP
    return (max(0, right - w), 0, max(w, SNAP), max(gh, SNAP), 0)


def find_primary_containment(lines):
    """Find the primary desktop containment id (plugin=org.kde.plasma.folder
    with lowest lastScreen >= 0, or existing containment holding our plugin).
    Falls back to 1 when none exists yet."""
    cur_cid = None
    c_plugin = {}
    c_screen = {}
    c_has_us = None
    cont_hdr = re.compile(r"^\[Containments\]\[(\d+)\]$")
    app_hdr = re.compile(r"^\[Containments\]\[(\d+)\]\[Applets\]\[(\d+)\]$")
    in_app_cid = None
    for l in lines:
        s = l.strip()
        m = cont_hdr.match(s)
        if m:
            cur_cid = int(m.group(1))
            in_app_cid = None
            continue
        am = app_hdr.match(s)
        if am:
            cur_cid = None
            in_app_cid = int(am.group(1))
            continue
        if s.startswith("["):
            cur_cid = None
            in_app_cid = None
            continue
        if in_app_cid is not None and s == "plugin=" + PLUGIN:
            c_has_us = in_app_cid
        if cur_cid is not None:
            if s.startswith("plugin="):
                c_plugin[cur_cid] = s.split("=", 1)[1].strip()
            elif s.startswith("lastScreen="):
                try:
                    c_screen[cur_cid] = int(s.split("=", 1)[1].strip())
                except ValueError:
                    pass
    if c_has_us is not None:
        return c_has_us
    folders = [cid for cid, pl in c_plugin.items()
               if pl in ("org.kde.plasma.folder", "org.kde.desktopcontainment")]
    if folders:
        folders.sort(key=lambda cid: (0 if c_screen.get(cid, 99) == 0 else 1,
                                      c_screen.get(cid, 99), cid))
        return folders[0]
    return 1


def main():
    path = sys.argv[1]
    Sx = max(1, int(sys.argv[2]))
    Sy = max(1, int(sys.argv[3]))
    W, H = int(sys.argv[4]), int(sys.argv[5])
    lines = open(path).read().splitlines()

    cid = find_primary_containment(lines)
    cont_tag = "[Containments][%d]" % cid
    applet_hdr = re.compile(r"^\[Containments\]\[%d\]\[Applets\]\[(\d+)\]$" % cid)

    # locate our applet id (reuse — idempotency)
    nid = None
    for idx, l in enumerate(lines):
        if l.strip() == "plugin=" + PLUGIN:
            for j in range(idx, -1, -1):
                m = applet_hdr.match(lines[j].strip())
                if m:
                    nid = int(m.group(1))
                    break
            break
    fresh = False
    if nid is None:
        allids = [int(m) for m in re.findall(
            r"^\[Containments\]\[\d+\]\[Applets\]\[(\d+)\]$",
            "\n".join(lines), re.M)]
        nid = (max(allids) + 1) if allids else 1
        fresh = True

    # row key -> units.  Horizontal / Vertical = the fallback keys Plasma
    # uses when the live resolution has no specific row.
    rows = {
        "Horizontal": entry_units(1920, 1080, Sx, Sy),
        "Vertical":   entry_units(1080, 1920, Sx, Sy),
    }
    for (w, h) in COMMON:
        rows["%dx%d" % (w, h)] = entry_units(w, h, Sx, Sy)
    if W >= 640 and H >= 480:
        rows["%dx%d" % (W, H)] = entry_units(W, H, Sx, Sy)

    out = []
    in_c = False
    seen = set()
    for l in lines:
        s = l.strip()
        if s == cont_tag:
            in_c = True
        elif s.startswith("["):
            in_c = False
        if in_c and s.startswith("ItemGeometries"):
            key = s.split("=", 1)[0]
            if key == "ItemGeometriesHorizontal":
                res = "Horizontal"
            elif key == "ItemGeometriesVertical":
                res = "Vertical"
            else:
                res = key[len("ItemGeometries-"):]
            if res in rows:
                seen.add(res)
                pre, _, body = s.partition("=")
                entries = [e for e in body.split(";") if e]
                # Preserve existing user Edit-Mode resized geometry for this applet!
                if (not fresh) and any(e.startswith("Applet-%d:" % nid) for e in entries):
                    out.append(l)
                    continue
                entries = [e for e in entries
                           if not e.startswith("Applet-%d:" % nid)]
                x, y, ww, hh, r = rows[res]
                entries.append("Applet-%d:%d,%d,%d,%d,%d"
                               % (nid, x, y, ww, hh, r))
                out.append(pre + "=" + ";".join(entries) + ";")
                continue
        out.append(l)

    # missing rows: append at the end of the bare [cid] section
    added = [res for res in rows if res not in seen]
    ins = None
    for k, l in enumerate(out):
        if l.strip() == cont_tag:
            ins = k + 1
            while ins < len(out) and not out[ins].strip().startswith("["):
                ins += 1
            break
    if ins is None:
        out += ["", cont_tag, "formfactor=0", "immutability=1",
                "location=0", "plugin=org.kde.plasma.folder"]
        ins = len(out)
    for res in added:
        x, y, ww, hh, r = rows[res]
        if res == "Horizontal":
            key = "ItemGeometriesHorizontal"
        elif res == "Vertical":
            key = "ItemGeometriesVertical"
        else:
            key = "ItemGeometries-" + res
        out.insert(ins, "%s=Applet-%d:%d,%d,%d,%d,%d;"
                   % (key, nid, x, y, ww, hh, r))
        ins += 1

    # applet block: after the last [Containments][cid]* section
    if fresh:
        last_c = -1
        cur_c = False
        for k, l in enumerate(out):
            s = l.strip()
            if s.startswith("["):
                cur_c = s.startswith(cont_tag)
            if cur_c:
                last_c = k
        block = ["",
                 "%s[Applets][%d]" % (cont_tag, nid),
                 "immutability=1",
                 "plugin=" + PLUGIN,
                 "",
                 "%s[Applets][%d][Configuration][General]" % (cont_tag, nid),
                 "mockMode=false"]
        if last_c >= 0:
            out = out[:last_c + 1] + block + out[last_c + 1:]
        else:
            out = out + block

    # Atomic write (tmp + rename)
    tmp = path + ".tmp.%d" % os.getpid()
    with open(tmp, "w") as f:
        f.write("\n".join(out) + "\n")
    os.replace(tmp, path)
    print("seed-placement: containment %d, applet id %d (%s), %d geometry rows "
          "(Sx=%d Sy=%d)" % (cid, nid, "reused" if not fresh else "allocated",
                             len(rows), Sx, Sy))


main()
PYEOF
}

sp_seed_offline() {
  # sp_seed_offline <appletsrc> <Sx> <Sy> <W> <H>
  # Write the applet block + geometry matrix while the shell is
  # stopped.  Returns 1 if the shell is up AND cannot be stopped
  # (never write appletsrc mid-session — the session owns the file).
  local appletsrc="$1" Sx="$2" Sy="$3" W="$4" H="$5"
  local unit; unit="$(sp_shell_unit)"
  local shell_up=0
  if have pgrep && pgrep -x plasmashell >/dev/null 2>&1; then
    shell_up=1
  fi
  if [[ "$shell_up" -eq 1 ]]; then
    if [[ -z "$unit" ]] || ! sp_shell_down "$unit"; then
      log "plasmashell is up but could not be stopped — not writing appletsrc mid-session"
      return 1
    fi
  fi
  if ! sp_seed_python | python3 - "$appletsrc" "$Sx" "$Sy" "$W" "$H"; then
    if [[ "$shell_up" -eq 1 ]]; then
      sp_shell_up "$unit" || warn "plasmashell did not come back up — log out and in to restore the session"
    fi
    warn "appletsrc seed failed"
    return 1
  fi
  if [[ "$shell_up" -eq 1 ]]; then
    if ! sp_shell_up "$unit"; then
      warn "plasmashell did not come back up — log out and in to restore the session"
      return 1
    fi
  fi
  return 0
}

sp_move_applet() {
  # sp_move_applet <appletsrc> <gx> <gy> — temporary measurement
  # position: set our Applet-N entry to (gx,gy,496,160,0) on EVERY
  # ItemGeometries row (the shell reads the live-resolution row or
  # the Horizontal fallback — whichever, it lands where we point it).
  # 160 units = short measurement slot, deliberately NOT oversized:
  # the shot-diff union must span exactly y 0..240 grid units
  # (P0 y=0..160, P1 y=80..240) for the Sy derivation; a full-height
  # clamp would make the union the grid height instead.  All values
  # are 16-unit multiples, so shell normalization is a no-op
  # (fixed points).  Other applets' entries are preserved.
  python3 - "$1" "$2" "$3" <<'PYEOF'
import os, re, sys
path, gx, gy = sys.argv[1], sys.argv[2], sys.argv[3]
lines = open(path).read().splitlines()
nid = None
for idx, l in enumerate(lines):
    if l.strip() == "plugin=org.dotfiles.securitypanel":
        for j in range(idx, -1, -1):
            m = re.match(r"\[Containments\]\[1\]\[Applets\]\[(\d+)\]",
                         lines[j].strip())
            if m:
                nid = m.group(1)
                break
        break
if nid is None:
    sys.exit("no securitypanel applet in appletsrc — seed first")
# desktop applets are placed by [Containments][1]'s rows only —
# other containments (panels) have their own ItemGeometries rows
# that must be preserved verbatim
out = []
in1 = False
for l in lines:
    s = l.strip()
    if s == "[Containments][1]":
        in1 = True
    elif s.startswith("["):
        in1 = False
    if in1 and s.startswith("ItemGeometries"):
        pre, _, body = s.partition("=")
        entries = [e for e in body.split(";") if e]
        entries = [e for e in entries
                   if not e.startswith("Applet-%s:" % nid)]
        entries.append("Applet-%s:%s,%s,496,160,0" % (nid, gx, gy))
        out.append(pre + "=" + ";".join(entries) + ";")
    else:
        out.append(l)
tmp = path + ".tmp"
with open(tmp, "w") as f:
    f.write("\n".join(out) + "\n")
os.replace(tmp, path)
print("temp geometry: Applet-%s at %s,%s (measurement)" % (nid, gx, gy))
PYEOF
}

sp_seed_helper_files() {
  # One-shot first-login placement helper.  Armed when appletsrc does
  # not exist yet (fresh install, session down) — we must NOT fabricate
  # the file here: a hand-made [1]-only appletsrc would strip the
  # factory panel layout (bottom panel + systray) at first login.
  # Instead: XDG autostart runs seed-placement.sh at the first plasma
  # login, which stops the shell, seeds the standard matrix with the
  # SAME python the deploy path uses, restarts the shell, and removes
  # its own autostart entry.  Self-disarming on any later run where
  # the widget is already placed.
  local d="${HOME}/.local/share/dotfiles/securitypanel"
  mkdir -p "$d"
  sp_seed_python > "${d}/seed-placement.py"
  chmod 0755 "${d}/seed-placement.py"
  cat > "${d}/seed-placement.sh" <<'SPHELPER'
#!/usr/bin/env bash
# One-shot: place org.dotfiles.securitypanel on the desktop at first
# plasma login, then remove this autostart entry.  Never fails a
# login: every step is guarded; worst case the widget is simply not
# placed until the next login.  Generated by local_setup.sh.
state="${HOME}/.local/state"
mkdir -p "$state" 2>/dev/null || true
log() {
  echo "[securitypanel-seed $(date +%s)] $*" >> "${state}/dotfiles-securitypanel-seed.log" 2>/dev/null || true
}
autostart="${HOME}/.config/autostart/dotfiles-securitypanel-placement.desktop"
applet="${HOME}/.config/plasma-org.kde.plasma.desktop-appletsrc"
seedpy="${HOME}/.local/share/dotfiles/securitypanel/seed-placement.py"
disarm() { rm -f "$autostart"; }

# already placed (re-deploy, manual add, …) — nothing to do
if grep -q 'plugin=org.dotfiles.securitypanel' "$applet" 2>/dev/null; then
  log "widget already placed — disarming"
  disarm
  exit 0
fi
if [[ ! -f "$seedpy" ]]; then
  log "seed-placement.py missing — keeping autostart, retry next login"
  exit 0
fi

# wait for plasmashell (autostart fires around session start)
i=0
while [[ "$i" -lt 90 ]]; do
  if pgrep -x plasmashell >/dev/null 2>&1; then break; fi
  sleep 1
  i=$((i + 1))
done
if ! pgrep -x plasmashell >/dev/null 2>&1; then
  log "plasmashell never came up — retrying next login"
  exit 0
fi

# stop the shell — appletsrc is owned by the running session
unit=""
if [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" || -S "/run/user/$(id -u)/bus" ]]; then
  export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$(id -u)/bus}"
  unit="$(systemctl --user list-unit-files 2>/dev/null | awk '{print $1}' \
         | grep -E '^(plasma-plasmashell|plasmashell)\.service$' | head -1)"
fi
if [[ -n "$unit" ]]; then
  systemctl --user stop "$unit" 2>/dev/null || true
  i=0
  while [[ "$i" -lt 30 ]] && pgrep -x plasmashell >/dev/null 2>&1; do
    sleep 0.5
    i=$((i + 1))
  done
fi

# appletsrc is owned by the RUNNING session.  If the shell is still up
# here (its unit name was not recognised above, or the stop failed and
# the wait expired), a write now races KConfig's own saves — and we
# must NOT disarm on a raced attempt, so leave the helper armed: it
# re-fires next login.
if pgrep -x plasmashell >/dev/null 2>&1; then
  log "plasmashell still running (stop failed or unit unknown) — retrying next login"
  exit 0
fi

# the session should have created appletsrc by now; if not, retry later
if [[ ! -f "$applet" ]]; then
  log "appletsrc still absent after session start — retrying next login"
  if [[ -n "$unit" ]]; then
    systemctl --user start "$unit" 2>/dev/null || true
  fi
  exit 0
fi

if python3 "$seedpy" "$applet" 1 1 0 0 >> "${state}/dotfiles-securitypanel-seed.log" 2>&1; then
  log "placement seeded (standard Sx=Sy=1 matrix)"
else
  log "seed failed (see ${state}/dotfiles-securitypanel-seed.log) — retrying next login"
  if [[ -n "$unit" ]]; then
    systemctl --user start "$unit" 2>/dev/null || true
  fi
  exit 0
fi
if [[ -n "$unit" ]]; then
  systemctl --user start "$unit" 2>/dev/null || true
fi
log "done — disarming"
disarm
exit 0
SPHELPER
  chmod 0755 "${d}/seed-placement.sh"
  cat > "${HOME}/.config/autostart/dotfiles-securitypanel-placement.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=dotfiles-securitypanel-placement
Comment=One-shot: place the security panel widget on the desktop (safe to delete after first login)
Exec=${HOME}/.local/share/dotfiles/securitypanel/seed-placement.sh
X-SystemdType=simple
OnlyShowIn=KDE;
X-KDE-autostart-after=panel
Terminal=false
Hidden=false
EOF
  chmod 0644 "${HOME}/.config/autostart/dotfiles-securitypanel-placement.desktop"
  ok "first-login placement helper armed (autostart + ${d}/seed-placement.{py,sh})"
  return 0
}

seed_security_panel_placement() {
  # Desktop placement: securitypanel widget top-right on containment
  # [1] (where conky used to sit) + the multi-resolution
  # ItemGeometries matrix.  appletsrc is owned by the running shell —
  # every offline write happens while plasmashell is stopped
  # (mid-session edits race the session writer; on the VM rig
  # layout reloads crashed the shell).  Three cases:
  #
  #   A. appletsrc absent (fresh install, session down) → arm the
  #      one-shot first-login helper (sp_seed_helper_files) that
  #      seeds the standard matrix at the first plasma login.
  #   B. appletsrc present, session DOWN → offline seed with the
  #      standard matrix (Sx=Sy=1 px/unit — the VM-verified fixed
  #      points; the shell normalizes the active row at the first
  #      restart, so even if the real grid step differs the live
  #      position self-corrects once, and a later in-session deploy
  #      re-measures below).
  #   C. appletsrc present, session UP → attempt the EMPIRICAL
  #      grid-step measurement (A's 1-cell-offset method, ported):
  #      two shots of the desktop with the widget at two 16-unit
  #      grid positions, diff → Sx/Sy, then the matrix computed
  #      from the live resolution.  Any gate/analysis failure →
  #      standard matrix, logged.
  local appletsrc="${HOME}/.config/plasma-org.kde.plasma.desktop-appletsrc"

  if [[ ! -f "$appletsrc" ]]; then
    sp_seed_helper_files
    log "appletsrc not present yet — first-login helper armed (seeds placement at next plasma login)"
    return 0
  fi

  local shell_up=0
  if have pgrep && pgrep -x plasmashell >/dev/null 2>&1; then
    shell_up=1
  fi
  local unit; unit="$(sp_shell_unit)"
  if [[ "$shell_up" -eq 0 || -z "$unit" ]]; then
    # session down (or no manageable user unit) — offline seed, standard matrix
    if sp_seed_offline "$appletsrc" 1 1 0 0; then
      ok "securitypanel placement seeded (offline, standard Sx=Sy=1 matrix)"
    else
      warn "securitypanel placement not seeded (see log) — first-login helper will pick it up"
      sp_seed_helper_files
    fi
    return 0
  fi

  # --- session up: measurement gates (all must pass)
  local gates=""
  if [[ -n "${WAYLAND_DISPLAY:-}" ]] && have spectacle; then
    :
  elif [[ -n "${DISPLAY:-}" ]] && have import; then
    :
  else
    gates+="screenshot tool (spectacle/import) "
  fi
  if ! have magick && ! have convert; then
    gates+="ImageMagick "
  fi
  if ! sp_user_bus; then
    gates+="user dbus "
  fi
  if [[ -n "$gates" ]]; then
    log "grid-step measurement skipped (missing: ${gates%?}) — seeding standard matrix"
    if sp_seed_offline "$appletsrc" 1 1 0 0; then
      ok "securitypanel placement seeded (standard Sx=Sy=1 matrix)"
    else
      warn "securitypanel placement not seeded (session up, no stop path) — first-login helper will pick it up"
      sp_seed_helper_files
    fi
    return 0
  fi

  # Measurement moves the EXISTING widget to two probe positions, so
  # it only applies to re-installs (case C).  A first placement while
  # the session is up seeds the standard matrix instead (the shell's
  # restart normalization self-corrects the live row).
  if ! grep -q "plugin=${SECURITY_PANEL_PLASMID}" "$appletsrc" 2>/dev/null; then
    log "first placement with session up — standard matrix (measurement needs an existing widget)"
    if sp_seed_offline "$appletsrc" 1 1 0 0; then
      ok "securitypanel placement seeded (standard Sx=Sy=1 matrix)"
    else
      warn "securitypanel placement not seeded — first-login helper will pick it up"
      sp_seed_helper_files
    fi
    return 0
  fi

  # Skip the disruptive 3x plasmashell stop/start + spectacle screenshot
  # calibration during live re-deploys when the widget already has saved
  # geometry entries (set DOTFILES_FORCE_WIDGET_RESEED=1 to force calibration).
  if [[ "${DOTFILES_FORCE_WIDGET_RESEED:-0}" != "1" ]] \
     && grep -q 'ItemGeometries-' "$appletsrc" 2>/dev/null; then
    ok "securitypanel placement already present in live session — skipping disruptive plasmashell restart"
    return 0
  fi

  # --- empirical grid-step measurement (A's 1-cell-offset method,
  # ported).  Move the widget to two positions that are normalized
  # fixed points (16-unit snaps add zero drift at both):
  #   P0 = (64, 0),   P1 = (224, 80)   → delta (160, 80) grid units
  # Both written as short 160-unit-tall slots (496×160 — all 16-unit
  # multiples, so normalization is a no-op at either position).  The
  # diff of the two shots is the union of the two slot rectangles:
  #   bbox width  = 656·Sx px   (x spans 64..720 grid units)
  #   bbox height = 240·Sy px   (y spans 0..240 grid units)
  # (P1's bottom, 240 units, stays inside the grid at every
  # supported resolution; if the slot overflows at an exotic step the
  # sanity gates below abort and the standard matrix is seeded.)
  # → Sx = round(bw/656), Sy = round(bh/240), each sanity-gated.
  # Every appletsrc write happens while the shell is stopped; any
  # failure falls back to the standard matrix (sp_seed_offline),
  # which also restores proper geometry if a temp position was left.
  local tmpd shotA shotB
  tmpd="$(mktemp -d 2>/dev/null)" || {
    warn "mktemp failed — seeding standard matrix"
    sp_seed_offline "$appletsrc" 1 1 0 0
    return 0
  }
  # shellcheck disable=SC2064
  trap "rm -rf '$tmpd'; trap - RETURN" RETURN

  local abort_reason=""
  if ! sp_shell_down "$unit"; then
    abort_reason="could not stop plasmashell for shot 1"
  elif ! sp_move_applet "$appletsrc" 64 0; then
    abort_reason="temp geometry P0 not written"
  elif ! sp_shell_up "$unit"; then
    abort_reason="plasmashell did not come up for shot 1"
  else
    sp_unlock
    shotA="${tmpd}/A.png"
    if ! sp_screenshot "$shotA"; then
      abort_reason="screenshot A failed"
    elif ! sp_shell_down "$unit"; then
      abort_reason="could not stop plasmashell for shot 2"
    elif ! sp_move_applet "$appletsrc" 224 80; then
      abort_reason="temp geometry P1 not written"
    elif ! sp_shell_up "$unit"; then
      abort_reason="plasmashell did not come up for shot 2"
    else
      sp_unlock
      shotB="${tmpd}/B.png"
      if ! sp_screenshot "$shotB"; then
        abort_reason="screenshot B failed"
      else
        # diff → bounding box of ALL changed pixels (the union of the
        # two slot rectangles) → Sx/Sy.  -format %@ gives the trim box
        # directly; no connected-components pass (the compare mask
        # carries several colours, so its components are fragments of
        # the union, not the union itself).  Input image FIRST: this
        # ImageMagick 7 rejects -define/-connected-components before
        # the input.
        local ccbin diffmask bbox
        if have magick; then
          ccbin=magick
        else
          ccbin=convert
        fi
        diffmask="${tmpd}/diff.png"
        if [[ "$ccbin" == "magick" ]]; then
          magick compare -fuzz 8% "$shotA" "$shotB" "$diffmask" 2>/dev/null || true
          bbox="$("$ccbin" "$diffmask" -format %@ info: 2>/dev/null || true)"
        else
          compare -fuzz 8% "$shotA" "$shotB" "$diffmask" 2>/dev/null || true
          bbox="$(convert "$diffmask" -format %@ info: 2>/dev/null || true)"
        fi
        local wh
        wh="$(identify -format '%w %h' "$shotA" 2>/dev/null || true)"
        local liveW liveH
        liveW="${wh%% *}"
        liveH="${wh##* }"
        local cells
        cells="$(python3 - "$bbox" "$liveW" "$liveH" "$appletsrc" 2>"${tmpd}/py-err.txt" <<'PYEOF'
import re, sys
bbox, W, H, appletsrc = sys.argv[1:5]
W, H = int(W), int(H)
m = re.match(r"(\d+)x(\d+)\+(\d+)\+(\d+)", bbox or "")
if not m or H < 600:
    sys.exit("no changed region / screen too small")
bw, bh = int(m.group(1)), int(m.group(2))
if bw < 100 or bh < 50:
    sys.exit("changed region too small (bw=%d bh=%d)" % (bw, bh))
# expected union: x 64..720 units (656), y 0..240 units (240)
Sx = max(1, int(round(bw / 656.0)))
Sy = max(1, int(round(bh / 240.0)))
if abs(bw - 656 * Sx) > 24 * Sx or abs(bh - 240 * Sy) > 24 * Sy:
    sys.exit("implausible grid step (bw=%d bh=%d → Sx=%d Sy=%d)" % (bw, bh, Sx, Sy))
if Sx > 8 or Sy > 8:
    sys.exit("implausible grid step Sx=%d Sy=%d" % (Sx, Sy))
# collision guard: another applet overlapping P0/P1 rects on the live
# row would have displaced the widget → the numbers above are bogus
lines = open(appletsrc).read().splitlines()
key = None
for l in lines:
    if l.strip().startswith("ItemGeometries-%dx%d=" % (W, H)):
        key = l.strip()
        break
if key is None:
    for l in lines:
        if l.strip().startswith("ItemGeometriesHorizontal="):
            key = l.strip()
            break
if key is not None:
    ours = "org.dotfiles.securitypanel"
    nid = None
    for idx, l in enumerate(lines):
        if l.strip() == "plugin=" + ours:
            for j in range(idx, -1, -1):
                m2 = re.match(r"\[Containments\]\[1\]\[Applets\]\[(\d+)\]", lines[j].strip())
                if m2:
                    nid = m2.group(1)
                    break
            break
    rects = []
    for e in key.split("=", 1)[1].split(";"):
        e = e.strip()
        if not e or (nid is not None and e.startswith("Applet-%s:" % nid)):
            continue
        m3 = re.match(r"Applet-\d+:(\d+),(\d+),(\d+),(\d+)", e)
        if m3:
            x, y, w, h = (int(m3.group(1)) * Sx, int(m3.group(2)) * Sy,
                          int(m3.group(3)) * Sx, int(m3.group(4)) * Sy)
            rects.append((x, y, w, h))
    for (px, py, pw, ph) in [(64 * Sx, 0, 496 * Sx, 160 * Sy),
                             (224 * Sx, 80 * Sy, 496 * Sx, 160 * Sy)]:
        for (x, y, w, h) in rects:
            if x < px + pw and px < x + w and y < py + ph and py < y + h:
                sys.exit("another applet overlaps the measurement slot")
print("%d %d" % (Sx, Sy))
PYEOF
)" || {
          abort_reason="grid-step analysis failed: $(head -1 "${tmpd}/py-err.txt" 2>/dev/null || echo 'no output')"
          cells=""
        }
      fi
    fi
  fi

  if [[ -n "$abort_reason" ]]; then
    warn "grid-step measurement aborted (${abort_reason}) — restoring standard matrix"
    if sp_seed_offline "$appletsrc" 1 1 0 0; then
      ok "securitypanel placement re-seeded (standard Sx=Sy=1 matrix)"
    else
      warn "standard-matrix restore refused or failed — the temp measurement geometry may remain in appletsrc; re-run the seeder when the session is idle"
    fi
    # The measurement chain stopped the shell BEFORE the abort;
    # sp_seed_offline only restarts what it found UP at its own entry,
    # so a shell that died mid-measurement would never come back — and
    # the ok above would have printed on top of a session with kwin
    # but no plasmashell (no panels, no desktop).  Restore it here.
    if [[ -n "$unit" ]] && ! pgrep -x plasmashell >/dev/null 2>&1; then
      sp_shell_up "$unit" \
        || warn "plasmashell did not come back up — log out and in to restore the session"
    fi
    return 0
  fi

  local Sx Sy
  read -r Sx Sy <<< "$cells"
  # final matrix with the measured step + live resolution
  if sp_seed_offline "$appletsrc" "$Sx" "$Sy" "${liveW:-0}" "${liveH:-0}"; then
    ok "securitypanel placement seeded (measured grid step Sx=${Sx} Sy=${Sy}, live ${liveW}x${liveH})"
  else
    warn "final matrix write failed — leaving standard matrix if present"
  fi
  return 0
}

