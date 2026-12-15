pragma Singleton
import QtQml
import org.kde.plasma.core as PlasmaCore

QtObject {
    id: dataConstants

    // ── Typography (CONTRACT: replicate conky.conf @ scale 1.0) ──────
    // conky.conf: body = JetBrains Mono size 8, headers = size 9 bold.
    // The family is installed on this box (fc-list verified); if a
    // future box lacks it, Qt falls back to its default font and the
    // fixed-char-count column alignment degrades to approximate.
    readonly property string font: "JetBrains Mono"
    readonly property int bodyPointSize: 8
    readonly property int headerPointSize: 9

    // ── Severity → Plasma theme role (CONTRACT §severity vocabulary) —
    // NEVER hardcoded hex: every colour comes from the active
    // KColorScheme (CyberpunkCyan, whose values match conky's palette):
    //   ok   → positiveTextColor   0,255,65  (conky color2)
    //   warn → neutralTextColor    255,204,0 (conky color3)
    //   bad  → negativeTextColor   255,0,85  (conky color5)
    //   dim  → disabledTextColor   136,136,204 (conky color4)
    //   default → textColor        226,226,255 (conky default_color)
    //   header cyan → linkColor    0,229,255  (conky color0; closest
    //       QuickTheme accessor — see .research/notes/qml-ui.md)
    //   rx magenta → linkColor     (conky color1 255,0,204 = Visited
    //       has NO QuickTheme accessor on this install — documented
    //       deviation, see qml-ui.md)
    function severityColor(sev) {
        switch (sev) {
        case "ok":   return PlasmaCore.Theme.positiveTextColor
        case "warn": return PlasmaCore.Theme.neutralTextColor
        case "bad":  return PlasmaCore.Theme.negativeTextColor
        case "dim":  return PlasmaCore.Theme.disabledTextColor
        default:     return PlasmaCore.Theme.textColor
        }
    }

    // Path of the poller's QML data document (CONTRACT §3, transport fix
    // per .research/notes/transport-decision.md).
    //
    // The QQmlEngine caches the compiled wrapper by RESOLVED PATH and
    // constant-folds `property var data: <literal>` at first compile —
    // a same-path re-read never sees the rewritten file (proven
    // live in-session; a c mod 4 ring freezes after its first 20 s
    // cycle — transport-decision.md Result). So each document gets a
    // path the engine has never compiled before: one wrapper file per
    // 5 s wall-clock cell, security-panel-data-c{c}.qml with
    // c = floor(epoch/5 s), written exactly once. Both sides derive c
    // from the same system clock (poller: the doc's ts, widget:
    // Date.now()) — no shared state. Pruned cells stay harmless: the
    // cached unit for any path is identical to the doc that was at
    // that path.
    //
    // The runtime-dir part is a LITERAL placeholder (the token between
    // at-signs in dataDir below), not a typo: QML cannot read
    // environment variables, so the repo keeps the placeholder and the
    // deployed copy gets it sed-rewritten to the real runtime dir.
    //   Agent D2 (VM install): sed -i 's|@XDG_RUNTIME_DIR@|/run/user/1000|g'
    //   Agent E (deploy):      repo's deploy_templated_file mechanism
    // (the sed also rewrites the copy in the example above — cosmetic;
    // the load-bearing occurrence is in dataDir.)
    // The poller writes each cell file atomically (tmp + rename), so a
    // file:// read always sees a complete document.
    readonly property string dataDir: "@XDG_RUNTIME_DIR@/dotfiles"
    // Direct JSON document URL (used by XMLHttpRequest when
    // QML_XHR_ALLOW_FILE_READ=1 is set on plasma-plasmashell.service —
    // avoids compiling a new .qmlc cache file every 5 s).
    function jsonUrl() {
        return "file://" + dataDir + "/security-panel.json"
    }
    // Fallback file:// URL of the wrapper file for cell c when XHR is
    // unavailable (e.g. an un-restarted shell or Xvfb harness without env).
    function docUrl(c) {
        return "file://" + dataDir + "/security-panel-data-c" + c + ".qml"
    }
}
