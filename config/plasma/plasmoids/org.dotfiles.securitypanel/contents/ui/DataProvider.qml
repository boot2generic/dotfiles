import QtQuick

// DataProvider — the ONE bridge abstraction (CONTRACT §3, transport fix
// per .research/notes/transport-decision.md).
//
// Everything the section components read hangs off this item:
//   panelDoc         the contract document (var) or undefined
//   waitingForData   never received a document yet (first paint)
//   stale            last successful read older than staleAfterMs
//   mockMode         true → bundled MockData, loader never activates
//
// NOTE (Agent D): the document property is named `panelDoc`, not `data`.
// `data` is an ambient property on Item in this Qt 6.8 plasmashell QML
// context (a plain Item answers `.data` with an object), so declaring
// `property var data:` collided with it and the binding misresolved to a
// sibling Timer (D-PROBE evidence in session-integration.md §4 F1).
//
// Transport (wall-clock cell files — the fix for the QQmlEngine
// path-keyed component cache, session-integration.md §5):
//
//   The engine caches a compiled wrapper by RESOLVED PATH and the
//   wrapper's `property var data: <literal>` initializer is constant-
//   folded at first compile, so a same-path file:// re-read is frozen
//   forever (proven live: a 4-slot c mod 4 ring served its first-
//   compiled units after one 20 s cycle — transport-decision.md
//   Result). The poller instead writes each document to its own 5 s
//   wall-clock cell file, named exactly once per cell:
//       cell c = floor(epoch / 5)   →   security-panel-data-c{c}.qml
//   (poller derives c from the doc's ts; we derive it from Date.now() —
//   same system clock). Each tick we load the candidates c{c}, c{c-1},
//   then c{c-2} in order — the newest possible documents at that
//   instant. The poller publishes grid-aligned (spawn at each 5 s
//   boundary), so c{c-1}'s file is present throughout all of cell c and
//   every tick catches something; c{c-2} covers a slow tick that
//   overran the grid and skipped a cell (transport-decision.md Result).
//   A path written once means the cached unit always matches the file
//   on disk, so the cache is harmless; older cells are pruned by the
//   poller and their cached units self-bound by the engine's trim
//   policy.
//
//   Acceptance: a candidate is accepted iff loader.status === Ready AND
//   loader.item.data.ts > lastGoodTs (strictly-newest wins). Ready-but-
//   old (stale cached unit / same-cell doc already accepted) → next
//   candidate. Error (file missing / poller down) → next candidate.
//   If neither advances ts, keep lastGood: the freshness watchdog below
//   flips `stale` after 15 s (first-ever acceptance starts that clock,
//   as before).
//
// ── FALLBACK SWAP POINT (CONTRACT §3 — Wave 2 only) ────────────────
// If the file:// Loader transport proves insufficient, replace the
// Loader + tickTimer + request() below with another mechanism producing
// the same `panelDoc` shape. Section components do NOT change — they
// only consume the four properties above.
// ───────────────────────────────────────────────────────────────────
Item {
    id: dataProvider

    // main.qml passes plasmoid.configuration.mockMode === true
    property bool mockMode: false

    readonly property int intervalMs: 2500
    readonly property int staleAfterMs: 15000

    property var lastGood: undefined
    // doc ts of lastGood (acceptance gate). var (NOT int): an int here
    // truncates the float ts, so the SAME frozen doc (ts=N.827) always
    // compares > N and gets re-accepted on every reload — resetting
    // lastSuccessMs and silently suppressing the stale indicator
    // (observed live, transport-decision.md Result).
    property var lastGoodTs: 0
    property var lastSuccessMs: -1
    property bool stale: false

    readonly property bool waitingForData:
        !mockMode && lastSuccessMs === -1

    // NOTE (Agent D): kept a plain binding on lastGood/mockMode. The
    // original form referenced loader.item.data inside this var binding
    // (forward ref to the Loader below) and the Qt 6.8 QML compiler
    // rejected it: "Invalid property assignment: data is a read-only
    // property" at the first Timer. lastGood is set in onStatusChanged,
    // so this binding stays live.
    property var panelDoc: mockMode ? MockData.data : lastGood

    // ── transport state: per-cell QML Loader (zero QML_XHR_ALLOW_FILE_READ) ─
    property var _candUrls: []
    property int _candIdx: -1

    function _acceptDoc(d) {
        if (d && typeof d.ts === "number" && d.ts > lastGoodTs) {
            lastGood = d
            lastGoodTs = d.ts
            lastSuccessMs = Date.now()
            stale = false
            return true
        }
        return false
    }

    function request() {
        // Load newest per-cell QML wrapper directly from 0700 $XDG_RUNTIME_DIR/dotfiles/.
        // Does NOT require QML_XHR_ALLOW_FILE_READ=1 on plasmashell (keeps Qt's
        // global file:// XHR restriction intact for all desktop plasmoids & apps).
        var c = Math.floor(Date.now() / 1000 / 5)
        _candUrls = [
            DataConstants.docUrl(c),
            DataConstants.docUrl(c - 1),
            DataConstants.docUrl(c - 2),
            DataConstants.docUrl(c - 3),
            DataConstants.docUrl(c - 4),
            DataConstants.docUrl(c - 5)
        ]
        loadCandidate(0)
    }

    function loadCandidate(i) {
        if (i >= _candUrls.length) {
            // Neither candidate advanced ts — keep lastGood; the
            // freshness watchdog flips `stale` after staleAfterMs.
            _candIdx = -1
            return
        }
        _candIdx = i
        // Blank-then-set: a direct URL→URL source change keeps the
        // Loader status Ready (item swap) and emits NO statusChanged —
        // the acceptance/advance logic below would never run. Forcing
        // "" first (Ready→Null, then Null→…→Ready) guarantees a status
        // transition for every candidate load.
        loader.source = ""
        loader.source = _candUrls[i]
    }

    Timer {
        id: tickTimer
        interval: dataProvider.intervalMs
        repeat: true
        running: !dataProvider.mockMode
        triggeredOnStart: true
        onTriggered: dataProvider.request()
    }

    Loader {
        id: loader
        active: !dataProvider.mockMode
        onStatusChanged: {
            if (_candIdx === -1)
                return
            // Ignore events for a URL we already moved on from (a
            // superseded candidate's abort/late status would otherwise
            // re-enter the machine).
            if (loader.source.toString() !== _candUrls[_candIdx])
                return
            if (status === Loader.Ready) {
                var d = item && item.data ? item.data : undefined
                if (_acceptDoc(d)) {
                    _candIdx = -1
                } else {
                    // Ready but not newer (stale cached unit, or the
                    // doc already accepted via the other candidate):
                    // advance to the next candidate.
                    loadCandidate(_candIdx + 1)
                }
            } else if (status === Loader.Error) {
                // File missing (poller hasn't written this cell yet, or
                // is down): advance to the next candidate.
                loadCandidate(_candIdx + 1)
            }
            // Loading / Null: nothing to do.
        }
    }

    // Freshness watchdog: recompute `stale` every second so the
    // binding stays live without a Date.now() in an update-free binding.
    Timer {
        id: freshnessTimer
        interval: 1000
        repeat: true
        running: !dataProvider.mockMode
        onTriggered: {
            dataProvider.stale = dataProvider.lastSuccessMs !== -1
                && (Date.now() - dataProvider.lastSuccessMs)
                   > dataProvider.staleAfterMs
        }
    }
}
