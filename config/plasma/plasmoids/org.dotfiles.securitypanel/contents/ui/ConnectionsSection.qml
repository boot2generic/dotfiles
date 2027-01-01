import QtQuick
import org.kde.plasma.core as PlasmaCore

// CONNECTIONS — netstat.py, verbatim:
//   legend   "  ★=new  ∞=long  ⚠=long+public  ⏱=beacon" dim
//   colhead  "   PRO  DIR    :PORT   REMOTE             ↑BW/s    ↓BW/s    AGE PROC" dim
//   Σ line   "  Σ {total}   {pub}→public   {long} long   {new} new"
//             (+ "   {beacon} beaconing" only when beacon > 0)
//             pub/beacon counts yellow iff > 0; long count RED iff
//             (long > 0 && public > 0), yellow iff long > 0
//   row      " {marker}{proto:<3} {dir} :{lport:<5} {raddr:<16}
//             ↑{up:<8} ↓{dn:<8} {age:<3} {proc:<13}" — the WHOLE row
//             in one
//             colour by marker: ⚠→negative, ∞/⏱/★→neutral, blank→positive
//   dir      JSON "<"/">" renders as "← IN "/"→ OUT" (netstat.py's
//             arrow strings)
//   collapsed "  [{proc} ×{n}  {pub}→pub{  {new} new}  ↑{up} ↓{dn}]"
//             green, pub count yellow iff > 0
//   truncation "  …{n} more" dim — UI-side addition, conky prints
//             nothing for the cut-off rows (documented deviation)
//   empty    "  no active connections" dim (legend/colhead still show)
Column {
    id: root
    width: parent.width
    spacing: 0
    visible: doc !== undefined && doc !== null && doc.connections !== null && doc.connections !== undefined

    required property var doc

    property var _c: doc ? doc.connections : null
    property string _mode: _c && _c.mode ? String(_c.mode) : (doc && doc.telemetry_mode ? String(doc.telemetry_mode) : "workstation")
    property var _rows: _c ? _c.rows : []
    property var _collapsed: _c ? _c.collapsed : []
    property var _closed: _c && _c.recent_closed ? _c.recent_closed : []
    property bool _empty: _rows.length === 0 && _collapsed.length === 0 && _closed.length === 0
    property var _s: _c ? _c.summary : null

    property var expandedKeys: ({})
    property bool expandAllApps: false
    property string copiedKey: ""

    function toggleKey(k) {
        var next = {}
        for (var p in expandedKeys) {
            if (expandedKeys[p]) next[p] = true
        }
        next[k] = !next[k]
        expandedKeys = next
    }

    function copyCmd(k, cmd) {
        if (!cmd) return
        clipHelper.text = cmd
        clipHelper.selectAll()
        clipHelper.copy()
        copiedKey = k
        copyResetTimer.restart()
    }

    TextEdit { id: clipHelper; visible: false }
    Timer {
        id: copyResetTimer
        interval: 1500
        repeat: false
        onTriggered: root.copiedKey = ""
    }

    // Fixed non-flex slots: 1+1(marker)+3(proto)+1+5(dir)+1+6(:port)+1 + [REMOTE]
    // + 2+9(↑bw)+1+9(↓bw)+1+3(age)+1 + [PROC] = 45 fixed slots.
    // Both REMOTE (full IP:port) and PROC scale dynamically as the widget is widened.
    SlotMeter { id: _meter; frameWidth: root.width }
    readonly property int _availSlots: Math.max(18, _meter.slots - 45)
    readonly property int _raddrChars: Math.max(16, Math.min(46, Math.floor(_availSlots * 0.56)))
    readonly property int _procChars: Math.max(0, _meter.slots - 45 - _raddrChars)

    Item {
        width: root.width
        height: connHdr.implicitHeight

        SectionHeader {
            id: connHdr
            width: parent.width
            title: root._mode === "server" ? "  CONNECTIONS [SERVER RAW]" : "  CONNECTIONS"
            topSpacing: 12
        }

        Rectangle {
            visible: root._collapsed.length > 0
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            anchors.bottomMargin: 2
            width: foldLbl.implicitWidth + 10
            height: foldLbl.implicitHeight + 2
            color: root.expandAllApps ? "#3300e5ff" : "#2200ff41"
            border.color: root.expandAllApps ? PlasmaCore.Theme.linkColor : PlasmaCore.Theme.positiveTextColor
            border.width: 1
            radius: 2

            Text {
                id: foldLbl
                textFormat: Text.PlainText
                anchors.centerIn: parent
                text: root.expandAllApps ? "collapse apps ▴" : "expand apps (" + root._collapsed.length + ") ▾"
                color: PlasmaCore.Theme.textColor
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }

            MouseArea {
                anchors.fill: parent
                cursorShape: Qt.PointingHandCursor
                onClicked: root.expandAllApps = !root.expandAllApps
            }
        }
    }

    Text {
        textFormat: Text.PlainText
        text: "  ★=new ∞=long ⚠=pub/pivot ⏱=beacon ⚡=bypass ⇄=LAN ×=closed"
        color: PlasmaCore.Theme.disabledTextColor
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
        elide: Text.ElideRight
        width: parent.width
    }

    Text {
        textFormat: Text.PlainText
        width: parent.width
        text: "  PRO  DIR   :PORT  " + "REMOTE".padEnd(root._raddrChars) + "  ↑BW/s     ↓BW/s     AGE PROC"
        color: PlasmaCore.Theme.disabledTextColor
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
        elide: Text.ElideRight
    }

    // ── Σ summary ────────────────────────────────────────────────────
    Row {
        id: sigma
        spacing: 0
        visible: root._c !== undefined && root._c !== null && root._c.summary !== null && root._c.summary !== undefined && !root._empty

        Cell { text: "  Σ "; chars: 4; color: PlasmaCore.Theme.textColor }
        Text {
            textFormat: Text.PlainText
            text: String(_s ? _s.total : 0)
            color: PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        Cell { text: "   "; chars: 3; color: PlasmaCore.Theme.textColor }
        Text {
            textFormat: Text.PlainText
            text: String(_s ? _s["public"] : 0)
            color: _s && _s["public"] > 0 ? PlasmaCore.Theme.neutralTextColor : PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        Text {
            textFormat: Text.PlainText
            text: "→public"
            color: PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        Cell { text: "   "; chars: 3; color: PlasmaCore.Theme.textColor }
        Text {
            textFormat: Text.PlainText
            text: String(_s ? _s.long : 0)
            color: _s && _s.long > 0
                 ? (_s["public"] > 0 ? PlasmaCore.Theme.negativeTextColor : PlasmaCore.Theme.neutralTextColor)
                 : PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        Text {
            textFormat: Text.PlainText
            text: " long"
            color: PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        Cell { text: "   "; chars: 3; color: PlasmaCore.Theme.textColor }
        Text {
            textFormat: Text.PlainText
            text: String(_s ? _s["new"] : 0)
            color: _s && _s["new"] > 0 ? PlasmaCore.Theme.neutralTextColor : PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        Text {
            textFormat: Text.PlainText
            text: " new"
            color: PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        // beacon fragment (conky appends it only when > 0)
        Row {
            spacing: 0
            visible: _s !== null && _s !== undefined && _s.beacon > 0
            Cell {
                text: "   "; chars: 3
                color: PlasmaCore.Theme.textColor
            }
            Text {
                textFormat: Text.PlainText
                text: _s !== null && _s !== undefined ? String(_s.beacon) : ""
                color: PlasmaCore.Theme.neutralTextColor
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }
            Text {
                textFormat: Text.PlainText
                text: " beaconing"
                color: PlasmaCore.Theme.textColor
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }
        }
        // VPN split-tunnel bypass count (only when > 0)
        Row {
            spacing: 0
            visible: _s !== null && _s !== undefined && _s.bypass !== undefined && _s.bypass > 0
            Cell {
                text: "   "; chars: 3
                color: PlasmaCore.Theme.textColor
            }
            Text {
                textFormat: Text.PlainText
                text: _s !== null && _s !== undefined && _s.bypass !== undefined ? String(_s.bypass) : ""
                color: PlasmaCore.Theme.neutralTextColor
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }
            Text {
                textFormat: Text.PlainText
                text: " bypass"
                color: PlasmaCore.Theme.textColor
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }
        }
        // Lateral pivot / LAN sweep count (only when > 0)
        Row {
            spacing: 0
            visible: _s !== null && _s !== undefined && _s.pivot !== undefined && _s.pivot > 0
            Cell { text: "   "; chars: 3; color: PlasmaCore.Theme.textColor }
            Text {
                textFormat: Text.PlainText
                text: _s !== null && _s !== undefined && _s.pivot !== undefined ? String(_s.pivot) : ""
                color: PlasmaCore.Theme.negativeTextColor
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }
            Text {
                textFormat: Text.PlainText
                text: " pivot!"
                color: PlasmaCore.Theme.negativeTextColor
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }
        }
        // Threat-intelligence feed match count (only when > 0)
        Row {
            spacing: 0
            visible: _s !== null && _s !== undefined && _s.threat !== undefined && _s.threat > 0
            Cell { text: "   "; chars: 3; color: PlasmaCore.Theme.textColor }
            Text {
                textFormat: Text.PlainText
                text: _s !== null && _s !== undefined && _s.threat !== undefined ? String(_s.threat) : ""
                color: PlasmaCore.Theme.negativeTextColor
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }
            Text {
                textFormat: Text.PlainText
                text: " threat!"
                color: PlasmaCore.Theme.negativeTextColor
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }
        }
    }

    // ── detail rows (clickable forensic ancestry drawer) ────────────
    Repeater {
        model: root._rows
        Column {
            id: cWrap
            width: root.width
            spacing: 0

            property var _m: modelData
            property string _key: String(_m.proto) + ":" + String(_m.lport) + ":" + String(_m.raddr)
            property bool _hasDetail: _m.detail !== null && _m.detail !== undefined && String(_m.detail).length > 0
            property bool _open: root.expandedKeys[_key] === true
            property color _main: DataConstants.severityColor(_m.sev)
            property string _dirStr: _m.dir === "<" ? "← IN " : "→ OUT"

            Item {
                width: root.width
                height: cRow.implicitHeight

                Row {
                    id: cRow
                    spacing: 0
                    Cell { text: " "; chars: 1; color: cWrap._main }
                    Cell { text: cWrap._m.marker; chars: 1; color: cWrap._main }
                    Cell { text: cWrap._m.proto.padEnd(3); chars: 3; color: cWrap._main }
                    Cell { text: " "; chars: 1; color: cWrap._main }
                    Cell { text: cWrap._dirStr; chars: 5; color: cWrap._main }
                    Cell { text: " "; chars: 1; color: cWrap._main }
                    Cell { text: ":" + String(cWrap._m.lport).padEnd(5); chars: 6; color: cWrap._main }
                    Cell { text: " "; chars: 1; color: cWrap._main }
                    Cell {
                        text: (cWrap._m.full_remote && String(cWrap._m.full_remote).length > 0)
                              ? String(cWrap._m.full_remote) : String(cWrap._m.raddr)
                        chars: root._raddrChars
                        color: cWrap._main
                    }
                    Cell { text: "  "; chars: 2; color: cWrap._main }
                    Cell { text: "↑" + cWrap._m.up_human.padEnd(8); chars: 9; color: cWrap._main }
                    Cell { text: " "; chars: 1; color: cWrap._main }
                    Cell { text: "↓" + cWrap._m.down_human.padEnd(8); chars: 9; color: cWrap._main }
                    Cell { text: " "; chars: 1; color: cWrap._main }
                    Cell { text: cWrap._m.age_str.padEnd(3); chars: 3; color: cWrap._main }
                    Cell { text: " "; chars: 1; color: cWrap._main }
                    Cell { text: cWrap._m.proc; chars: root._procChars; color: cWrap._main }
                }

                MouseArea {
                    anchors.fill: parent
                    enabled: cWrap._hasDetail
                    cursorShape: cWrap._hasDetail ? Qt.PointingHandCursor : Qt.ArrowCursor
                    onClicked: root.toggleKey(cWrap._key)
                }
            }

            Rectangle {
                visible: cWrap._open && cWrap._hasDetail
                width: root.width
                height: visible ? cdCol.implicitHeight + 8 : 0
                color: "#cc080c14"
                border.color: cWrap._main
                border.width: 1
                radius: 3

                Column {
                    id: cdCol
                    anchors { left: parent.left; right: parent.right; top: parent.top; margins: 4 }
                    spacing: 2

                    Repeater {
                        model: cWrap._hasDetail ? String(cWrap._m.detail).split("\n") : []
                        Text {
                            textFormat: Text.PlainText
                            width: cdCol.width
                            text: "  " + modelData
                            color: PlasmaCore.Theme.textColor
                            font.family: DataConstants.font
                            font.pointSize: DataConstants.bodyPointSize
                            wrapMode: Text.WrapAnywhere
                        }
                    }

                    Row {
                        visible: cWrap._m.cmd !== null && cWrap._m.cmd !== undefined && String(cWrap._m.cmd).length > 0
                        width: parent.width
                        spacing: 6

                        Text {
                            textFormat: Text.PlainText
                            width: Math.max(0, parent.width - ccPill.width - 6)
                            text: "$ " + (cWrap._m.cmd ? cWrap._m.cmd : "")
                            color: PlasmaCore.Theme.disabledTextColor
                            font.family: DataConstants.font
                            font.pointSize: DataConstants.bodyPointSize
                            elide: Text.ElideRight
                        }

                        Rectangle {
                            id: ccPill
                            width: ccLbl.implicitWidth + 8
                            height: ccLbl.implicitHeight + 2
                            color: "#3300e5ff"
                            border.color: PlasmaCore.Theme.highlightColor
                            border.width: 1
                            radius: 2

                            Text {
                                textFormat: Text.PlainText
                                id: ccLbl
                                anchors.centerIn: parent
                                text: root.copiedKey === cWrap._key ? "copied ✓" : "copy"
                                color: PlasmaCore.Theme.textColor
                                font.family: DataConstants.font
                                font.pointSize: DataConstants.bodyPointSize
                            }

                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.copyCmd(cWrap._key, cWrap._m.cmd)
                            }
                        }
                    }
                }
            }
        }
    }

    // ── recently-closed transient connections (15s trail, × marker) ─
    Repeater {
        model: root._closed
        Row {
            spacing: 0
            property var _m: modelData
            property color _col: DataConstants.severityColor(_m.sev ? _m.sev : "dim")
            property string _dirStr: _m.dir === "<" ? "← IN " : "→ OUT"

            Cell { text: " "; chars: 1; color: _col }
            Cell { text: "×"; chars: 1; color: _col }
            Cell { text: String(_m.proto).padEnd(3); chars: 3; color: _col }
            Cell { text: " "; chars: 1; color: _col }
            Cell { text: _dirStr; chars: 5; color: _col }
            Cell { text: " "; chars: 1; color: _col }
            Cell { text: ":" + String(_m.lport).padEnd(5); chars: 6; color: _col }
            Cell { text: " "; chars: 1; color: _col }
            Cell {
                text: (_m.full_remote && String(_m.full_remote).length > 0)
                      ? String(_m.full_remote) : String(_m.raddr)
                chars: root._raddrChars
                color: _col
            }
            Cell { text: "  "; chars: 2; color: _col }
            Cell { text: "↑" + String(_m.up_human).padEnd(8); chars: 9; color: _col }
            Cell { text: " "; chars: 1; color: _col }
            Cell { text: "↓" + String(_m.down_human).padEnd(8); chars: 9; color: _col }
            Cell { text: " "; chars: 1; color: _col }
            Cell { text: String(_m.age_str).padEnd(3); chars: 3; color: _col }
            Cell { text: " "; chars: 1; color: _col }
            Cell { text: _m.proc; chars: root._procChars; color: _col }
        }
    }

    // ── verified normal app traffic profile rows (clickable drawer) ──
    Repeater {
        model: root._collapsed
        Column {
            id: aWrap
            width: root.width
            spacing: 0

            property var _m: modelData
            property string _key: "app:" + String(_m.proc) + ":" + String(_m.exe ? _m.exe : "")
            property bool _hasDetail: _m.detail !== null && _m.detail !== undefined && String(_m.detail).length > 0
            property bool _open: root.expandAllApps || root.expandedKeys[_key] === true
            property color _base: _m.sev === "warn" ? PlasmaCore.Theme.neutralTextColor : PlasmaCore.Theme.positiveTextColor
            property string _pidStr: (
                (_m.pids !== undefined && _m.pids !== null && _m.pids > 1)
                ? " · " + String(_m.pids) + "pids"
                : (_m.root_pid !== undefined && _m.root_pid !== null ? " · pid " + String(_m.root_pid) : "")
            )
            property string _metaStr: (
                _pidStr
                + (_m.hosts !== undefined && _m.hosts !== null ? " · " + _m.hosts + "h" : "")
                + (_m.local !== undefined && _m.local !== null && _m.local > 0 ? " · " + _m.local + " local" : "")
                + (_m.profile ? " · " + String(_m.profile) : "")
                + (_m.verdict ? " · " + String(_m.verdict) : "")
            )

            Item {
                width: root.width
                height: aRow.implicitHeight

                Text {
                    id: aRow
                    textFormat: Text.PlainText
                    width: root.width
                    elide: Text.ElideRight
                    color: aWrap._base
                    font.family: DataConstants.font
                    font.pointSize: DataConstants.bodyPointSize
                    text: "  ✓ [" + String(aWrap._m.proc) + " ×" + String(aWrap._m.count)
                          + aWrap._metaStr
                          + (aWrap._m["new"] > 0 ? " · " + String(aWrap._m["new"]) + " new" : "")
                          + "  ↑" + String(aWrap._m.up_human) + " ↓" + String(aWrap._m.down_human)
                          + "]" + (aWrap._hasDetail ? (aWrap._open ? " ▾" : " ▸") : "")
                }

                MouseArea {
                    anchors.fill: parent
                    enabled: aWrap._hasDetail
                    cursorShape: aWrap._hasDetail ? Qt.PointingHandCursor : Qt.ArrowCursor
                    onClicked: root.toggleKey(aWrap._key)
                }
            }

            Rectangle {
                visible: aWrap._open && aWrap._hasDetail
                width: root.width
                height: visible ? adCol.implicitHeight + 8 : 0
                color: "#cc080c14"
                border.color: aWrap._base
                border.width: 1
                radius: 3

                Column {
                    id: adCol
                    anchors { left: parent.left; right: parent.right; top: parent.top; margins: 4 }
                    spacing: 2

                    Repeater {
                        model: aWrap._hasDetail ? String(aWrap._m.detail).split("\n") : []
                        Text {
                            textFormat: Text.PlainText
                            width: adCol.width
                            text: "  " + modelData
                            color: PlasmaCore.Theme.textColor
                            font.family: DataConstants.font
                            font.pointSize: DataConstants.bodyPointSize
                            wrapMode: Text.WrapAnywhere
                        }
                    }

                    Row {
                        visible: aWrap._m.cmd !== null && aWrap._m.cmd !== undefined && String(aWrap._m.cmd).length > 0
                        width: parent.width
                        spacing: 6

                        Text {
                            textFormat: Text.PlainText
                            width: Math.max(0, parent.width - acPill.width - 6)
                            text: "$ " + (aWrap._m.cmd ? aWrap._m.cmd : "")
                            color: PlasmaCore.Theme.disabledTextColor
                            font.family: DataConstants.font
                            font.pointSize: DataConstants.bodyPointSize
                            elide: Text.ElideRight
                        }

                        Rectangle {
                            id: acPill
                            width: acLbl.implicitWidth + 8
                            height: acLbl.implicitHeight + 2
                            color: "#3300e5ff"
                            border.color: PlasmaCore.Theme.highlightColor
                            border.width: 1
                            radius: 2

                            Text {
                                textFormat: Text.PlainText
                                id: acLbl
                                anchors.centerIn: parent
                                text: root.copiedKey === aWrap._key ? "copied ✓" : "copy"
                                color: PlasmaCore.Theme.textColor
                                font.family: DataConstants.font
                                font.pointSize: DataConstants.bodyPointSize
                            }

                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.copyCmd(aWrap._key, aWrap._m.cmd)
                            }
                        }
                    }
                }
            }
        }
    }

    // ── truncated note / empty state ────────────────────────────────
    Text {
        textFormat: Text.PlainText
        visible: root._c !== null && root._c !== undefined && !root._empty
               && root._c.truncated > 0
        text: visible ? "  …" + root._c.truncated + " more" : ""
        color: PlasmaCore.Theme.disabledTextColor
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
    }

    Text {
        textFormat: Text.PlainText
        visible: root._empty
        text: "  no active connections"
        color: PlasmaCore.Theme.disabledTextColor
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
    }
}
