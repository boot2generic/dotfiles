import QtQuick
import org.kde.plasma.core as PlasmaCore

// LISTENING PORTS — listenports.py, verbatim:
//   column header "  PRO  :PORT   PROCESS" dim
//   bad  row: "⚠ " marker, whole row negative (255,0,85)
//   warn  row: "★ " marker, marker→proc neutral, exe default
//   ok    row: 3 leading spaces, whole row positive (0,255,65)
//   empty: "  none" dim
// proc and exe are char-budget Cells (18 + 40) — long names/paths
// elide at the frame instead of wrapping or running past the widget
// (2026-09-29 overflow fix; see Cell.qml).  All other columns are
// fixed Cells.  exe is the row's flex column (SlotMeter.qml): 40 on
// a 75+-slot frame, shrunk on narrower ones (X11 test stack:
// 70 slots → 35) so even the 2-slot "bad" separator row stays in.
Column {
    id: root
    width: parent.width
    spacing: 0
    visible: doc !== undefined && doc !== null && doc.listening !== null && doc.listening !== undefined

    required property var doc

    property var rows: doc && doc.listening ? doc.listening.rows : []

    // 3(marker)+3(proto)+2+6(:port)+2 + [proc] + 2(sep) + [exe] = 18 fixed overhead.
    // Both PROCESS and EXECUTABLE scale dynamically with the user-resized widget width.
    SlotMeter { id: _meter; frameWidth: root.width }
    readonly property int _availSlots: Math.max(18, _meter.slots - 18)
    readonly property int _procChars: Math.max(12, Math.min(28, Math.floor(_availSlots * 0.32)))
    readonly property int _exeChars: Math.max(0, _meter.slots - 18 - _procChars)

    property var expandedKeys: ({})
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

    SectionHeader { title: "  LISTENING PORTS"; topSpacing: 12 }

    Text {
        textFormat: Text.PlainText
        width: parent.width
        text: "   PRO  :PORT   " + "PROCESS".padEnd(root._procChars) + " EXECUTABLE"
        color: PlasmaCore.Theme.disabledTextColor
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
        elide: Text.ElideRight
    }

    Repeater {
        model: root.rows
        Column {
            id: lWrap
            width: root.width
            spacing: 0

            property var _m: modelData
            property string _key: String(_m.proto) + ":" + String(_m.port) + ":" + String(_m.proc)
            property bool _hasDetail: _m.detail !== null && _m.detail !== undefined && String(_m.detail).length > 0
            property bool _open: root.expandedKeys[_key] === true
            property color _main:
                _m.sev === "ok" ? PlasmaCore.Theme.positiveTextColor
                : _m.sev === "bad" ? PlasmaCore.Theme.negativeTextColor
                : PlasmaCore.Theme.neutralTextColor
            property color _tail: _m.sev === "warn" ? PlasmaCore.Theme.textColor : _main

            Item {
                width: root.width
                height: lRow.implicitHeight

                Row {
                    id: lRow
                    spacing: 0
                    Cell {
                        text: lWrap._m.sev === "ok" ? "   " : " " + lWrap._m.marker + " "
                        chars: 3
                        color: lWrap._main
                    }
                    Cell { text: lWrap._m.proto.padEnd(3); chars: 3; color: lWrap._main }
                    Cell { text: "  "; chars: 2; color: lWrap._main }
                    Cell { text: ":" + String(lWrap._m.port).padEnd(5); chars: 6; color: lWrap._main }
                    Cell { text: "  "; chars: 2; color: lWrap._main }
                    Cell { text: lWrap._m.proc; chars: root._procChars; color: lWrap._main }
                    Cell {
                        text: lWrap._m.sev === "bad" ? "  " : " "
                        chars: lWrap._m.sev === "bad" ? 2 : 1
                        color: lWrap._tail
                    }
                    Cell {
                        text: lWrap._m.exe
                        chars: root._exeChars
                        color: lWrap._tail
                        elideMode: Text.ElideLeft
                    }
                }

                MouseArea {
                    anchors.fill: parent
                    enabled: lWrap._hasDetail
                    cursorShape: lWrap._hasDetail ? Qt.PointingHandCursor : Qt.ArrowCursor
                    onClicked: root.toggleKey(lWrap._key)
                }
            }

            Rectangle {
                visible: lWrap._open && lWrap._hasDetail
                width: root.width
                height: visible ? ldCol.implicitHeight + 8 : 0
                color: "#cc080c14"
                border.color: lWrap._main
                border.width: 1
                radius: 3

                Column {
                    id: ldCol
                    anchors { left: parent.left; right: parent.right; top: parent.top; margins: 4 }
                    spacing: 2

                    Repeater {
                        model: lWrap._hasDetail ? String(lWrap._m.detail).split("\n") : []
                        Text {
                            textFormat: Text.PlainText
                            width: ldCol.width
                            text: "  " + modelData
                            color: PlasmaCore.Theme.textColor
                            font.family: DataConstants.font
                            font.pointSize: DataConstants.bodyPointSize
                            wrapMode: Text.WrapAnywhere
                        }
                    }

                    Row {
                        visible: lWrap._m.cmd !== null && lWrap._m.cmd !== undefined && String(lWrap._m.cmd).length > 0
                        width: parent.width
                        spacing: 6

                        Text {
                            textFormat: Text.PlainText
                            width: Math.max(0, parent.width - lpPill.width - 6)
                            text: "$ " + (lWrap._m.cmd ? lWrap._m.cmd : "")
                            color: PlasmaCore.Theme.disabledTextColor
                            font.family: DataConstants.font
                            font.pointSize: DataConstants.bodyPointSize
                            elide: Text.ElideRight
                        }

                        Rectangle {
                            id: lpPill
                            width: lpLbl.implicitWidth + 8
                            height: lpLbl.implicitHeight + 2
                            color: "#3300e5ff"
                            border.color: PlasmaCore.Theme.highlightColor
                            border.width: 1
                            radius: 2

                            Text {
                                textFormat: Text.PlainText
                                id: lpLbl
                                anchors.centerIn: parent
                                text: root.copiedKey === lWrap._key ? "copied ✓" : "copy"
                                color: PlasmaCore.Theme.textColor
                                font.family: DataConstants.font
                                font.pointSize: DataConstants.bodyPointSize
                            }

                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.copyCmd(lWrap._key, lWrap._m.cmd)
                            }
                        }
                    }
                }
            }
        }
    }

    Text {
        textFormat: Text.PlainText
        visible: root.rows.length === 0
        text: "  none"
        color: PlasmaCore.Theme.disabledTextColor
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
    }
}
