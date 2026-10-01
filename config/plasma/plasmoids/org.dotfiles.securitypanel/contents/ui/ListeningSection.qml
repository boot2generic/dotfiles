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

    // 3+3+2+6+2+18 = 34 fixed; the "bad" row's separator takes 2, not
    // 1 — budget against 35 so neither row shape overflows.
    SlotMeter { id: _meter; frameWidth: root.width }
    property int _exeChars: Math.max(0, Math.min(40, _meter.slots - 35))

    SectionHeader { title: "  LISTENING PORTS"; topSpacing: 12 }

    Text {
        text: "  PRO  :PORT   PROCESS"
        color: PlasmaCore.Theme.disabledTextColor
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
    }

    Repeater {
        model: root.rows
        Row {
            spacing: 0

            property var _m: modelData
            property color _main:
                _m.sev === "ok" ? PlasmaCore.Theme.positiveTextColor
                : _m.sev === "bad" ? PlasmaCore.Theme.negativeTextColor
                : PlasmaCore.Theme.neutralTextColor
            property color _tail: _m.sev === "warn" ? PlasmaCore.Theme.textColor : _main

            Cell {
                text: _m.sev === "ok" ? "   " : " " + _m.marker + " "
                chars: 3
                color: _main
            }
            Cell { text: _m.proto.padEnd(3); chars: 3; color: _main }
            Cell { text: "  "; chars: 2; color: _main }
            Cell { text: ":" + String(_m.port).padEnd(5); chars: 6; color: _main }
            Cell { text: "  "; chars: 2; color: _main }
            Cell {
                text: _m.proc
                chars: 18
                color: _main
            }
            Cell {
                text: _m.sev === "bad" ? "  " : " "
                chars: _m.sev === "bad" ? 2 : 1
                color: _tail
            }
            Cell {
                text: _m.exe
                chars: 40
                color: _tail
            }
        }
    }

    Text {
        visible: root.rows.length === 0
        text: "  none"
        color: PlasmaCore.Theme.disabledTextColor
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
    }
}
