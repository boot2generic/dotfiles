import QtQuick
import org.kde.plasma.core as PlasmaCore

// HEALTH — conky block from health.py, verbatim:
//   "●" sev-coloured, one space, label padEnd(18) dim, text sev-coloured
//   detail (when present) on the next line, 20-space indent, dim.
// 24 checks, fixed order — the Repeater preserves doc.health order.
//
// The Repeater item is a Column (NOT a plain Item wrapper): a plain
// Item has implicitHeight 0, which would make the parent Column
// under-report its size and let the next section overlap these rows.
Column {
    id: root
    width: parent.width
    spacing: 0
    visible: doc !== undefined && doc !== null

    required property var doc

    // Runtime slot budget (SlotMeter.qml): row is ●(1) + label(18) +
    // text; 54 keeps conky's layout on 75+-slot frames and shrinks on
    // narrower ones (X11 test stack: 70 slots → 51) so the row never
    // runs past the frame.
    SlotMeter { id: _meter; frameWidth: root.width }
    property int _textChars: Math.max(0, Math.min(54, _meter.slots - 19))

    SectionHeader { title: "  HEALTH"; topSpacing: 12 }

    Repeater {
        model: root.doc ? root.doc.health : []
        Column {
            width: root.width
            spacing: 0

            Row {
                spacing: 0
                Cell {
                    // ● in a 1-char cell (not a free Text): its glyph is
                    // wider than one slot (~1.7 at 100 DPI) but the cell
                    // keeps the ROW total fixed — the overshoot paints
                    // over the label's lead space, like the ∞/★ markers
                    // in ConnectionsSection.  A free Text would ADD its
                    // glyph width to the row total (2026-09-30: that
                    // pushed this row past the 496 px frame on 100-DPI
                    // displays, hard-clipping the value tail).
                    text: "●"
                    chars: 1
                    color: DataConstants.severityColor(modelData.sev)
                }
                Cell {
                    text: " " + modelData.label.padEnd(17)
                    chars: 18
                    color: PlasmaCore.Theme.disabledTextColor
                }
                Cell {
                    // row total 1+18+_textChars: 73 slots on a 75+-slot
                    // frame, 70 on the X11 test stack's 468 px content
                    // box — never past the frame; elides beyond
                    // (Cell.qml).
                    text: modelData.text
                    chars: root._textChars
                    color: DataConstants.severityColor(modelData.sev)
                }
            }

            Text {
                width: parent.width
                visible: modelData.detail !== null && modelData.detail !== undefined
                text: "                    " + modelData.detail
                color: PlasmaCore.Theme.disabledTextColor
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
                // Detail lines carry unbounded tails (e.g. a list of
                // failed service names) — elide at the frame instead
                // of wrapping or running past it.
                elide: Text.ElideRight
            }
        }
    }
}
