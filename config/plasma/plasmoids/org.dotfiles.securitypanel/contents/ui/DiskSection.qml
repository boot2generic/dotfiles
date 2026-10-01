import QtQuick
import org.kde.plasma.core as PlasmaCore

// DISK — conky's fs section + I/O line, verbatim layout:
//   <mount padEnd(7)> <used> / <size>  (<pct>%)
//   [210×4 fs_bar: green fill at pct%, dim track for the rest]
//   "I/O    " dim + "▲ <write human>  ▼ <read human>" default
// NOTE (▲/▼): conky's template reads `▲ ${diskio_write}/s  ▼
// ${diskio_read}/s` — the UP-triangle carries WRITE and the
// DOWN-triangle READ (mirrors the NETWORK section's arrow usage).
//
// Deviation: the contract JSON only carries raw disk io bytes/sec
// (io.read_bps / io.write_bps), so the humanisation happens HERE —
// humanBps() below, same style as the network rates in the JSON
// ("0.0 B/s", "204.8 KB/s", "1.8 MB/s"). One of the three documented
// QML-side formatting exceptions (see .research/notes/qml-ui.md).
Column {
    id: root
    width: parent.width
    spacing: 0
    visible: doc !== undefined && doc !== null && doc.disk !== null && doc.disk !== undefined

    required property var doc

    SectionHeader { title: "  DISK"; topSpacing: 12 }

    Repeater {
        model: root.doc && root.doc.disk ? (root.doc.disk.mounts ? root.doc.disk.mounts : []) : []
        Column {
            width: root.width
            spacing: 0

            Row {
                spacing: 0
                Cell { text: modelData.mount.padEnd(7); chars: 7; color: PlasmaCore.Theme.disabledTextColor }
                Text {
                    text: modelData.used + " / " + modelData.size + "  (" + modelData.pct + "%)"
                    color: PlasmaCore.Theme.textColor
                    font.family: DataConstants.font
                    font.pointSize: DataConstants.bodyPointSize
                }
            }

            // fs_bar: conky bar_w=210 bar_h=4, colour2 (green).
            // An Item wrapper carries the 4 px: QQuickRowColumn's
            // implicitWidth/implicitHeight are READ-ONLY (computed from
            // the children's implicit sizes), so `Row { implicitHeight: 4 }`
            // is a compile error — the Row of Rectangles reports implicit
            // 0×0 on its own.
            //
            // WARNING — the wrapper MUST have an explicit size
            // (width: 210; height: 4), not just implicitHeight. A
            // QQuickColumn skips children whose CURRENT size is 0×0 in
            // BOTH positioning and its own implicit sum (verified live:
            // `Item { implicitHeight: 4 }` rendered at y=0 overlapping
            // the mount row above it; with width+height set it lands at
            // y=15 and the Column totals 19 px). Do not "simplify" this
            // away.
            Item {
                width: 210
                height: 4
                implicitHeight: 4
                Row {
                    spacing: 0
                    Rectangle {
                        width: Math.min(210 * modelData.pct / 100, 210)
                        height: 4
                        color: PlasmaCore.Theme.positiveTextColor
                    }
                    Rectangle {
                        width: Math.max(210 - 210 * modelData.pct / 100, 0)
                        height: 4
                        color: PlasmaCore.Theme.disabledTextColor
                    }
                }
            }
        }
    }

    Row {
        spacing: 0
        visible: root.doc !== undefined && root.doc !== null && root.doc.disk !== undefined && root.doc.disk !== null
               && root.doc.disk.io !== undefined && root.doc.disk.io !== null

        Cell { text: "I/O    "; chars: 7; color: PlasmaCore.Theme.disabledTextColor }
        Text {
            text: parent.visible ? "▲ " + humanBps(root.doc.disk.io.write_bps) + "  ▼ " + humanBps(root.doc.disk.io.read_bps) : ""
            color: PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
    }

    function humanBps(bps) {
        if (bps === null || bps === undefined) bps = 0
        if (bps < 1024) return bps.toFixed(1) + " B/s"
        if (bps < 1024 * 1024) return (bps / 1024).toFixed(1) + " KB/s"
        return (bps / (1024 * 1024)).toFixed(1) + " MB/s"
    }
}
