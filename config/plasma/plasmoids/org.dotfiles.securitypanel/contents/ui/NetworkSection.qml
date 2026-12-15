import QtQuick
import org.kde.plasma.core as PlasmaCore

// NETWORK — network.py, verbatim:
//   <iface padEnd(7)> dim + <addr|"(no IPv4)"> default
//   "  ▲ " dim + <tx> green + "  " default + "▼ " dim + <rx> magenta
// Deviation: conky's rx colour is color1 (255,0,204 = the scheme's
// Visited role), which has NO QuickTheme accessor on this install —
// falls back to linkColor (0,229,255). Documented in qml-ui.md.
// Human rates come pre-formatted from the contract JSON
// (tx_human / rx_human) — no formatting here.
Column {
    id: root
    width: parent.width
    spacing: 0
    visible: doc !== undefined && doc !== null

    required property var doc

    property bool empty: doc !== undefined && doc !== null && doc.network !== undefined
                     && doc.network !== null && doc.network.length === 0

    // Runtime slot budget (SlotMeter.qml): 68 = conky's width on a
    // 75+-slot frame; narrower frames shrink it (X11 test stack:
    // 70 slots → 63) so the row never runs past the frame.
    SlotMeter { id: _meter; frameWidth: root.width }
    property int _addrChars: Math.max(0, _meter.slots - 7)

    SectionHeader { title: "  NETWORK"; topSpacing: 12 }

    Repeater {
        model: root.doc ? (root.doc.network ? root.doc.network : []) : []
        Column {
            width: root.width
            spacing: 0

            Row {
                spacing: 0
                Cell { text: modelData.iface.padEnd(7); chars: 7; color: PlasmaCore.Theme.disabledTextColor }
                Cell {
                    // IPv6 full-form (39–45 chars) is the widest value
                    // here — 68 covers it; elides beyond (Cell.qml).
                    text: modelData.addr !== "" ? modelData.addr : "(no IPv4)"
                    chars: root._addrChars
                    color: PlasmaCore.Theme.textColor
                }
            }

            Row {
                spacing: 0
                Cell { text: "  ▲ "; chars: 4; color: PlasmaCore.Theme.disabledTextColor }
                Text {
                    textFormat: Text.PlainText
                    text: modelData.tx_human
                    color: PlasmaCore.Theme.positiveTextColor
                    font.family: DataConstants.font
                    font.pointSize: DataConstants.bodyPointSize
                }
                Cell { text: "  "; chars: 2; color: PlasmaCore.Theme.textColor }
                Cell { text: "▼ "; chars: 2; color: PlasmaCore.Theme.disabledTextColor }
                Text {
                    textFormat: Text.PlainText
                    text: modelData.rx_human
                    color: PlasmaCore.Theme.linkColor
                    font.family: DataConstants.font
                    font.pointSize: DataConstants.bodyPointSize
                }
                Text {
                    textFormat: Text.PlainText
                    visible: modelData.rx_spark !== undefined && modelData.rx_spark !== ""
                    text: visible ? "  " + modelData.rx_spark : ""
                    color: PlasmaCore.Theme.disabledTextColor
                    font.family: DataConstants.font
                    font.pointSize: DataConstants.bodyPointSize
                }
            }
        }
    }

    Text {
        textFormat: Text.PlainText
        width: parent.width
        visible: root.empty
        text: "(no default route)"
        color: PlasmaCore.Theme.disabledTextColor
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
    }
}
