import QtQuick
import org.kde.plasma.core as PlasmaCore

// SYSTEM — conky block "Host/OS/Uptime/Load/CPU°C", verbatim.
// Label column is 7 chars (labels carry their trailing spaces in the
// template), values are default colour. The CPU°C line exists only
// when the poller reports cpu_temp_c (conky's if_existing thermal
// gate → JSON null in its absence).
Column {
    id: root
    width: parent.width
    spacing: 0
    visible: doc !== undefined && doc !== null

    required property var doc

    property var sys: doc ? doc.system : undefined

    // Runtime slot budget (SlotMeter.qml): 68 is conky's value-column
    // width, but only when the frame holds 75+ slots; narrower frames
    // (the X11 test stack's 468 px content = 70 slots) shrink it so
    // the row never runs past the frame.
    SlotMeter { id: _meter; frameWidth: root.width }
    property int _valueChars: Math.max(0, _meter.slots - 7)

    SectionHeader { title: "  SYSTEM" }

    Row {
        spacing: 0
        Cell { text: "Host   "; chars: 7; color: PlasmaCore.Theme.disabledTextColor }
        Cell {
            // hostnames are the one value this section can't bound by
            // construction — _valueChars keeps the row inside the frame
            // (elides "…" if exceeded, see Cell.qml).
            text: sys ? sys.host : ""
            chars: _valueChars
            color: PlasmaCore.Theme.textColor
        }
    }

    Row {
        spacing: 0
        Cell { text: "OS     "; chars: 7; color: PlasmaCore.Theme.disabledTextColor }
        Cell {
            // "Debian GNU/Linux 13 (trixie) 6.12.107+deb13-amd64" is
            // ~48 chars — 68 covers it with headroom; elides beyond.
            text: sys ? sys.os + " " + sys.kernel : ""
            chars: _valueChars
            color: PlasmaCore.Theme.textColor
        }
    }

    Row {
        spacing: 0
        Cell { text: "Uptime "; chars: 7; color: PlasmaCore.Theme.disabledTextColor }
        Text {
            textFormat: Text.PlainText
            text: sys ? sys.uptime : ""
            color: PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
    }

    Row {
        spacing: 0
        Cell { text: "Load   "; chars: 7; color: PlasmaCore.Theme.disabledTextColor }
        Text {
            textFormat: Text.PlainText
            // length===3 guard: load can be [] (getloadavg OSError —
            // containers/odd kernels) and [] is JS-truthy, so the bare
            // sys.load check would call [0].toFixed on undefined and
            // throw in the binding.
            text: sys !== undefined && sys !== null && sys.load && sys.load.length === 3
                 ? sys.load[0].toFixed(2) + " " + sys.load[1].toFixed(2) + " " + sys.load[2].toFixed(2)
                 : ""
            color: PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        Text {
            textFormat: Text.PlainText
            visible: sys !== undefined && sys !== null && sys.load_spark !== undefined && sys.load_spark !== ""
            text: visible ? "  " + sys.load_spark : ""
            color: PlasmaCore.Theme.disabledTextColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
    }

    Row {
        spacing: 0
        visible: sys !== undefined && sys !== null && sys.cpu_temp_c !== null && sys.cpu_temp_c !== undefined

        Cell {
            text: "CPU°C  "; chars: 7; color: PlasmaCore.Theme.disabledTextColor
        }
        Text {
            textFormat: Text.PlainText
            text: sys !== undefined && sys !== null && sys.cpu_temp_c !== null && sys.cpu_temp_c !== undefined
                 ? (sys.cpu_temp_c >= 0 ? "+" : "") + sys.cpu_temp_c.toFixed(1) + "°C"
                 : ""
            color: PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
    }

    Row {
        spacing: 0
        visible: sys !== undefined && sys !== null
                 && sys.displays !== null && sys.displays !== undefined
                 && sys.displays.count > 0

        Cell { text: "Disp   "; chars: 7; color: PlasmaCore.Theme.disabledTextColor }
        Cell {
            text: sys && sys.displays ? sys.displays.text : ""
            chars: _valueChars
            color: sys && sys.displays && sys.displays.sev === "warn"
                   ? PlasmaCore.Theme.neutralTextColor
                   : PlasmaCore.Theme.textColor
        }
    }
}
