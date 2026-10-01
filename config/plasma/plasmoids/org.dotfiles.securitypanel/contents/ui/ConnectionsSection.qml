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
    property var _rows: _c ? _c.rows : []
    property var _collapsed: _c ? _c.collapsed : []
    property bool _empty: _rows.length === 0 && _collapsed.length === 0
    // summary on the ROOT: a bare identifier in a binding resolves only
    // the component-root's declared properties (plus own props / ids /
    // context props like modelData) — NOT a parent item's declared
    // properties. Declaring it on the sigma Row made every child
    // reference throw "ReferenceError: _s is not defined" (Agent D,
    // verified in-session: Repeater-delegate child refs to the
    // delegate-root property work, inline child refs to a non-root
    // parent property do not).
    property var _s: _c ? _c.summary : null

    // proc is the row's flex column (SlotMeter.qml): 13 = conky's
    // width on a 75+-slot frame; 61 fixed slots precede it, so a 70-
    // slot frame (the X11 test stack's 468 px content) leaves 9 —
    // the row never runs past the frame (2026-09-30: the fixed
    // 74-slot row was hard-clipped 3 slots early there).
    SlotMeter { id: _meter; frameWidth: root.width }
    property int _procChars: Math.max(0, Math.min(13, _meter.slots - 61))

    SectionHeader { title: "  CONNECTIONS"; topSpacing: 12 }

    Text {
        text: "  ★=new  ∞=long  ⚠=long+public  ⏱=beacon"
        color: PlasmaCore.Theme.disabledTextColor
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
    }

    Text {
        text: "   PRO  DIR    :PORT   REMOTE             ↑BW/s    ↓BW/s    AGE PROC"
        color: PlasmaCore.Theme.disabledTextColor
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
    }

    // ── Σ summary ────────────────────────────────────────────────────
    Row {
        id: sigma
        spacing: 0
        visible: root._c !== undefined && root._c !== null && root._c.summary !== null && root._c.summary !== undefined && !root._empty

        Cell { text: "  Σ "; chars: 4; color: PlasmaCore.Theme.textColor }
        Text {
            text: String(_s ? _s.total : 0)
            color: PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        Cell { text: "   "; chars: 3; color: PlasmaCore.Theme.textColor }
        Text {
            text: String(_s ? _s["public"] : 0)
            color: _s && _s["public"] > 0 ? PlasmaCore.Theme.neutralTextColor : PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        Text {
            text: "→public"
            color: PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        Cell { text: "   "; chars: 3; color: PlasmaCore.Theme.textColor }
        Text {
            text: String(_s ? _s.long : 0)
            color: _s && _s.long > 0
                 ? (_s["public"] > 0 ? PlasmaCore.Theme.negativeTextColor : PlasmaCore.Theme.neutralTextColor)
                 : PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        Text {
            text: " long"
            color: PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        Cell { text: "   "; chars: 3; color: PlasmaCore.Theme.textColor }
        Text {
            text: String(_s ? _s["new"] : 0)
            color: _s && _s["new"] > 0 ? PlasmaCore.Theme.neutralTextColor : PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        Text {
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
                text: _s !== null && _s !== undefined ? String(_s.beacon) : ""
                color: PlasmaCore.Theme.neutralTextColor
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }
            Text {
                text: " beaconing"
                color: PlasmaCore.Theme.textColor
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }
        }
    }

    // ── detail rows ─────────────────────────────────────────────────
    Repeater {
        model: root._rows
        Row {
            spacing: 0

            property var _m: modelData
            property color _main: DataConstants.severityColor(_m.sev)
            // JSON dir "<"/">" → conky's arrow strings
            property string _dirStr: _m.dir === "<" ? "← IN " : "→ OUT"

            Cell { text: " "; chars: 1; color: _main }
            Cell { text: _m.marker; chars: 1; color: _main }
            Cell { text: _m.proto.padEnd(3); chars: 3; color: _main }
            Cell { text: " "; chars: 1; color: _main }
            Cell { text: _dirStr; chars: 5; color: _main }
            Cell { text: " "; chars: 1; color: _main }
            Cell { text: ":" + String(_m.lport).padEnd(5); chars: 6; color: _main }
            Cell { text: " "; chars: 1; color: _main }
            Cell {
                // conky's own field width ({raddr:<16}); netstat.py's
                // short_addr caps the value at 16 chars, so this cell
                // never elides.  Full-form IPv6 (39–45 chars) elides
                // here instead of pushing the BW/AGE/PROC columns off
                // the frame.
                text: _m.raddr
                chars: 16
                color: _main
            }
            Cell { text: "  "; chars: 2; color: _main }
            Cell {
                text: "↑" + _m.up_human.padEnd(8); chars: 9
                color: _main
            }
            Cell { text: " "; chars: 1; color: _main }
            Cell {
                text: "↓" + _m.down_human.padEnd(8); chars: 9
                color: _main
            }
            Cell { text: " "; chars: 1; color: _main }
            Cell { text: _m.age_str.padEnd(3); chars: 3; color: _main }
            Cell { text: " "; chars: 1; color: _main }
            // Row total 61 fixed + _procChars: 74 slots on a 75+-slot
            // frame, 70 on the X11 test stack's 468 px content box —
            // never past the frame (2026-09-30: a fixed 74-slot row
            // hard-clipped this column's tail there; elide only fires
            // on values longer than the cell, not on row overflow).
            Cell {
                text: _m.proc
                chars: root._procChars
                color: _main
            }
        }
    }

    // ── collapsed rows ──────────────────────────────────────────────
    Repeater {
        model: root._collapsed
        Row {
            spacing: 0

            property var _m: modelData
            property color _base: PlasmaCore.Theme.positiveTextColor

            Cell {
                // "  [proc ×n" — proc is the only unbounded fragment;
                // 24 keeps the whole collapsed row inside the frame.
                text: "  [" + _m.proc + " ×" + _m.count
                chars: 24
                color: _base
            }
            Cell { text: "  "; chars: 2; color: _base }
            Text {
                text: String(_m["public"])
                color: _m["public"] > 0 ? PlasmaCore.Theme.neutralTextColor : _base
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }
            Text {
                text: "→pub"
                color: _base
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }
            Row {
                spacing: 0
                visible: _m["new"] > 0
                Text {
                    text: "  " + _m["new"] + " new"
                    color: _base
                    font.family: DataConstants.font
                    font.pointSize: DataConstants.bodyPointSize
                }
            }
            Text {
                text: "  ↑" + _m.up_human + " ↓" + _m.down_human + "]"
                color: _base
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }
        }
    }

    // ── truncated note / empty state ────────────────────────────────
    Text {
        visible: root._c !== null && root._c !== undefined && !root._empty
               && root._c.truncated > 0
        text: visible ? "  …" + root._c.truncated + " more" : ""
        color: PlasmaCore.Theme.disabledTextColor
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
    }

    Text {
        visible: root._empty
        text: "  no active connections"
        color: PlasmaCore.Theme.disabledTextColor
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
    }
}
