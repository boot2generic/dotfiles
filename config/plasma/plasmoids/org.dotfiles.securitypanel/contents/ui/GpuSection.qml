import QtQuick
import org.kde.plasma.core as PlasmaCore

// GPU — gpu.py, verbatim. Visible ONLY when data.gpu is non-null
// (poller omits the key on GPU-less boxes → section disappears, same
// as conky's conditional block). 4 lines, 7-char dim label column:
//   GPU     <name>
//   Load    <util>% util  <mem>% mem      (util_mem_pct null → "[N/A]")
//   VRAM    <used>/<total> MB             (null → "[N/A]" per part)
//   Temp    <temp>°C  <power>W            (null part → bare "[N/A]")
// Number → string is raw JS concatenation (37.0 → "37", matching
// nvidia-smi's unitless integers); no toFixed anywhere here.
Column {
    id: root
    width: parent.width
    spacing: 0
    visible: doc !== undefined && doc !== null && doc.gpu !== null && doc.gpu !== undefined

    required property var doc

    property var g: doc ? doc.gpu : null

    // Runtime slot budget (SlotMeter.qml): 68 = conky's width on a
    // 75+-slot frame; narrower frames shrink it (X11 test stack:
    // 70 slots → 63) so the row never runs past the frame.
    SlotMeter { id: _meter; frameWidth: root.width }
    property int _nameChars: Math.max(0, _meter.slots - 7)

    SectionHeader { title: "  GPU"; topSpacing: 12 }

    Row {
        spacing: 0
        Cell { text: "GPU    "; chars: 7; color: PlasmaCore.Theme.disabledTextColor }
        Cell {
            // e.g. "NVIDIA GeForce RTX 4090" — budget 68, elides beyond
            // (see Cell.qml).
            text: g && g.name !== null && g.name !== undefined ? g.name : "?"
            chars: _nameChars
            color: PlasmaCore.Theme.textColor
        }
    }

    // Every text binding guards on `g`: these are evaluated even while
    // the section is hidden (doc.gpu null) and would throw a JS TypeError
    // otherwise — a failed binding spams the console and leaves stale
    // text.
    Row {
        spacing: 0
        Cell { text: "Load   "; chars: 7; color: PlasmaCore.Theme.disabledTextColor }
        Text {
            textFormat: Text.PlainText
            text: g ? _util(g.util_pct) + " util  " + _util(g.util_mem_pct, " mem") : ""
            color: PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
    }

    Row {
        spacing: 0
        Cell { text: "VRAM   "; chars: 7; color: PlasmaCore.Theme.disabledTextColor }
        Text {
            textFormat: Text.PlainText
            text: g ? _raw(g.mem_used_mb) + "/" + _raw(g.mem_total_mb) + " MB" : ""
            color: PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
    }

    Row {
        spacing: 0
        Cell { text: "Temp   "; chars: 7; color: PlasmaCore.Theme.disabledTextColor }
        Text {
            textFormat: Text.PlainText
            text: g ? _raw(g.temp_c) + (g.temp_c !== null && g.temp_c !== undefined ? "°C" : "")
                    + "  " + _powerStr(g)
                    : ""
            color: PlasmaCore.Theme.textColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        Text {
            textFormat: Text.PlainText
            visible: g !== null && g !== undefined && g.power_spark !== undefined && g.power_spark !== ""
            text: visible ? "  " + g.power_spark : ""
            color: PlasmaCore.Theme.disabledTextColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
        Text {
            textFormat: Text.PlainText
            visible: g !== null && g !== undefined && g.throttle !== null && g.throttle !== undefined
                     && g.throttle !== "" && g.throttle !== "none"
            text: visible ? "  [" + g.throttle + "]" : ""
            color: g && g.throttle_sev === "bad"
                   ? PlasmaCore.Theme.negativeTextColor
                   : PlasmaCore.Theme.neutralTextColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
        }
    }

    Row {
        spacing: 0
        visible: g !== null && g !== undefined && g.top_procs !== null && g.top_procs !== undefined
                 && g.top_procs.length > 0

        Cell { text: "Procs  "; chars: 7; color: PlasmaCore.Theme.disabledTextColor }
        Cell {
            text: g && g.top_procs ? _procsStr(g.top_procs) : ""
            chars: _nameChars
            color: PlasmaCore.Theme.textColor
        }
    }

    // _util(v, suffix):  v → "v%s"+suffix, null → "[N/A]"+suffix (conky's
    // _fmt drops the unit on N/A but the line keeps its suffix).
    function _util(v, suffix) {
        suffix = suffix === undefined ? "" : suffix
        if (v === null || v === undefined) return "[N/A]" + suffix
        return String(v) + "%" + suffix
    }

    // _raw(v):  v → "v", null → "[N/A]" (unit handled by caller).
    function _raw(v) {
        if (v === null || v === undefined) return "[N/A]"
        return String(v)
    }

    function _powerStr(gpuObj) {
        if (!gpuObj || gpuObj.power_w === null || gpuObj.power_w === undefined) return "[N/A]"
        if (gpuObj.power_limit_w !== null && gpuObj.power_limit_w !== undefined) {
            return String(gpuObj.power_w) + "/" + String(gpuObj.power_limit_w) + "W"
        }
        return String(gpuObj.power_w) + "W"
    }

    function _procsStr(procs) {
        var out = []
        for (var i = 0; i < procs.length && i < 6; i++) {
            out.push(procs[i].comm + " " + procs[i].vram_mb + "M")
        }
        return out.join(" · ")
    }
}
