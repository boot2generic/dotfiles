import QtQuick
import org.kde.plasma.core as PlasmaCore

// HEALTH — conky block from health.py + interactive click-to-expand forensic
// drawer for warn/bad/truncated rows with 1-click clipboard copy of the exact
// follow-up or re-baseline command.
Column {
    id: root
    width: parent.width
    spacing: 0
    visible: doc !== undefined && doc !== null

    required property var doc

    // Runtime slot budget (SlotMeter.qml): ●(1) + label(18) + text + chevron(1)
    SlotMeter { id: _meter; frameWidth: root.width }
    property int _textChars: Math.max(0, _meter.slots - 20)

    // Exception-first anti-clutter mode: collapse green/dim checks into a
    // single posture bar by default so only WARN/BAD anomalies stand out and
    // live traffic sections stay high on screen. Click [all ▸] to inspect all.
    property bool showAll: false

    // Persistent across 2.5s JSON XHR refreshes: keyed by health row `key`.
    property var expandedKeys: ({})
    property string copiedKey: ""

    readonly property var _allRows: root.doc && root.doc.health ? root.doc.health : []
    readonly property int _badCount: _countSev(_allRows, "bad")
    readonly property int _warnCount: _countSev(_allRows, "warn")
    readonly property int _okCount: _allRows.length - _badCount - _warnCount
    readonly property var _visibleRows: _filterRows(_allRows, showAll)

    function _countSev(arr, target) {
        var c = 0
        for (var i = 0; i < arr.length; i++) {
            if (arr[i] && arr[i].sev === target) c++
        }
        return c
    }

    function _filterRows(arr, all) {
        if (all) return arr
        var out = []
        for (var i = 0; i < arr.length; i++) {
            var r = arr[i]
            if (r && (r.sev === "bad" || r.sev === "warn")) out.push(r)
        }
        return out
    }

    function _postureColor() {
        if (_badCount > 0) return PlasmaCore.Theme.negativeTextColor
        if (_warnCount > 0) return PlasmaCore.Theme.neutralTextColor
        return PlasmaCore.Theme.positiveTextColor
    }

    function _postureSummary() {
        var parts = [_okCount + "/" + _allRows.length + " OK"]
        if (_badCount > 0) parts.push(_badCount + " ALERT")
        if (_warnCount > 0) parts.push(_warnCount + " WARN")
        if (_badCount === 0 && _warnCount === 0) parts.push("all tripwires green")
        return parts.join(" · ")
    }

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

    TextEdit {
        id: clipHelper
        visible: false
    }

    Timer {
        id: copyResetTimer
        interval: 1500
        repeat: false
        onTriggered: root.copiedKey = ""
    }

    SectionHeader { title: "  HEALTH"; topSpacing: 12 }

    // Exception-first Posture Summary Bar (click to toggle all checks)
    Item {
        width: root.width
        height: postureRow.implicitHeight + 2

        Row {
            id: postureRow
            width: parent.width
            spacing: 0

            Cell {
                text: "●"
                chars: 1
                color: root._postureColor()
            }
            Cell {
                text: " POSTURE  " + root._postureSummary()
                chars: Math.max(10, _meter.slots - 12)
                color: root._postureColor()
            }
            Cell {
                text: root.showAll ? " [hide ▾]" : "  [all ▸]"
                chars: 10
                color: PlasmaCore.Theme.linkColor
            }
        }

        MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: root.showAll = !root.showAll
        }
    }

    Repeater {
        model: root._visibleRows
        Column {
            id: rowWrap
            width: root.width
            spacing: 0

            readonly property string _key: modelData.key ? String(modelData.key) : ""
            readonly property bool _hasDetail: modelData.detail !== null && modelData.detail !== undefined && String(modelData.detail).length > 0
            readonly property bool _hasCmd: modelData.cmd !== null && modelData.cmd !== undefined && String(modelData.cmd).length > 0
            readonly property bool _expandable: _hasDetail || _hasCmd || String(modelData.text).length > root._textChars
            readonly property bool _open: root.expandedKeys[_key] === true

            Item {
                width: root.width
                height: headerRow.implicitHeight

                Row {
                    id: headerRow
                    spacing: 0
                    Cell {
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
                        text: modelData.text
                        chars: root._textChars
                        color: DataConstants.severityColor(modelData.sev)
                    }
                    Cell {
                        text: rowWrap._expandable ? (rowWrap._open ? "▾" : "▸") : " "
                        chars: 1
                        color: PlasmaCore.Theme.disabledTextColor
                    }
                }

                MouseArea {
                    anchors.fill: parent
                    enabled: rowWrap._expandable
                    cursorShape: rowWrap._expandable ? Qt.PointingHandCursor : Qt.ArrowCursor
                    onClicked: root.toggleKey(rowWrap._key)
                }
            }

            // Inline forensic drawer (collapsed by default; click row to toggle)
            Rectangle {
                visible: rowWrap._open && rowWrap._expandable
                width: root.width
                height: visible ? drawerCol.implicitHeight + 8 : 0
                color: "#cc080c14"
                border.color: DataConstants.severityColor(modelData.sev)
                border.width: 1
                radius: 3

                Column {
                    id: drawerCol
                    anchors {
                        left: parent.left
                        right: parent.right
                        top: parent.top
                        margins: 4
                    }
                    spacing: 2

                    Text {
                        textFormat: Text.PlainText
                        width: parent.width
                        text: modelData.label + ": " + modelData.text
                        color: DataConstants.severityColor(modelData.sev)
                        font.family: DataConstants.font
                        font.pointSize: DataConstants.bodyPointSize
                        wrapMode: Text.WrapAnywhere
                    }

                    Repeater {
                        model: rowWrap._hasDetail ? String(modelData.detail).split("\n") : []
                        Text {
                            textFormat: Text.PlainText
                            width: drawerCol.width
                            text: "  " + modelData
                            color: PlasmaCore.Theme.textColor
                            font.family: DataConstants.font
                            font.pointSize: DataConstants.bodyPointSize
                            wrapMode: Text.WrapAnywhere
                        }
                    }

                    Row {
                        visible: rowWrap._hasCmd
                        width: parent.width
                        spacing: 6

                        Text {
                            textFormat: Text.PlainText
                            width: Math.max(0, parent.width - copyPill.width - 6)
                            text: "$ " + (modelData.cmd ? modelData.cmd : "")
                            color: PlasmaCore.Theme.disabledTextColor
                            font.family: DataConstants.font
                            font.pointSize: DataConstants.bodyPointSize
                            elide: Text.ElideRight
                        }

                        Rectangle {
                            id: copyPill
                            width: copyLbl.implicitWidth + 8
                            height: copyLbl.implicitHeight + 2
                            color: "#3300e5ff"
                            border.color: PlasmaCore.Theme.highlightColor
                            border.width: 1
                            radius: 2

                            Text {
                                textFormat: Text.PlainText
                                id: copyLbl
                                anchors.centerIn: parent
                                text: root.copiedKey === rowWrap._key ? "copied ✓" : "copy"
                                color: PlasmaCore.Theme.textColor
                                font.family: DataConstants.font
                                font.pointSize: DataConstants.bodyPointSize
                            }

                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.copyCmd(rowWrap._key, modelData.cmd)
                            }
                        }
                    }
                }
            }
        }
    }
}
