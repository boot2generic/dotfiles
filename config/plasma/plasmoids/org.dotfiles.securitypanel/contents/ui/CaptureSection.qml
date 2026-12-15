import QtQuick
import org.kde.plasma.core as PlasmaCore

// CAPTURE — live & 15-minute recent PipeWire + V4L2/ALSA microphone,
// camera, Wayland screen-capture, and Bluetooth Hands-Free (HFP/HSP)
// attribution (capture_data.py + poller.py _PipeWireMonitor).
// Quiet dim row when idle; amber when mic/probe/BT-HFP triggers;
// high-visibility red whenever camera or screen capture is active.
Column {
    id: root
    width: parent.width
    spacing: 0
    visible: doc !== undefined && doc !== null && doc.capture !== null && doc.capture !== undefined

    required property var doc

    property var _cap: doc ? doc.capture : null
    property var _active: _cap && _cap.active ? _cap.active : []
    property var _recent: _cap && _cap.recent ? _cap.recent.filter(function(r) { return !r.active }) : []
    property bool showRecent: true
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

    function sevCol(sev, kind) {
        if (sev === "bad" || kind === "screen" || kind === "cam")
            return PlasmaCore.Theme.negativeTextColor
        if (sev === "warn" || kind === "mic" || kind === "mic-probe" || kind === "bt-hfp")
            return PlasmaCore.Theme.neutralTextColor
        return PlasmaCore.Theme.disabledTextColor
    }

    TextEdit { id: clipHelper; visible: false }
    Timer {
        id: copyResetTimer
        interval: 1500
        repeat: false
        onTriggered: root.copiedKey = ""
    }

    SectionHeader { title: "  CAPTURE"; topSpacing: 12 }

    Text {
        textFormat: Text.PlainText
        width: parent.width
        text: _cap ? _cap.text : ""
        color: DataConstants.severityColor(_cap ? _cap.sev : "dim")
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
        elide: Text.ElideRight
    }

    // Active / standby / probe streams right now
    Repeater {
        model: root._active
        Column {
            id: capWrap
            width: root.width
            spacing: 0

            readonly property string _key: "act:" + String(modelData.kind) + ":" + String(modelData.pid) + ":" + String(modelData.app)
            readonly property bool _hasDetail: modelData.detail !== null && modelData.detail !== undefined && String(modelData.detail).length > 0
            readonly property bool _open: root.expandedKeys[_key] === true
            readonly property color _col: root.sevCol(modelData.sev, modelData.kind)
            readonly property string _badge: modelData.badge ? String(modelData.badge) : String(modelData.kind).toUpperCase()
            readonly property string _extra: modelData.target && String(modelData.target).length > 0
                                             ? " · " + String(modelData.target)
                                             : (modelData.media && String(modelData.media).length > 0 && String(modelData.media) !== String(modelData.app)
                                                ? " · " + String(modelData.media) : "")
            readonly property string _st: modelData.state ? " [" + String(modelData.state) + "]" : ""

            Item {
                width: root.width
                height: capLine.implicitHeight

                Text {
                    textFormat: Text.PlainText
                    id: capLine
                    width: parent.width
                    text: "   " + (capWrap._open ? "▾ " : "▸ ")
                          + capWrap._badge.padEnd(7)
                          + " " + modelData.app
                          + (modelData.pid ? " (pid " + modelData.pid + ")" : "")
                          + capWrap._extra
                          + capWrap._st
                    color: capWrap._col
                    font.family: DataConstants.font
                    font.pointSize: DataConstants.bodyPointSize
                    elide: Text.ElideRight
                }

                MouseArea {
                    anchors.fill: parent
                    enabled: capWrap._hasDetail
                    cursorShape: capWrap._hasDetail ? Qt.PointingHandCursor : Qt.ArrowCursor
                    onClicked: root.toggleKey(capWrap._key)
                }
            }

            Rectangle {
                visible: capWrap._open && capWrap._hasDetail
                width: root.width
                height: visible ? cdCol.implicitHeight + 8 : 0
                color: "#cc080c14"
                border.color: capWrap._col
                border.width: 1
                radius: 3

                Column {
                    id: cdCol
                    anchors { left: parent.left; right: parent.right; top: parent.top; margins: 4 }
                    spacing: 2

                    Repeater {
                        model: capWrap._hasDetail ? String(modelData.detail).split("\n") : []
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
                        visible: modelData.cmd !== null && modelData.cmd !== undefined && String(modelData.cmd).length > 0
                        width: parent.width
                        spacing: 6

                        Text {
                            textFormat: Text.PlainText
                            width: Math.max(0, parent.width - cpPill.width - 6)
                            text: "$ " + (modelData.cmd ? modelData.cmd : "")
                            color: PlasmaCore.Theme.disabledTextColor
                            font.family: DataConstants.font
                            font.pointSize: DataConstants.bodyPointSize
                            elide: Text.ElideRight
                        }

                        Rectangle {
                            id: cpPill
                            width: cpLbl.implicitWidth + 8
                            height: cpLbl.implicitHeight + 2
                            color: "#3300e5ff"
                            border.color: PlasmaCore.Theme.highlightColor
                            border.width: 1
                            radius: 2

                            Text {
                                textFormat: Text.PlainText
                                id: cpLbl
                                anchors.centerIn: parent
                                text: root.copiedKey === capWrap._key ? "copied ✓" : "copy"
                                color: PlasmaCore.Theme.textColor
                                font.family: DataConstants.font
                                font.pointSize: DataConstants.bodyPointSize
                            }

                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.copyCmd(capWrap._key, modelData.cmd)
                            }
                        }
                    }
                }
            }
        }
    }

    // Collapsible 15-minute recent requests & Bluetooth Hands-Free flips
    Item {
        visible: root._recent.length > 0
        width: root.width
        height: visible ? recHdr.implicitHeight + 4 : 0

        Text {
            textFormat: Text.PlainText
            id: recHdr
            anchors.bottom: parent.bottom
            width: parent.width
            text: "  " + (root.showRecent ? "▾" : "▸")
                  + " recent requests & BT HFP (" + root._recent.length + " · 15m)"
            color: PlasmaCore.Theme.disabledTextColor
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
            elide: Text.ElideRight
        }

        MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: root.showRecent = !root.showRecent
        }
    }

    Repeater {
        model: root.showRecent ? root._recent : []
        Column {
            id: recWrap
            width: root.width
            spacing: 0

            readonly property string _key: "rec:" + String(modelData.id || (modelData.time + ":" + modelData.kind + ":" + modelData.pid))
            readonly property bool _hasDetail: modelData.detail !== null && modelData.detail !== undefined && String(modelData.detail).length > 0
            readonly property bool _open: root.expandedKeys[_key] === true
            readonly property color _col: root.sevCol(modelData.sev, modelData.kind)

            Item {
                width: root.width
                height: recLine.implicitHeight

                Text {
                    textFormat: Text.PlainText
                    id: recLine
                    width: parent.width
                    text: "   " + (recWrap._open ? "▾ " : "▸ ") + String(modelData.text || "")
                    color: recWrap._col
                    opacity: modelData.active ? 1.0 : 0.85
                    font.family: DataConstants.font
                    font.pointSize: DataConstants.bodyPointSize
                    elide: Text.ElideRight
                }

                MouseArea {
                    anchors.fill: parent
                    enabled: recWrap._hasDetail
                    cursorShape: recWrap._hasDetail ? Qt.PointingHandCursor : Qt.ArrowCursor
                    onClicked: root.toggleKey(recWrap._key)
                }
            }

            Rectangle {
                visible: recWrap._open && recWrap._hasDetail
                width: root.width
                height: visible ? rdCol.implicitHeight + 8 : 0
                color: "#cc080c14"
                border.color: recWrap._col
                border.width: 1
                radius: 3

                Column {
                    id: rdCol
                    anchors { left: parent.left; right: parent.right; top: parent.top; margins: 4 }
                    spacing: 2

                    Repeater {
                        model: recWrap._hasDetail ? String(modelData.detail).split("\n") : []
                        Text {
                            textFormat: Text.PlainText
                            width: rdCol.width
                            text: "  " + modelData
                            color: PlasmaCore.Theme.textColor
                            font.family: DataConstants.font
                            font.pointSize: DataConstants.bodyPointSize
                            wrapMode: Text.WrapAnywhere
                        }
                    }

                    Row {
                        visible: modelData.cmd !== null && modelData.cmd !== undefined && String(modelData.cmd).length > 0
                        width: parent.width
                        spacing: 6

                        Text {
                            textFormat: Text.PlainText
                            width: Math.max(0, parent.width - rcpPill.width - 6)
                            text: "$ " + (modelData.cmd ? modelData.cmd : "")
                            color: PlasmaCore.Theme.disabledTextColor
                            font.family: DataConstants.font
                            font.pointSize: DataConstants.bodyPointSize
                            elide: Text.ElideRight
                        }

                        Rectangle {
                            id: rcpPill
                            width: rcpLbl.implicitWidth + 8
                            height: rcpLbl.implicitHeight + 2
                            color: "#3300e5ff"
                            border.color: PlasmaCore.Theme.highlightColor
                            border.width: 1
                            radius: 2

                            Text {
                                textFormat: Text.PlainText
                                id: rcpLbl
                                anchors.centerIn: parent
                                text: root.copiedKey === recWrap._key ? "copied ✓" : "copy"
                                color: PlasmaCore.Theme.textColor
                                font.family: DataConstants.font
                                font.pointSize: DataConstants.bodyPointSize
                            }

                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.copyCmd(recWrap._key, modelData.cmd)
                            }
                        }
                    }
                }
            }
        }
    }
}
