import QtQuick
import org.kde.plasma.core as PlasmaCore

// INBOUND DEFENSE — external port scans ([UFW BLOCK]), SSH brute-force /
// banner probes, live TCP SYN_RECV half-open floods, and LAN ARP spoofing.
// 1 compact green line when quiet; lists top probing sources with [LAN!] /
// SCAN / SSH-BRUTE / ARP-SPOOF tags and a click-to-expand forensic drawer.
Column {
    id: root
    width: parent.width
    spacing: 0
    visible: doc !== undefined && doc !== null && doc.inbound !== null && doc.inbound !== undefined

    required property var doc

    property var _inb: doc ? doc.inbound : null
    property var _sources: _inb && _inb.sources ? _inb.sources : []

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

    SectionHeader { title: "  INBOUND DEFENSE"; topSpacing: 12 }

    Text {
        textFormat: Text.PlainText
        width: parent.width
        text: _inb ? _inb.summary_text : ""
        color: DataConstants.severityColor(_inb ? _inb.sev : "dim")
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
        elide: Text.ElideRight
    }

    Repeater {
        model: root._sources
        Column {
            id: srcWrap
            width: root.width
            spacing: 0

            readonly property string _key: String(modelData.kind) + ":" + String(modelData.ip)
            readonly property bool _open: root.expandedKeys[_key] === true
            readonly property color _col: DataConstants.severityColor(modelData.sev)

            Item {
                width: root.width
                height: srcText.implicitHeight

                Text {
                    textFormat: Text.PlainText
                    id: srcText
                    width: parent.width
                    text: "   " + (srcWrap._open ? "▾ " : "▸ ")
                          + (modelData.is_lan ? "[LAN!] " : "")
                          + String(modelData.kind).padEnd(9) + " "
                          + String(modelData.ip).padEnd(16) + " "
                          + String(modelData.hits) + "×"
                          + (modelData.ports_str ? " :" + modelData.ports_str : "")
                          + " (" + (modelData.last_ago ? modelData.last_ago : "now") + ")"
                    color: srcWrap._col
                    font.family: DataConstants.font
                    font.pointSize: DataConstants.bodyPointSize
                    elide: Text.ElideRight
                }

                MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: root.toggleKey(srcWrap._key)
                }
            }

            Rectangle {
                visible: srcWrap._open
                width: root.width
                height: visible ? dCol.implicitHeight + 8 : 0
                color: "#cc080c14"
                border.color: srcWrap._col
                border.width: 1
                radius: 3

                Column {
                    id: dCol
                    anchors { left: parent.left; right: parent.right; top: parent.top; margins: 4 }
                    spacing: 2

                    Repeater {
                        model: modelData.detail ? String(modelData.detail).split("\n") : []
                        Text {
                            textFormat: Text.PlainText
                            width: dCol.width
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
                            width: Math.max(0, parent.width - cPill.width - 6)
                            text: "$ " + (modelData.cmd ? modelData.cmd : "")
                            color: PlasmaCore.Theme.disabledTextColor
                            font.family: DataConstants.font
                            font.pointSize: DataConstants.bodyPointSize
                            elide: Text.ElideRight
                        }

                        Rectangle {
                            id: cPill
                            width: cLbl.implicitWidth + 8
                            height: cLbl.implicitHeight + 2
                            color: "#3300e5ff"
                            border.color: PlasmaCore.Theme.highlightColor
                            border.width: 1
                            radius: 2

                            Text {
                                textFormat: Text.PlainText
                                id: cLbl
                                anchors.centerIn: parent
                                text: root.copiedKey === srcWrap._key ? "copied ✓" : "copy"
                                color: PlasmaCore.Theme.textColor
                                font.family: DataConstants.font
                                font.pointSize: DataConstants.bodyPointSize
                            }

                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.copyCmd(srcWrap._key, modelData.cmd)
                            }
                        }
                    }
                }
            }
        }
    }
}
