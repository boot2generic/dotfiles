import QtQuick
import org.kde.plasma.core as PlasmaCore

// ALLOWLISTS (LAN & USB) — live view of effective LAN egress & USBGuard
// allowlists plus permanent tamper-proof ledger alerts (catches hit-and-run
// transient add-then-remove edits).
Column {
    id: root
    width: parent.width
    spacing: 0
    visible: doc !== undefined && doc !== null && doc.allowlists !== null && doc.allowlists !== undefined

    required property var doc

    property var _al: doc ? doc.allowlists : null
    property var _lan: _al && _al.lan ? _al.lan : []
    property var _usb: _al && _al.usb ? _al.usb : []
    property var _hist: _al && _al.history ? _al.history : []

    // Expanded by default so LAN & USB allowlists are always visible on desktop;
    // click the summary bar to fold/unfold (BAD history alerts stay pinned).
    property bool showItems: true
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

    SectionHeader { title: "  ALLOWLISTS (LAN & USB)"; topSpacing: 12 }

    // Summary + collapse toggle
    Item {
        width: root.width
        height: sumRow.implicitHeight + 2

        Row {
            id: sumRow
            width: parent.width
            spacing: 0

            Text {
                textFormat: Text.PlainText
                width: Math.max(0, parent.width - toggleTxt.implicitWidth - 4)
                text: _al ? _al.summary_text : ""
                color: DataConstants.severityColor(_al ? _al.sev : "dim")
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
                elide: Text.ElideRight
            }

            Text {
                textFormat: Text.PlainText
                id: toggleTxt
                text: root.showItems ? " [hide ▾]" : " [list ▸]"
                color: PlasmaCore.Theme.linkColor
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }
        }

        MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: root.showItems = !root.showItems
        }
    }

    // History / transient add-remove tamper alerts (BAD always visible even when folded)
    Repeater {
        model: root._hist
        Column {
            id: histWrap
            width: root.width
            spacing: 0
            visible: root.showItems || modelData.sev === "bad"

            readonly property string _key: "hist:" + String(modelData.seq) + ":" + String(modelData.action)
            readonly property bool _open: root.expandedKeys[_key] === true
            readonly property color _col: DataConstants.severityColor(modelData.sev)

            Item {
                width: root.width
                height: hTxt.implicitHeight

                Text {
                    textFormat: Text.PlainText
                    id: hTxt
                    width: parent.width
                    text: "   " + (histWrap._open ? "▾ " : "▸ ")
                          + (modelData.sev === "bad" ? "⚡ " : "• ")
                          + String(modelData.summary)
                    color: histWrap._col
                    font.family: DataConstants.font
                    font.pointSize: DataConstants.bodyPointSize
                    elide: Text.ElideRight
                }

                MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: root.toggleKey(histWrap._key)
                }
            }

            Rectangle {
                visible: histWrap._open
                width: root.width
                height: visible ? hCol.implicitHeight + 8 : 0
                color: "#cc080c14"
                border.color: histWrap._col
                border.width: 1
                radius: 3

                Column {
                    id: hCol
                    anchors { left: parent.left; right: parent.right; top: parent.top; margins: 4 }
                    spacing: 2

                    Repeater {
                        model: modelData.detail ? String(modelData.detail).split("\n") : []
                        Text {
                            textFormat: Text.PlainText
                            width: hCol.width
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
                            width: Math.max(0, parent.width - hcPill.width - 6)
                            text: "$ " + (modelData.cmd ? modelData.cmd : "")
                            color: PlasmaCore.Theme.disabledTextColor
                            font.family: DataConstants.font
                            font.pointSize: DataConstants.bodyPointSize
                            elide: Text.ElideRight
                        }

                        Rectangle {
                            id: hcPill
                            width: hcLbl.implicitWidth + 8
                            height: hcLbl.implicitHeight + 2
                            color: "#3300e5ff"
                            border.color: PlasmaCore.Theme.highlightColor
                            border.width: 1
                            radius: 2

                            Text {
                                textFormat: Text.PlainText
                                id: hcLbl
                                anchors.centerIn: parent
                                text: root.copiedKey === histWrap._key ? "copied ✓" : "copy"
                                color: PlasmaCore.Theme.textColor
                                font.family: DataConstants.font
                                font.pointSize: DataConstants.bodyPointSize
                            }

                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.copyCmd(histWrap._key, modelData.cmd)
                            }
                        }
                    }
                }
            }
        }
    }

    // Active LAN allowlist rows
    Repeater {
        model: root.showItems ? root._lan : []
        Column {
            id: lanWrap
            width: root.width
            spacing: 0

            readonly property string _key: "lan:" + String(modelData.target)
            readonly property bool _open: root.expandedKeys[_key] === true
            readonly property color _col: DataConstants.severityColor(modelData.sev)

            Item {
                width: root.width
                height: lTxt.implicitHeight

                Text {
                    textFormat: Text.PlainText
                    id: lTxt
                    width: parent.width
                    text: "   " + (lanWrap._open ? "▾ " : "▸ ")
                          + (modelData.sev === "dim" ? "GW   " : "LAN  ")
                          + String(modelData.target).padEnd(18) + " "
                          + String(modelData.role)
                    color: lanWrap._col
                    font.family: DataConstants.font
                    font.pointSize: DataConstants.bodyPointSize
                    elide: Text.ElideRight
                }

                MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: root.toggleKey(lanWrap._key)
                }
            }

            Rectangle {
                visible: lanWrap._open
                width: root.width
                height: visible ? lCol.implicitHeight + 8 : 0
                color: "#cc080c14"
                border.color: lanWrap._col
                border.width: 1
                radius: 3

                Column {
                    id: lCol
                    anchors { left: parent.left; right: parent.right; top: parent.top; margins: 4 }
                    spacing: 2

                    Repeater {
                        model: modelData.detail ? String(modelData.detail).split("\n") : []
                        Text {
                            textFormat: Text.PlainText
                            width: lCol.width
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
                            width: Math.max(0, parent.width - lcPill.width - 6)
                            text: "$ " + (modelData.cmd ? modelData.cmd : "")
                            color: PlasmaCore.Theme.disabledTextColor
                            font.family: DataConstants.font
                            font.pointSize: DataConstants.bodyPointSize
                            elide: Text.ElideRight
                        }

                        Rectangle {
                            id: lcPill
                            width: lcLbl.implicitWidth + 8
                            height: lcLbl.implicitHeight + 2
                            color: "#3300e5ff"
                            border.color: PlasmaCore.Theme.highlightColor
                            border.width: 1
                            radius: 2

                            Text {
                                textFormat: Text.PlainText
                                id: lcLbl
                                anchors.centerIn: parent
                                text: root.copiedKey === lanWrap._key ? "copied ✓" : "copy"
                                color: PlasmaCore.Theme.textColor
                                font.family: DataConstants.font
                                font.pointSize: DataConstants.bodyPointSize
                            }

                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.copyCmd(lanWrap._key, modelData.cmd)
                            }
                        }
                    }
                }
            }
        }
    }

    // Active USB allowlist rows
    Repeater {
        model: root.showItems ? root._usb : []
        Column {
            id: usbWrap
            width: root.width
            spacing: 0

            readonly property string _key: "usb:" + String(modelData.id)
            readonly property bool _open: root.expandedKeys[_key] === true
            readonly property color _col: DataConstants.severityColor(modelData.sev)

            Item {
                width: root.width
                height: uTxt.implicitHeight

                Text {
                    textFormat: Text.PlainText
                    id: uTxt
                    width: parent.width
                    text: "   " + (usbWrap._open ? "▾ " : "▸ ")
                          + "USB  "
                          + String(modelData.id).padEnd(10) + " "
                          + String(modelData.name)
                          + " [" + String(modelData.cls) + "]"
                    color: usbWrap._col
                    font.family: DataConstants.font
                    font.pointSize: DataConstants.bodyPointSize
                    elide: Text.ElideRight
                }

                MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: root.toggleKey(usbWrap._key)
                }
            }

            Rectangle {
                visible: usbWrap._open
                width: root.width
                height: visible ? uCol.implicitHeight + 8 : 0
                color: "#cc080c14"
                border.color: usbWrap._col
                border.width: 1
                radius: 3

                Column {
                    id: uCol
                    anchors { left: parent.left; right: parent.right; top: parent.top; margins: 4 }
                    spacing: 2

                    Repeater {
                        model: modelData.detail ? String(modelData.detail).split("\n") : []
                        Text {
                            textFormat: Text.PlainText
                            width: uCol.width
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
                            width: Math.max(0, parent.width - ucPill.width - 6)
                            text: "$ " + (modelData.cmd ? modelData.cmd : "")
                            color: PlasmaCore.Theme.disabledTextColor
                            font.family: DataConstants.font
                            font.pointSize: DataConstants.bodyPointSize
                            elide: Text.ElideRight
                        }

                        Rectangle {
                            id: ucPill
                            width: ucLbl.implicitWidth + 8
                            height: ucLbl.implicitHeight + 2
                            color: "#3300e5ff"
                            border.color: PlasmaCore.Theme.highlightColor
                            border.width: 1
                            radius: 2

                            Text {
                                textFormat: Text.PlainText
                                id: ucLbl
                                anchors.centerIn: parent
                                text: root.copiedKey === usbWrap._key ? "copied ✓" : "copy"
                                color: PlasmaCore.Theme.textColor
                                font.family: DataConstants.font
                                font.pointSize: DataConstants.bodyPointSize
                            }

                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.copyCmd(usbWrap._key, modelData.cmd)
                            }
                        }
                    }
                }
            }
        }
    }
}
