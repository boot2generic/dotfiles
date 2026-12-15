import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import org.kde.plasma.core as PlasmaCore

Item {
    id: page
    implicitWidth: 480
    implicitHeight: 200

    property alias cfg_mockMode: mockCheck.checked

    ColumnLayout {
        anchors {
            left: parent.left
            right: parent.right
            top: parent.top
            margins: 16
        }
        spacing: 12

        CheckBox {
            id: mockCheck
            Layout.fillWidth: true
            text: i18n("Use built-in mock data")
        }

        Label {
            Layout.fillWidth: true
            text: i18n("When enabled, the applet renders its bundled mock document instead of reading the poller's data file. Intended for UI development and verification without a live poller.")
            wrapMode: Text.WordWrap
            color: PlasmaCore.Theme.disabledTextColor
        }
    }
}
