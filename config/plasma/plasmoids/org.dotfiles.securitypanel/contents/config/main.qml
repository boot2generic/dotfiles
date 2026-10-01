import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import org.kde.plasma.core as PlasmaCore
import org.kde.kirigami

// Config page — plain QML, deliberately NOT KCM.SimpleKCM + ConfigModel:
// the org.kde.plasma.configuration module is ABSENT on this install,
// so the built-in ConfigModel route is unavailable. This page is the
// documented Plasma 6 contents/config/main.qml pattern; `Plasmoid` is
// the context object the config UI injects (proven in the digitalclock
// KCM pages on this install). The kcfg schema in main.xml declares the
// entry's default; the applet UI reads
// Plasmoid.configuration.mockMode === true.
// Storage: [Containments][N][Applets][M][Configuration] mockMode=true in
// plasma-org.kde.plasma.desktop-appletsrc (precedent: binaryclock's
// clockType=0).
Kirigami.Page {
    id: page
    width: 480
    height: 320

    Kirigami.headTitle: i18n("Security Panel")

    ColumnLayout {
        anchors.centerIn: parent
        width: Math.min(parent.width - 48, 360)
        spacing: 12

        CheckBox {
            Layout.preferredWidth: parent.width
            text: i18n("Use built-in mock data")
            checked: Plasmoid.configuration.mockMode === true
            onToggled: Plasmoid.configuration.mockMode = checked
        }

        Label {
            Layout.preferredWidth: parent.width
            text: i18n("When enabled, the applet renders its bundled mock document instead of reading the poller's data file. Intended for UI development and verification without a live poller.")
            wrapMode: Text.WordWrap
            color: PlasmaCore.Theme.disabledTextColor
        }
    }
}
