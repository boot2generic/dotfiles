import QtQuick
import org.kde.plasma.core as PlasmaCore

// RECENT ALERTS — 90-second transient event latch (auto-hides completely
// when empty so it adds zero clutter on quiet sessions, while ensuring
// sub-second bursts like a brief webcam snap or USB plug never vanish unseen).
Column {
    id: root
    width: parent.width
    spacing: 0

    required property var doc

    property var _events: doc && doc.recent_events ? doc.recent_events : []
    visible: doc !== undefined && doc !== null && _events.length > 0

    SectionHeader { title: "  ⚡ RECENT ALERTS (90s)"; topSpacing: 10 }

    Repeater {
        model: root._events
        Text {
            textFormat: Text.PlainText
            width: root.width
            text: "  [" + (modelData.time ? modelData.time : "--:--:--") + "] "
                  + (modelData.text ? modelData.text : "")
            color: DataConstants.severityColor(modelData.sev ? modelData.sev : "warn")
            font.family: DataConstants.font
            font.pointSize: DataConstants.bodyPointSize
            elide: Text.ElideRight
        }
    }
}
