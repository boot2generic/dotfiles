import QtQuick
import org.kde.plasma.core as PlasmaCore

// CLIPBOARD — clipboard_data.py, simplified.
// The Python renderer uses mixed colours within one line (marker
// coloured, remainder default, or the whole line coloured per state);
// the contract JSON only carries ONE sev per state, so the whole
// text is rendered in that sev's colour. Documented deviation.
// text already includes conky's leading spaces (e.g. "  ● …").
Column {
    id: root
    width: parent.width
    spacing: 0
    visible: doc !== undefined && doc !== null && doc.clipboard !== null && doc.clipboard !== undefined

    required property var doc

    SectionHeader { title: "  CLIPBOARD"; topSpacing: 12 }

    Text {
        textFormat: Text.PlainText
        width: parent.width
        text: doc && doc.clipboard ? doc.clipboard.text : ""
        color: DataConstants.severityColor(doc && doc.clipboard ? doc.clipboard.sev : "dim")
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
        // Clipboard content is the one value with no structural bound
        // — elide at the frame instead of wrapping or running past it.
        elide: Text.ElideRight
    }
}
