import QtQuick
import org.kde.plasma.core as PlasmaCore

// SectionHeader — the conky section header, verbatim:
//   line 1: "  TITLE"  9 pt BOLD, cyan (conky color0 → linkColor)
//   line 2: 29 × "─" (U+2500), 8 pt, dim (conky color4)
// The title string already includes conky's two leading spaces
// (e.g. "  SYSTEM") so the dash line and title share one origin.
//
// topSpacing (2026-09-26, user request "a bit better spacing between
// titles and the previous section"): blank gap ABOVE the title, so a
// section no longer butts into the last row of the one before it.
// Sections other than the first pass topSpacing: 12 (≈ one body line
// at 8 pt).  The first section (SYSTEM, at the widget origin) keeps 0.
Column {
    id: root
    width: parent ? parent.width : 0
    spacing: 0

    required property string title
    property int topSpacing: 0

    Item {
        width: parent.width
        height: root.topSpacing
    }

    Text {
        width: parent.width
        text: root.title
        color: PlasmaCore.Theme.linkColor
        font.family: DataConstants.font
        font.pointSize: DataConstants.headerPointSize
        font.bold: true
    }

    Text {
        text: "──────────────────────────────"
        color: PlasmaCore.Theme.disabledTextColor
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
    }
}
