import QtQuick

// Cell — a fixed character-count column in the monospace tables.
//
// QML equivalent of Python's `{x:<N}` padding: the text is padded
// (caller does padEnd) and the cell is exactly `chars` monospace
// characters wide, so every row of a table aligns regardless of the
// individual values. charW is measured at runtime from the actual
// rendered font (hidden "0" at the body point size), so alignment
// survives font fallback / DPI changes; 6.4 px is the JetBrains Mono
// advance at 8 pt (600/1000 em × 10.67 px) used until the first
// layout pass.
//
// Overflow semantics (2026-09-29, user request "scrollable if text
// goes past, never wrap"): the cell is a HARD char budget — a value
// longer than `chars` elides with a right "…" instead of pushing the
// following columns past the widget frame or wrapping (no Text in
// this plasmoid body ever wraps: QML default NoWrap, never set).
// Fields with bounded values (markers, proto, ports, ages, rates)
// keep their conky-exact widths; fields that MAY exceed (hostnames,
// OS+kernel, GPU names, IPv6 addrs, proc names, exe paths, health
// values) get their `chars` from the section's runtime slot budget
// (SlotMeter.qml): conky's full width on frames that hold it,
// shrunk on narrower ones.  The shrink exists because the CONTENT
// box is smaller than the 496 px appletsrc window (the containment
// shadow inset — 468 px on the X11 test stack, 70.9 slots at the
// 100-DPI measured 6.59375 px advance) and a whole row wider than
// the frame is hard-clipped by the Flickable with no ellipsis
// (elide only fires when a Text exceeds its OWN cell).  Nothing
// that fit before renders differently on a wide frame.
Item {
    id: cell

    required property string text
    required property int chars
    required property color color

    property real charW: 6.4
    property int elideMode: Text.ElideRight

    width: cell.chars * cell.charW
    height: _label.implicitHeight
    // Report implicit sizes too: QQuickRowColumn derives its OWN
    // implicit size from children's implicit sizes (layout uses current
    // sizes). A plain Item reports 0×0 implicit, which would make a
    // parent Row/Column under-report and mis-position siblings.
    implicitWidth: cell.width
    implicitHeight: cell.height

    Text {
        textFormat: Text.PlainText
        id: _measure
        visible: false
        text: "0"
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
        onImplicitWidthChanged: if (implicitWidth > 0) cell.charW = implicitWidth
    }

    Text {
        textFormat: Text.PlainText
        id: _label
        anchors.left: parent.left
        width: parent.width
        text: cell.text
        color: cell.color
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
        horizontalAlignment: Text.AlignLeft
        // Budget guard (see header comment): over-long values elide
        // instead of spilling past the cell (and the widget frame).
        elide: cell.elideMode
    }
}
