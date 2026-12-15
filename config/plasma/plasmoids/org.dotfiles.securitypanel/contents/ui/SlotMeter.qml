import QtQuick

// SlotMeter — the frame's monospace slot budget (2026-09-30, root
// cause of the proc-column hard clip):
//
// The appletsrc window is 496 px, but the CONTENT area (plasmoid.
// availableWidth, i.e. what main.qml's root fills) is the window
// minus the containment's shadow/frame inset — measured live on the
// X11 :99 test stack at 3840x2160 it settles at 468 px, and the inset
// is resolution-independent (shadow is a fixed pixel border, not a
// fraction of the screen).  Budgeting rows to the WINDOW width
// (496/6.59375 = 75.2 slots) therefore overflowed the CONTENT box
// (468/6.59375 = 70.9 → 70 full slots) by 4-5 slots: the last column
// of every wide row painted past the frame and the Flickable's
// clip: true hard-cut it with no ellipsis (elide only fires when a
// Text exceeds its OWN cell, not its row).  The inset may differ on
// other platforms (kwin_wayland may draw the shadow outside the
// surface), so no section may assume a fixed slot count: each
// measures its own frame width here and scales its wide column to
// fit, keeping conky's full widths whenever the frame allows.
//
// Measurement: hidden "0" at the body point size (same technique as
// Cell.qml's charW — the advance scales with the display's logical
// DPI: 6.4 px at 96, 6.59375 px at the Xvfb's 100).  slots =
// floor(frameWidth / charW) is recomputed on either change.
//
// Zero-sized on purpose: as a Column child it is skipped by
// QQuickRowColumn's layout and implicit-size sum (see the DiskSection
// fs_bar warning) — it occupies no visual space.
Item {
    id: meter
    width: 0
    height: 0

    property real frameWidth: 0
    property real charW: 6.4
    readonly property int slots:
        frameWidth > 0 && charW > 0 ? Math.floor(frameWidth / charW) : 0

    Text {
        textFormat: Text.PlainText
        visible: false
        text: "0"
        font.family: DataConstants.font
        font.pointSize: DataConstants.bodyPointSize
        onImplicitWidthChanged: if (implicitWidth > 0) meter.charW = implicitWidth
    }
}
