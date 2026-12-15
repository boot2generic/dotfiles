import QtQuick
import QtQuick.Layouts
import org.kde.plasma.plasmoid
import org.kde.plasma.core as PlasmaCore

// org.dotfiles.securitypanel — conky dashboard successor.
//
// SIZE (2026-09-26, user request "use the length of the screen"):
// the root fills whatever the desktop containment hands it —
// plasmoid.availableWidth/availableHeight (the ItemGeometries matrix
// in appletsrc already makes the applet ~full screen height per
// resolution: gh = floor((H−88)/16)*16).  The old fixed 460×1040
// root under-filled 4K (blank strip below the content) and
// over-filled 768p (bottom clip); adaptive sizing fixes both.
// The SECTION COLUMN still stacks from the top at natural height:
// content uses exactly the space it needs and anything left over is
// blank (transparent) below it.
//
// SCROLL + OVERFLOW (2026-09-29, user request: "allow the widget to
// be scrollable if text goes past, never wrap — wrapping is ugly"):
// the section stack is the content of a Flickable (below).  When the
// stack FITS the frame (e.g. this 4K box) the Flickable is
// NON-interactive — the widget looks and behaves exactly as before,
// and stays draggable on the desktop to reposition.  When the stack
// OUTGROWS the frame (smaller or HiDPI-scaled screens) the Flickable
// becomes interactive: mouse-wheel scrolls it (Qt 6 Flickable wheel
// handling) and drag-to-scroll works; while in that state the surface
// scrolls instead of drag-moving the applet (one mouse press cannot
// do both).  clip: true on the Flickable (explicit — Flickable does
// NOT clip by default; verified 2026-09-30, the below-the-fold
// section painted past the frame onto the wallpaper) contains every
// row inside the frame.  Values wider than their cell elide ("…",
// see Cell.qml) instead of running past the widget.  There is
// deliberately NO wrapMode anywhere in the body: every Text uses the
// QML default NoWrap, per the user request.
//
// WIDTH / SLOT BUDGET (2026-09-30, root cause of the last-column
// hard clip): the appletsrc WINDOW is 496 px, but plasmoid.
// availableWidth — the CONTENT box this root fills — is the window
// minus the containment's shadow/frame inset, which is resolution-
// independent pixels (measured live: 468 px on the X11 test stack at
// 3840x2160, settling over 496→482→468).  Budgeting rows to the
// window width therefore overflowed the content box by 4-5 slots and
// the Flickable clip cut the last column with no ellipsis (elide only
// fires when a Text exceeds its OWN cell, not its row).  Each section
// carries a SlotMeter (contents/ui/SlotMeter.qml) that measures the
// real frame width and the font's advance at runtime and scales the
// section's wide column to floor(width/charW) slots — conky's full
// widths on frames that hold them, narrower where the frame is
// narrower.  The inset may differ per platform (kwin_wayland may draw
// the shadow outside the surface), so no fixed slot count is assumed
// anywhere.
//
// BACKING: fully transparent (user request 2026-09-26).  The old
// conky-parity backing (theme backgroundColor at 175/255) is gone —
// the wallpaper shows through everywhere.  Text uses the
// CyberpunkCyan theme colours, which stay legible on the dark
// wallpaper.
// No content margins: conky has border_width 0 and no internal
// padding; text starts at the window origin.
PlasmoidItem {
    id: root
    implicitWidth: 500
    implicitHeight: Math.min(1040, Math.max(240, contentCol.implicitHeight))
    Layout.minimumWidth: 260
    Layout.minimumHeight: 180
    Layout.preferredWidth: 500
    Layout.preferredHeight: 1040
    Layout.fillWidth: true
    Layout.fillHeight: true
    // Always stay in full panel representation when resized in Plasma Edit Mode
    // (never collapse into a desktop icon when narrowed or shortened).
    preferredRepresentation: fullRepresentation
    switchWidth: -1
    switchHeight: -1

    // ── data bridge (CONTRACT §3) ────────────────────────────────────
    DataProvider {
        id: dp
        mockMode: plasmoid.configuration.mockMode === true
    }

    // The section stack, vertically scrollable only while it
    // outgrows the frame (see header comment).  anchors.fill keeps
    // the Flickable pinned to the root, which tracks
    // plasmoid.availableWidth/Height.
    Flickable {
        id: scroller
        anchors.fill: parent
        // Explicit: raw Flickable does not clip by default.  Without
        // this, out-of-bounds content paints past the frame edge
        // (seen on 1080p 2026-09-30: header below the fold rendered
        // over the wallpaper).
        clip: true
        contentWidth: root.width
        contentHeight: contentCol.height
        boundsBehavior: Flickable.StopAtBounds
        flickableDirection: Flickable.VerticalFlick
        // Adaptive interactivity: interactive ⇔ scrolling is needed.
        // While non-interactive the press is NOT accepted by the
        // Flickable, so the desktop containment still drag-moves the
        // applet exactly as before; while interactive the Flickable
        // owns the press and wheel/drag scroll the content instead.
        interactive: contentCol.height > root.height

        Column {
            id: contentCol
            anchors {
                left: parent.left
                top: parent.top
            }
            spacing: 0
            width: root.width

            // First-paint / fallback states (CONTRACT: dim text, no crash).
            Text {
                textFormat: Text.PlainText
                id: waitingNote
                width: parent.width
                visible: !dp.mockMode && dp.waitingForData
                text: "waiting for data…"
                color: PlasmaCore.Theme.disabledTextColor
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }

            Text {
                textFormat: Text.PlainText
                id: staleNote
                width: parent.width
                visible: !dp.mockMode && dp.stale
                text: "data stale — waiting for update…"
                color: PlasmaCore.Theme.disabledTextColor
                font.family: DataConstants.font
                font.pointSize: DataConstants.bodyPointSize
            }

            // Section stack — every section is hidden until dp.panelDoc
            // exists and carries its own visibility gate (GPU:
            // doc.gpu !== null).
            SystemSection { doc: dp.panelDoc }
            RecentSection { doc: dp.panelDoc }
            HealthSection { doc: dp.panelDoc }
            ClipboardSection { doc: dp.panelDoc }
            CaptureSection { doc: dp.panelDoc }
            GpuSection { doc: dp.panelDoc }
            DiskSection { doc: dp.panelDoc }
            NetworkSection { doc: dp.panelDoc }
            AllowlistsSection { doc: dp.panelDoc }
            InboundSection { doc: dp.panelDoc }
            ListeningSection { doc: dp.panelDoc }
            ConnectionsSection { doc: dp.panelDoc }
        }

        // Minimal scroll-position thumb shown only when content exceeds widget height.
        Rectangle {
            id: scrollThumb
            visible: contentCol.height > scroller.height && scroller.height > 0
            anchors.right: parent.right
            anchors.rightMargin: 1
            width: 3
            radius: 1.5
            y: Math.max(0, Math.min(
                scroller.height - height,
                scroller.visibleArea.yPosition * scroller.height
            ))
            height: Math.max(24, Math.min(
                scroller.height,
                scroller.visibleArea.heightRatio * scroller.height
            ))
            color: PlasmaCore.Theme.linkColor
            opacity: scroller.moving ? 0.85 : 0.35
        }
    }
}
