import QtQuick
import QtQuick.Layouts
import org.kde.plasma.plasmoid 2.0
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.components 3.0 as PlasmaComponents3

// org.dotfiles.cybernotes — Theme-native plain-Markdown desktop sticky notes.
// Dynamically loads KDE's pure-C++ NoteManager (org.kde.plasma.private.notes,
// KDirWatch + QFile, zero shell exec) reading/writing ~/.local/share/plasma_notes/<noteId>
// (symlinked at ~/.local/share/dotfiles/notes/ with 0700/0600 permissions), so edits
// from `notes` CLI / nvim / i3 scratchpad sync live onto the desktop.
// If `plasma-widgets-addons` is not installed yet, falls back gracefully to
// Plasmoid.configuration without throwing a QML compile error.
PlasmoidItem {
    id: root

    implicitWidth: 360
    implicitHeight: 420
    Layout.minimumWidth: 200
    Layout.minimumHeight: 150
    Layout.preferredWidth: 360
    Layout.preferredHeight: 420
    Layout.fillWidth: true
    Layout.fillHeight: true

    Plasmoid.icon: "knotes-symbolic"
    Plasmoid.backgroundHints: PlasmaCore.Types.NoBackground
    preferredRepresentation: fullRepresentation
    switchWidth: -1
    switchHeight: -1

    readonly property string activeNoteId: {
        var raw = Plasmoid.configuration.noteId ? String(Plasmoid.configuration.noteId) : "quicknotes.md"
        var clean = raw.replace(/[^A-Za-z0-9._-]/g, "").replace(/\.\.+/g, "")
        return clean.length > 0 ? clean : "quicknotes.md"
    }
    readonly property int fontPt: {
        var s = Number(Plasmoid.configuration.fontSize)
        return (s >= 7 && s <= 20) ? s : 10
    }
    readonly property string bgStyle:
        Plasmoid.configuration.bgStyle ? String(Plasmoid.configuration.bgStyle) : "glass"

    property bool _loading: false
    property bool _dirty: false
    property string _saveStatus: "saved ✓"

    property QtObject noteManager: null
    property QtObject note: null
    property bool hasNativeBackend: false
    // Ephemeral in-memory fallback only (never persists plaintext note text into
    // plasma-org.kde.plasma.desktop-appletsrc).
    property var _ramFallback: ({})

    function initBackend() {
        if (root.noteManager) return
        try {
            root.noteManager = Qt.createQmlObject(
                'import QtQuick; import org.kde.plasma.private.notes 0.1; NoteManager {}',
                root,
                'CyberNotesBackend'
            )
            root.hasNativeBackend = (root.noteManager !== null)
        } catch (e) {
            root.noteManager = null
            root.hasNativeBackend = false
        }
    }

    function readFallback(noteKey) {
        return (root._ramFallback && typeof root._ramFallback[noteKey] === "string")
               ? root._ramFallback[noteKey] : ""
    }

    function writeFallback(noteKey, txt) {
        var next = Object.assign({}, root._ramFallback || {})
        next[noteKey] = String(txt)
        root._ramFallback = next
    }

    function bindActiveNote() {
        initBackend()
        if (root.hasNativeBackend && root.noteManager) {
            root.note = root.noteManager.loadNote(root.activeNoteId)
        } else {
            root.note = null
        }
        loadFromNote()
    }

    onActiveNoteIdChanged: bindActiveNote()

    function loadFromNote() {
        if (!editor) return
        root._loading = true
        if (root.hasNativeBackend && root.note) {
            var diskTxt = root.note.noteText ? String(root.note.noteText) : ""
            editor.text = diskTxt
            root._saveStatus = "saved ✓"
        } else {
            editor.text = readFallback(root.activeNoteId)
            root._saveStatus = "RAM only (run deploy --plasma)"
        }
        root._loading = false
        root._dirty = false
    }

    function flushSave() {
        saveDebounce.stop()
        if (!editor) return
        if (root.hasNativeBackend && root.note) {
            if (!root._dirty && editor.text === String(root.note.noteText || "")) return
            root.note.save(editor.text)
            root._dirty = false
            root._saveStatus = "saved ✓"
        } else {
            if (!root._dirty && editor.text === readFallback(root.activeNoteId)) return
            writeFallback(root.activeNoteId, editor.text)
            root._dirty = false
            root._saveStatus = "RAM only (run deploy --plasma)"
        }
    }

    function switchTab(targetId) {
        if (targetId === root.activeNoteId) return
        flushSave()
        Plasmoid.configuration.noteId = targetId
    }

    function cycleBgStyle() {
        if (root.bgStyle === "glass") Plasmoid.configuration.bgStyle = "clear"
        else if (root.bgStyle === "clear") Plasmoid.configuration.bgStyle = "solid"
        else Plasmoid.configuration.bgStyle = "glass"
    }

    function stepFont(delta) {
        var next = Math.max(7, Math.min(20, root.fontPt + delta))
        Plasmoid.configuration.fontSize = next
    }

    function toggleCheckbox() {
        if (!editor) return
        var txt = editor.text
        var pos = editor.cursorPosition
        var ls = txt.lastIndexOf("\n", Math.max(0, pos - 1))
        ls = (pos === 0 || ls < 0) ? 0 : ls + 1
        var le = txt.indexOf("\n", ls)
        if (le < 0) le = txt.length
        var line = txt.slice(ls, le)
        var repl = line
        var delta = 0
        if (/^(\s*)- \[ \] /.test(line)) {
            repl = line.replace(/^(\s*)- \[ \] /, "$1- [x] ")
        } else if (/^(\s*)- \[[xX]\] /.test(line)) {
            repl = line.replace(/^(\s*)- \[[xX]\] /, "$1- [ ] ")
        } else {
            repl = "- [ ] " + line
            delta = 6
        }
        root._loading = true
        editor.text = txt.slice(0, ls) + repl + txt.slice(le)
        editor.cursorPosition = Math.min(editor.text.length, pos + delta)
        root._loading = false
        root._dirty = true
        flushSave()
        editor.forceActiveFocus()
    }

    function openTaskCount(txt) {
        if (!txt) return 0
        var m = txt.match(/(^|\n)[ \t]*- \[ \]/g)
        return m ? m.length : 0
    }

    function lineCount(txt) {
        if (!txt || txt.length === 0) return 0
        return txt.split("\n").length
    }

    Timer {
        id: saveDebounce
        interval: 500
        repeat: false
        onTriggered: root.flushSave()
    }

    Connections {
        target: root.note
        ignoreUnknownSignals: true
        enabled: root.note !== null
        function onNoteTextChanged() {
            if (!editor || !root.note) return
            if (!editor.activeFocus && !saveDebounce.running) {
                var diskTxt = root.note.noteText ? String(root.note.noteText) : ""
                if (editor.text !== diskTxt) {
                    root._loading = true
                    editor.text = diskTxt
                    root._loading = false
                    root._dirty = false
                    root._saveStatus = "synced ✓"
                }
            }
        }
    }

    Component.onCompleted: bindActiveNote()
    Component.onDestruction: flushSave()

    // Full sleek theme-native glass card
    Rectangle {
        id: card
        anchors.fill: parent
        radius: 6
        readonly property color _bg: PlasmaCore.Theme.backgroundColor
        readonly property color _accent: PlasmaCore.Theme.linkColor
        readonly property real _alpha:
            root.bgStyle === "clear" ? 0.18 : (root.bgStyle === "solid" ? 0.94 : 0.78)
        color: Qt.rgba(_bg.r, _bg.g, _bg.b, _alpha)
        border.width: 1
        border.color: editor.activeFocus
                      ? _accent
                      : Qt.rgba(_accent.r, _accent.g, _accent.b, 0.45)

        ColumnLayout {
            anchors {
                fill: parent
                margins: 6
            }
            spacing: 4

            // ── Header bar: tabs + checkbox/font/opacity pills ──────
            RowLayout {
                Layout.fillWidth: true
                spacing: 4

                Text {
                    textFormat: Text.PlainText
                    text: "●"
                    color: card._accent
                    font.family: "JetBrains Mono"
                    font.pointSize: 9
                    font.bold: true
                }

                Repeater {
                    model: [
                        { label: "QUICK",   id: "quicknotes.md" },
                        { label: "TODO",    id: "todo.md" },
                        { label: "SCRATCH", id: "scratch.md" }
                    ]
                    Rectangle {
                        readonly property bool active: root.activeNoteId === modelData.id
                        implicitWidth: tabLbl.implicitWidth + 10
                        implicitHeight: tabLbl.implicitHeight + 4
                        radius: 3
                        color: active
                               ? Qt.rgba(card._accent.r, card._accent.g, card._accent.b, 0.22)
                               : "transparent"
                        border.width: 1
                        border.color: active
                                      ? card._accent
                                      : Qt.rgba(card._accent.r, card._accent.g, card._accent.b, 0.25)

                        Text {
                            textFormat: Text.PlainText
                            id: tabLbl
                            anchors.centerIn: parent
                            text: modelData.label
                            color: active ? card._accent : PlasmaCore.Theme.disabledTextColor
                            font.family: "JetBrains Mono"
                            font.pointSize: 8
                            font.bold: active
                        }

                        MouseArea {
                            anchors.fill: parent
                            cursorShape: Qt.PointingHandCursor
                            onClicked: root.switchTab(modelData.id)
                        }
                    }
                }

                Item { Layout.fillWidth: true }

                // Toggle / insert markdown checkbox on current line
                Rectangle {
                    implicitWidth: cbLbl.implicitWidth + 8
                    implicitHeight: cbLbl.implicitHeight + 4
                    radius: 3
                    color: Qt.rgba(card._accent.r, card._accent.g, card._accent.b, 0.12)
                    border.width: 1
                    border.color: Qt.rgba(card._accent.r, card._accent.g, card._accent.b, 0.35)
                    Text {
                        textFormat: Text.PlainText
                        id: cbLbl
                        anchors.centerIn: parent
                        text: "☑"
                        color: card._accent
                        font.family: "JetBrains Mono"
                        font.pointSize: 8
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: root.toggleCheckbox()
                    }
                }

                // Font smaller / larger
                Rectangle {
                    implicitWidth: fmLbl.implicitWidth + 6
                    implicitHeight: fmLbl.implicitHeight + 4
                    radius: 3
                    color: "transparent"
                    border.width: 1
                    border.color: Qt.rgba(card._accent.r, card._accent.g, card._accent.b, 0.25)
                    Text {
                        textFormat: Text.PlainText
                        id: fmLbl
                        anchors.centerIn: parent
                        text: "A-"
                        color: PlasmaCore.Theme.disabledTextColor
                        font.family: "JetBrains Mono"
                        font.pointSize: 8
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: root.stepFont(-1)
                    }
                }

                Rectangle {
                    implicitWidth: fpLbl.implicitWidth + 6
                    implicitHeight: fpLbl.implicitHeight + 4
                    radius: 3
                    color: "transparent"
                    border.width: 1
                    border.color: Qt.rgba(card._accent.r, card._accent.g, card._accent.b, 0.25)
                    Text {
                        textFormat: Text.PlainText
                        id: fpLbl
                        anchors.centerIn: parent
                        text: "A+"
                        color: PlasmaCore.Theme.disabledTextColor
                        font.family: "JetBrains Mono"
                        font.pointSize: 8
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: root.stepFont(1)
                    }
                }

                // Backing opacity toggle (glass / clear / solid)
                Rectangle {
                    implicitWidth: bgLbl.implicitWidth + 8
                    implicitHeight: bgLbl.implicitHeight + 4
                    radius: 3
                    color: "transparent"
                    border.width: 1
                    border.color: Qt.rgba(card._accent.r, card._accent.g, card._accent.b, 0.25)
                    Text {
                        textFormat: Text.PlainText
                        id: bgLbl
                        anchors.centerIn: parent
                        text: root.bgStyle === "clear" ? "○" : (root.bgStyle === "solid" ? "●" : "◐")
                        color: card._accent
                        font.family: "JetBrains Mono"
                        font.pointSize: 8
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: root.cycleBgStyle()
                    }
                }
            }

            // Thin cyan rule under header
            Rectangle {
                Layout.fillWidth: true
                height: 1
                color: Qt.rgba(card._accent.r, card._accent.g, card._accent.b, 0.35)
            }

            // ── Scrollable plain-text Markdown editor ───────────────
            PlasmaComponents3.ScrollView {
                id: scrollView
                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true

                PlasmaComponents3.TextArea {
                    id: editor
                    textFormat: TextEdit.PlainText
                    wrapMode: TextEdit.Wrap
                    selectByMouse: true
                    persistentSelection: true
                    background: null
                    color: PlasmaCore.Theme.textColor
                    selectedTextColor: PlasmaCore.Theme.backgroundColor
                    selectionColor: card._accent
                    font.family: "JetBrains Mono"
                    font.pointSize: root.fontPt
                    placeholderText: "// type notes, commands, or - [ ] tasks…\n// syncs live with `notes` in terminal"
                    placeholderTextColor: PlasmaCore.Theme.disabledTextColor

                    onTextChanged: {
                        if (!root._loading) {
                            root._dirty = true
                            root._saveStatus = "saving…"
                            saveDebounce.restart()
                        }
                    }

                    onActiveFocusChanged: {
                        if (!activeFocus) {
                            root.flushSave()
                        }
                    }

                    Keys.onPressed: event => {
                        if (event.modifiers === Qt.ControlModifier && event.key === Qt.Key_S) {
                            root.flushSave()
                            event.accepted = true
                        } else if (event.modifiers === Qt.ControlModifier && event.key === Qt.Key_L) {
                            root.toggleCheckbox()
                            event.accepted = true
                        }
                    }
                }
            }

            // ── Compact status footer ───────────────────────────────
            RowLayout {
                Layout.fillWidth: true
                spacing: 6

                Text {
                    textFormat: Text.PlainText
                    readonly property int _tasks: root.openTaskCount(editor.text)
                    readonly property int _lines: root.lineCount(editor.text)
                    text: (_tasks > 0 ? _tasks + " open · " : "") + _lines + " ln"
                    color: PlasmaCore.Theme.disabledTextColor
                    font.family: "JetBrains Mono"
                    font.pointSize: 7
                    elide: Text.ElideRight
                }

                Item { Layout.fillWidth: true }

                Text {
                    textFormat: Text.PlainText
                    text: root._saveStatus + "  ·  " + root.activeNoteId
                    color: root._dirty
                           ? PlasmaCore.Theme.neutralTextColor
                           : PlasmaCore.Theme.positiveTextColor
                    font.family: "JetBrains Mono"
                    font.pointSize: 7
                    elide: Text.ElideLeft
                }
            }
        }
    }
}
