import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ApplicationWindow {
    id: root
    visible: true
    width: 780
    height: 620
    minimumWidth: 520
    minimumHeight: 460
    title: qsTr("Nexus")
    color: theme.background

    Material.theme: theme.dark ? Material.Dark : Material.Light
    Material.accent: theme.accent
    Material.background: theme.background
    Material.foreground: theme.foreground

    property bool showHelp: false
    readonly property string stateColor: backend.levelKey === "degraded" ? theme.danger
                                       : (backend.levelKey === "lending" || backend.levelKey === "cordoned") ? theme.warning
                                       : backend.levelKey === "busy" ? theme.accent
                                       : backend.levelKey === "idle" ? theme.foreground
                                       : theme.dim

    Shortcut { sequence: "R"; enabled: !endpointPopup.opened; onActivated: backend.refresh() }
    Shortcut { sequence: "L"; enabled: !endpointPopup.opened && backend.online; onActivated: backend.toggleLend() }
    Shortcut { sequence: "C"; enabled: !endpointPopup.opened && backend.online; onActivated: backend.toggleCordon() }
    Shortcut { sequence: "D"; enabled: !endpointPopup.opened && backend.online; onActivated: backend.drain() }
    Shortcut { sequence: "E"; enabled: !endpointPopup.opened; onActivated: endpointPopup.open() }
    Shortcut { sequence: "O"; enabled: !endpointPopup.opened; onActivated: backend.openWebUi() }
    Shortcut { sequence: "?"; enabled: !endpointPopup.opened; onActivated: root.showHelp = !root.showHelp }
    Shortcut { sequence: "F1"; onActivated: root.showHelp = !root.showHelp }
    Shortcut { sequence: "Q"; enabled: !endpointPopup.opened; onActivated: Qt.quit() }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 18
        spacing: 14
        LayoutMirroring.enabled: translator.rightToLeft
        LayoutMirroring.childrenInherit: true

        RowLayout {
            Layout.fillWidth: true
            spacing: 10

            Rectangle {
                Layout.preferredWidth: 10
                Layout.preferredHeight: 10
                radius: 5
                color: root.stateColor
            }

            ColumnLayout {
                Layout.fillWidth: true
                spacing: 2

                Text {
                    textFormat: Text.PlainText
                    text: backend.nodeName + (backend.version !== "" ? " · " + backend.version : "")
                    color: theme.foreground
                    font.family: theme.fontFamily
                    font.pixelSize: 18
                    font.bold: true
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                }

                Text {
                    textFormat: Text.PlainText
                    text: backend.endpointName + " (" + backend.endpointUrl + ")" + (backend.consensusSummary !== "" ? " · " + backend.consensusSummary : "")
                    color: theme.soft
                    font.family: theme.fontFamily
                    font.pixelSize: 12
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                }
            }

            ComboBox {
                id: endpointBox
                model: backend.endpoints
                textRole: "name"
                currentIndex: backend.activeEndpointIndex
                Material.roundedScale: theme.radius > 0 ? Material.SmallScale : Material.NotRounded
                onActivated: function(index) {
                    if (index >= 0 && index < backend.endpoints.length) {
                        backend.selectEndpoint(backend.endpoints[index].name)
                    }
                }
            }

            Button {
                text: qsTr("Add host")
                Material.roundedScale: theme.radius > 0 ? Material.SmallScale : Material.NotRounded
                onClicked: endpointPopup.open()
            }

            Button {
                text: qsTr("Refresh")
                enabled: !backend.busy
                Material.roundedScale: theme.radius > 0 ? Material.SmallScale : Material.NotRounded
                onClicked: backend.refresh()
            }
        }

        Rectangle {
            Layout.fillWidth: true
            visible: !backend.online || backend.notice !== "" || backend.halted !== ""
            color: !backend.online || backend.halted !== "" ? theme.surface : theme.sunken
            border.color: !backend.online || backend.halted !== "" ? theme.danger : theme.accent
            border.width: 1
            radius: Math.min(4, theme.radius)
            implicitHeight: bannerText.implicitHeight + 16

            Text {
                id: bannerText
                anchors.fill: parent
                anchors.margins: 8
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
                color: theme.foreground
                font.family: theme.fontFamily
                font.pixelSize: 12
                text: backend.halted !== ""
                      ? qsTr("Queue halted: %1").arg(backend.halted)
                      : !backend.online
                        ? (backend.error !== "" ? backend.error : qsTr("Daemon unreachable"))
                        : backend.notice
            }
        }

        Rectangle {
            Layout.fillWidth: true
            color: theme.surface
            border.color: theme.muted
            border.width: 1
            radius: theme.radius
            implicitHeight: govCol.implicitHeight + 24

            ColumnLayout {
                id: govCol
                anchors.fill: parent
                anchors.margins: 12
                spacing: 10

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 12

                    Text {
                        textFormat: Text.PlainText
                        text: qsTr("Node & Workloads")
                        color: theme.foreground
                        font.family: theme.fontFamily
                        font.pixelSize: 14
                        font.bold: true
                        Layout.fillWidth: true
                    }

                    Text {
                        textFormat: Text.PlainText
                        text: backend.levelKey.toUpperCase()
                        color: root.stateColor
                        font.family: theme.fontFamily
                        font.pixelSize: 12
                        font.bold: true
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 20

                    Text {
                        textFormat: Text.PlainText
                        text: qsTr("Running: %1").arg(backend.runningJobs)
                        color: theme.foreground
                        font.family: theme.fontFamily
                        font.pixelSize: 13
                    }
                    Text {
                        textFormat: Text.PlainText
                        text: qsTr("Queued: %1").arg(backend.pendingJobs)
                        color: theme.soft
                        font.family: theme.fontFamily
                        font.pixelSize: 13
                    }
                    Text {
                        textFormat: Text.PlainText
                        visible: backend.usableGib > 0
                        text: qsTr("Memory: %1 / %2 GiB")
                                  .arg(Number(backend.claimedGib).toLocaleString(Qt.locale(translator.language), "f", 1))
                                  .arg(Number(backend.usableGib).toLocaleString(Qt.locale(translator.language), "f", 1))
                        color: theme.soft
                        font.family: theme.fontFamily
                        font.pixelSize: 13
                    }
                    Item { Layout.fillWidth: true }
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8

                    Button {
                        highlighted: backend.lending
                        enabled: backend.online && !backend.busy
                        Material.roundedScale: theme.radius > 0 ? Material.SmallScale : Material.NotRounded
                        onClicked: backend.toggleLend()
                        contentItem: Text {
                            textFormat: Text.PlainText
                            text: backend.lending ? qsTr("Reclaim memory (L)") : qsTr("Lend memory (L)")
                            color: parent.enabled ? (backend.lending ? theme.accentForeground : theme.foreground) : theme.dim
                            font.family: theme.fontFamily
                            font.pixelSize: 12
                            horizontalAlignment: Text.AlignHCenter
                            verticalAlignment: Text.AlignVCenter
                        }
                    }

                    Button {
                        highlighted: backend.cordoned
                        enabled: backend.online && !backend.busy
                        Material.roundedScale: theme.radius > 0 ? Material.SmallScale : Material.NotRounded
                        onClicked: backend.toggleCordon()
                        contentItem: Text {
                            textFormat: Text.PlainText
                            text: backend.cordoned ? qsTr("Uncordon (C)") : qsTr("Cordon (C)")
                            color: parent.enabled ? (backend.cordoned ? theme.accentForeground : theme.foreground) : theme.dim
                            font.family: theme.fontFamily
                            font.pixelSize: 12
                            horizontalAlignment: Text.AlignHCenter
                            verticalAlignment: Text.AlignVCenter
                        }
                    }

                    Button {
                        text: qsTr("Drain (D)")
                        enabled: backend.online && !backend.busy && !backend.draining
                        Material.roundedScale: theme.radius > 0 ? Material.SmallScale : Material.NotRounded
                        onClicked: backend.drain()
                    }

                    Item { Layout.fillWidth: true }

                    Button {
                        text: qsTr("Open Web UI (O)")
                        Material.roundedScale: theme.radius > 0 ? Material.SmallScale : Material.NotRounded
                        onClicked: backend.openWebUi()
                    }
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 14

            Rectangle {
                Layout.fillWidth: true
                Layout.fillHeight: true
                color: theme.surface
                border.color: theme.muted
                border.width: 1
                radius: theme.radius

                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 12
                    spacing: 8

                    Text {
                        textFormat: Text.PlainText
                        text: qsTr("Shared Storage (NFSv4)")
                        color: theme.foreground
                        font.family: theme.fontFamily
                        font.pixelSize: 14
                        font.bold: true
                    }

                    Text {
                        visible: backend.nfsMounts.length === 0
                        textFormat: Text.PlainText
                        text: qsTr("No shared mounts configured.")
                        color: theme.dim
                        font.family: theme.fontFamily
                        font.pixelSize: 12
                    }

                    ListView {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        model: backend.nfsMounts
                        spacing: 6
                        delegate: RowLayout {
                            width: ListView.view.width
                            spacing: 8

                            Text {
                                textFormat: Text.PlainText
                                text: modelData.name
                                color: theme.foreground
                                font.family: theme.fontFamily
                                font.pixelSize: 12
                                font.bold: true
                                Layout.fillWidth: true
                                elide: Text.ElideRight
                            }

                            Text {
                                textFormat: Text.PlainText
                                text: String(modelData.transport).toUpperCase()
                                color: modelData.mounted ? theme.accent : theme.danger
                                font.family: theme.fontFamily
                                font.pixelSize: 11
                            }
                        }
                    }
                }
            }

            Rectangle {
                Layout.fillWidth: true
                Layout.fillHeight: true
                color: theme.surface
                border.color: theme.muted
                border.width: 1
                radius: theme.radius

                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 12
                    spacing: 8

                    Text {
                        textFormat: Text.PlainText
                        text: qsTr("MicroVMs")
                        color: theme.foreground
                        font.family: theme.fontFamily
                        font.pixelSize: 14
                        font.bold: true
                    }

                    Text {
                        visible: !backend.vmsEnabled || backend.vms.length === 0
                        textFormat: Text.PlainText
                        text: backend.vmsEnabled ? qsTr("No microVMs defined.") : qsTr("VM service disabled on this listener.")
                        color: theme.dim
                        font.family: theme.fontFamily
                        font.pixelSize: 12
                        wrapMode: Text.WordWrap
                        Layout.fillWidth: true
                    }

                    ListView {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        model: backend.vms
                        spacing: 6
                        delegate: RowLayout {
                            width: ListView.view.width
                            spacing: 8

                            Text {
                                textFormat: Text.PlainText
                                text: modelData.name
                                color: theme.foreground
                                font.family: theme.fontFamily
                                font.pixelSize: 12
                                font.bold: true
                                Layout.fillWidth: true
                                elide: Text.ElideRight
                            }

                            Text {
                                textFormat: Text.PlainText
                                text: modelData.state
                                color: modelData.state === "running" ? theme.accent : theme.dim
                                font.family: theme.fontFamily
                                font.pixelSize: 11
                            }
                        }
                    }
                }
            }
        }

        Text {
            textFormat: Text.PlainText
            text: qsTr("Keys: R refresh · L lend/reclaim memory · C cordon · D drain · E add host · O web UI · ? help · Q quit")
            color: theme.dim
            font.family: theme.fontFamily
            font.pixelSize: 11
            elide: Text.ElideRight
            Layout.fillWidth: true
        }
    }

    Popup {
        id: endpointPopup
        anchors.centerIn: parent
        width: 380
        modal: true
        focus: true
        closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside

        background: Rectangle {
            color: theme.surface
            border.color: theme.muted
            border.width: 1
            radius: theme.radius
        }

        contentItem: ColumnLayout {
            spacing: 10
            LayoutMirroring.enabled: translator.rightToLeft
            LayoutMirroring.childrenInherit: true

            Text {
                textFormat: Text.PlainText
                text: qsTr("Add or update Nexus host")
                color: theme.foreground
                font.family: theme.fontFamily
                font.pixelSize: 15
                font.bold: true
            }

            TextField {
                id: hostNameField
                Layout.fillWidth: true
                placeholderText: qsTr("Name (e.g. primary-lan)")
            }

            TextField {
                id: hostUrlField
                Layout.fillWidth: true
                placeholderText: qsTr("URL (e.g. http://node.vpn:8377)")
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 8
                Item { Layout.fillWidth: true }

                Button {
                    text: qsTr("Cancel")
                    onClicked: endpointPopup.close()
                }

                Button {
                    highlighted: true
                    Material.roundedScale: theme.radius > 0 ? Material.SmallScale : Material.NotRounded
                    contentItem: Text {
                        textFormat: Text.PlainText
                        text: qsTr("Save")
                        color: theme.accentForeground
                        font.family: theme.fontFamily
                        font.pixelSize: 12
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                    onClicked: {
                        backend.addEndpoint(hostNameField.text, hostUrlField.text)
                        hostNameField.clear()
                        hostUrlField.clear()
                        endpointPopup.close()
                    }
                }
            }
        }
    }

    Popup {
        visible: root.showHelp
        anchors.centerIn: parent
        width: 360
        modal: true
        focus: true
        onClosed: root.showHelp = false

        background: Rectangle {
            color: theme.surface
            border.color: theme.muted
            border.width: 1
            radius: theme.radius
        }

        contentItem: ColumnLayout {
            spacing: 8
            LayoutMirroring.enabled: translator.rightToLeft
            LayoutMirroring.childrenInherit: true

            Text {
                textFormat: Text.PlainText
                text: qsTr("Keyboard Shortcuts")
                color: theme.foreground
                font.family: theme.fontFamily
                font.pixelSize: 15
                font.bold: true
            }

            Text {
                textFormat: Text.PlainText
                color: theme.soft
                font.family: theme.fontFamily
                font.pixelSize: 12
                text: "R — Refresh snapshot\nL — Lend or reclaim desktop memory\nC — Toggle node cordon\nD — Drain node\nE — Add LAN/VPN host\nO — Open web UI\n? / F1 — Toggle help\nQ — Quit"
            }
        }
    }
}
