// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Layouts
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

Panel {
  id: root
  moduleName: "nexus.bar"
  ipcTarget: "nexus.bar"
  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  property var snap: null
  property string problem: ""
  property bool busy: false
  property string toast: ""
  property var pal: Model.palette("")

  readonly property string fontFamily: bar ? bar.fontFamily : Style.font.family
  readonly property bool isOnline: snap !== null && snap.online

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  FileView {
    path: Quickshell.env("HOME") + "/.local/state/omarchy/current/theme/colors.toml"
    watchChanges: true
    onFileChanged: reload()
    onLoaded: root.pal = Model.palette(text())
  }

  function flash(msg) {
    toast = Model.safeText(msg, 120)
    toastTimer.restart()
  }
  Timer { id: toastTimer; interval: 5000; onTriggered: root.toast = "" }

  function refresh() {
    if (!statusProc.running) statusProc.running = true
  }

  function runAction(args) {
    if (busy) return
    busy = true
    actionProc.command = ["nexus-desktop"].concat(args)
    actionProc.running = true
  }

  function openApp() {
    Quickshell.execDetached(["nexus-desktop", "open"])
    close()
  }

  Process {
    id: statusProc
    command: ["nexus-desktop", "status", "--json"]
    property bool gotJson: false
    onStarted: gotJson = false
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var parsed = Model.status(Model.parse(text))
        if (parsed) {
          statusProc.gotJson = true
          root.snap = parsed
          root.problem = ""
        }
      }
    }
    onExited: function(code) {
      if (code !== 0 && !statusProc.gotJson) {
        root.problem = strings.t("nexus-desktop command failed")
      }
    }
  }

  Process {
    id: actionProc
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        if (text && text.trim() !== "") root.flash(text.trim())
      }
    }
    onExited: {
      root.busy = false
      root.refresh()
    }
  }

  Timer {
    running: true
    repeat: true
    triggeredOnStart: true
    interval: root.opened ? 3000 : 15000
    onTriggered: root.refresh()
  }

  onOpenedChanged: {
    if (opened) {
      refresh()
      Qt.callLater(function() { if (panel.loadedContent) panel.loadedContent.forceActiveFocus() })
    }
  }

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: "󰒍"
    opacity: root.isOnline ? 1 : 0.45
    active: root.snap !== null && (root.snap.level === "degraded" || root.snap.cordoned)
    tooltipText: {
      if (root.opened) return ""
      if (root.problem !== "") return root.problem
      if (!root.snap || !root.snap.online) return strings.t("Nexus offline")
      return root.snap.nodeName + " · " + strings.t("%1 running").arg(Commons.I18n.formatNumber(root.snap.runningJobs))
    }
    onPressed: function(code) {
      if (code === Qt.MiddleButton) root.openApp()
      else if (code === Qt.RightButton) root.runAction(["toggle-lend"])
      else root.toggle()
    }
  }

  KeyboardPanel {
    id: panel
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: panel.loadedContent
    contentWidth: panel.fittedContentWidth(Style.space(360))
    contentHeight: panel.fittedContentHeight(panel.loadedContentHeight)

    content: PanelKeyCatcher {
      id: keys
      implicitHeight: column.implicitHeight + Style.space(24)
      anchors.fill: parent

      onCloseRequested: root.close()
      onTextKey: function(t) {
        if (t === "r" || t === "R") root.refresh()
        else if (t === "l" || t === "L") root.runAction(["toggle-lend"])
        else if (t === "o" || t === "O") root.openApp()
      }

      ColumnLayout {
        id: column
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.margins: Style.space(12)
        spacing: Style.space(10)

        RowLayout {
          Layout.fillWidth: true
          spacing: Style.space(8)

          Text {
            textFormat: Text.PlainText
            text: root.snap ? root.snap.nodeName : "Nexus"
            color: root.pal.foreground
            font.family: root.fontFamily
            font.pixelSize: Style.font.subtitle
            font.bold: true
            Layout.fillWidth: true
            elide: Text.ElideRight
          }

          Text {
            textFormat: Text.PlainText
            text: root.snap ? root.snap.level.toUpperCase() : "OFFLINE"
            color: root.snap && root.snap.level === "degraded" ? root.pal.danger
                 : root.snap && (root.snap.lending || root.snap.cordoned) ? root.pal.warning
                 : root.isOnline ? root.pal.accent : root.pal.dim
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            font.bold: true
          }
        }

        Text {
          visible: root.snap !== null
          textFormat: Text.PlainText
          text: root.snap ? (root.snap.endpointName + " (" + root.snap.endpointUrl + ")") : ""
          color: root.pal.dim
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          elide: Text.ElideRight
          Layout.fillWidth: true
        }

        Rectangle {
          visible: root.toast !== "" || root.problem !== ""
          Layout.fillWidth: true
          implicitHeight: toastText.implicitHeight + Style.space(10)
          radius: Style.space(4)
          color: root.pal.selection

          Text {
            id: toastText
            anchors.fill: parent
            anchors.margins: Style.space(5)
            textFormat: Text.PlainText
            wrapMode: Text.WordWrap
            text: root.toast !== "" ? root.toast : root.problem
            color: root.pal.danger
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
          }
        }

        RowLayout {
          visible: root.isOnline
          Layout.fillWidth: true
          spacing: Style.space(12)

          Text {
            textFormat: Text.PlainText
            text: root.snap ? strings.tn("jobs.running", root.snap.runningJobs).arg(Commons.I18n.formatNumber(root.snap.runningJobs)) : ""
            color: root.pal.foreground
            font.family: root.fontFamily
            font.pixelSize: Style.font.body
          }

          Text {
            textFormat: Text.PlainText
            text: root.snap ? strings.t("%1 queued").arg(Commons.I18n.formatNumber(root.snap.pendingJobs)) : ""
            color: root.pal.soft
            font.family: root.fontFamily
            font.pixelSize: Style.font.body
          }

          Text {
            textFormat: Text.PlainText
            text: root.snap ? strings.t("%1 VMs").arg(Commons.I18n.formatNumber(root.snap.runningVms)) : ""
            color: root.pal.soft
            font.family: root.fontFamily
            font.pixelSize: Style.font.body
          }
        }

        RowLayout {
          Layout.fillWidth: true
          spacing: Style.space(8)

          Rectangle {
            Layout.fillWidth: true
            implicitHeight: lendLabel.implicitHeight + Style.space(12)
            radius: Style.space(4)
            color: root.snap && root.snap.lending ? root.pal.accent : root.pal.selection

            Text {
              id: lendLabel
              anchors.centerIn: parent
              textFormat: Text.PlainText
              text: root.snap && root.snap.lending ? strings.t("Reclaim memory") : strings.t("Lend memory")
              color: root.snap && root.snap.lending ? root.pal.accentForeground : root.pal.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
            }

            MouseArea {
              anchors.fill: parent
              enabled: root.isOnline && !root.busy
              onClicked: root.runAction(["toggle-lend"])
            }
          }

          Rectangle {
            Layout.fillWidth: true
            implicitHeight: cordonLabel.implicitHeight + Style.space(12)
            radius: Style.space(4)
            color: root.snap && root.snap.cordoned ? root.pal.warning : root.pal.selection

            Text {
              id: cordonLabel
              anchors.centerIn: parent
              textFormat: Text.PlainText
              text: root.snap && root.snap.cordoned ? strings.t("Uncordon") : strings.t("Cordon")
              color: root.snap && root.snap.cordoned ? "black" : root.pal.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
            }

            MouseArea {
              anchors.fill: parent
              enabled: root.isOnline && !root.busy
              onClicked: root.runAction([root.snap && root.snap.cordoned ? "uncordon" : "cordon"])
            }
          }

          Rectangle {
            Layout.fillWidth: true
            implicitHeight: openLabel.implicitHeight + Style.space(12)
            radius: Style.space(4)
            color: root.pal.surface
            border.color: root.pal.muted
            border.width: 1

            Text {
              id: openLabel
              anchors.centerIn: parent
              textFormat: Text.PlainText
              text: strings.t("Open App")
              color: root.pal.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
            }

            MouseArea {
              anchors.fill: parent
              onClicked: root.openApp()
            }
          }
        }
      }
    }
  }
}
