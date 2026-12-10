// Theme watching follows Omacut (MIT) / Allot conventions.
#include "infra/omarchy/theme.h"

#include <QColor>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QStandardPaths>
#include <chrono>
#include <cmath>

Theme::Theme(const QString &directory, QObject *parent, const QString &hyprctl, const QString &fontCommand)
    : QObject(parent),
      m_directory(directory.isEmpty() ? QDir::homePath() + "/.local/state/omarchy/current" : directory) {
    m_debounce.setSingleShot(true);
    m_debounce.setInterval(std::chrono::milliseconds{80});
    connect(&m_watcher, &QFileSystemWatcher::directoryChanged, this, [this] { m_debounce.start(); });
    connect(&m_watcher, &QFileSystemWatcher::fileChanged, this, [this] { m_debounce.start(); });
    connect(&m_debounce, &QTimer::timeout, this, &Theme::reload);

    m_hyprctl = !hyprctl.isEmpty() ? hyprctl
                : directory.isEmpty() && !qEnvironmentVariableIsEmpty("HYPRLAND_INSTANCE_SIGNATURE")
                    ? QStandardPaths::findExecutable("hyprctl")
                    : QString();
    m_roundingTimeout.setSingleShot(true);
    m_roundingTimeout.setInterval(std::chrono::milliseconds{500});
    connect(&m_roundingTimeout, &QTimer::timeout, &m_roundingProcess, &QProcess::kill);
    connect(&m_roundingProcess, &QProcess::errorOccurred, this, [this] { m_roundingTimeout.stop(); });
    connect(&m_roundingProcess, &QProcess::finished, this, [this](int code, QProcess::ExitStatus status) {
        m_roundingTimeout.stop();
        const auto value = QJsonDocument::fromJson(m_roundingProcess.readAllStandardOutput()).object().value("int");
        if (code != 0 || status != QProcess::NormalExit || !value.isDouble() || value.toInt(-1) < 0)
            return;
        if (value.toInt() != m_radius) {
            m_radius = value.toInt();
            Q_EMIT changed();
        }
    });
    m_roundingPoll.setInterval(std::chrono::seconds{1});
    connect(&m_roundingPoll, &QTimer::timeout, this, &Theme::refreshRounding);
    if (!m_hyprctl.isEmpty())
        m_roundingPoll.start();

    m_fontCommand = !fontCommand.isEmpty() ? fontCommand
                    : directory.isEmpty()  ? QStandardPaths::findExecutable("omarchy-font-current")
                                           : QString();
    connect(&m_fontProcess, &QProcess::finished, this, [this](int code, QProcess::ExitStatus status) {
        const QString font = QString::fromUtf8(m_fontProcess.readAllStandardOutput()).trimmed();
        if (code == 0 && status == QProcess::NormalExit && !font.isEmpty() && font != m_font) {
            m_font = font;
            Q_EMIT changed();
        }
    });
    reload();
}

Theme::~Theme() {
    for (QProcess *p : {&m_roundingProcess, &m_fontProcess}) {
        if (p->state() != QProcess::NotRunning) {
            p->kill();
            p->waitForFinished(1000);
        }
    }
}

void Theme::refreshRounding() {
    if (m_hyprctl.isEmpty() || m_roundingProcess.state() != QProcess::NotRunning)
        return;
    m_roundingProcess.start(m_hyprctl, {"-j", "getoption", "decoration:rounding"});
    m_roundingTimeout.start();
}

void Theme::refreshFont() {
    if (m_fontCommand.isEmpty() || m_fontProcess.state() != QProcess::NotRunning)
        return;
    m_fontProcess.start(m_fontCommand, {});
}

QHash<QString, QString> Theme::readColors(const QString &path, bool *dark) {
    QHash<QString, QString> colors;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
        return colors;
    const QString text = QString::fromUtf8(file.readAll());
    static const QRegularExpression entry(R"re(^\s*([a-z_]+)\s*=\s*["']?(#[0-9a-fA-F]{6})["']?)re",
                                          QRegularExpression::MultilineOption);
    for (auto it = entry.globalMatch(text); it.hasNext();) {
        const auto m = it.next();
        colors.insert(m.captured(1), m.captured(2));
    }
    static const QRegularExpression mode(R"re(^\s*mode\s*=\s*["'](light|dark)["'])re",
                                         QRegularExpression::MultilineOption);
    if (dark) {
        const auto m = mode.match(text);
        *dark = !m.hasMatch() || m.captured(1) == "dark";
    }
    return colors;
}

QVariantMap Theme::colors() const {
    QVariantMap map;
    for (auto it = m_colors.cbegin(); it != m_colors.cend(); ++it)
        map.insert(it.key(), it.value());
    return map;
}

QString Theme::color(const char *key, const char *fallback) const {
    return m_colors.value(QLatin1String(key), QLatin1String(fallback));
}

QString Theme::accentForeground() const {
    const QColor c(accent());
    const auto linear = [](double v) { return v <= .04045 ? v / 12.92 : std::pow((v + .055) / 1.055, 2.4); };
    const double luminance = (.2126 * linear(static_cast<double>(c.redF())))
                             + (.7152 * linear(static_cast<double>(c.greenF())))
                             + (.0722 * linear(static_cast<double>(c.blueF())));
    return luminance > .179 ? "black" : "white";
}

void Theme::reload() {
    refreshRounding();
    refreshFont();
    const auto paths = m_watcher.files() + m_watcher.directories();
    if (!paths.isEmpty())
        m_watcher.removePaths(paths);

    QString ancestor = m_directory;
    while (!QFileInfo::exists(ancestor) && ancestor != "/")
        ancestor = QFileInfo(ancestor).absolutePath();
    QStringList candidates{ancestor, QFileInfo(ancestor).absolutePath(), m_directory, m_directory + "/theme",
                           m_directory + "/theme/colors.toml"};
    candidates.removeDuplicates();
    for (const auto &path : candidates) {
        if (QFileInfo::exists(path))
            m_watcher.addPath(path);
    }

    bool isDark = true;
    const auto palette = readColors(m_directory + "/theme/colors.toml", &isDark);
    if (palette != m_colors || isDark != m_dark) {
        m_colors = palette;
        m_dark = isDark;
        Q_EMIT changed();
    }
}
