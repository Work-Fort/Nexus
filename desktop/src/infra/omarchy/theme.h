// Theme watching follows Omacut (MIT) / Allot conventions.
#pragma once

#include <QFileSystemWatcher>
#include <QHash>
#include <QObject>
#include <QProcess>
#include <QTimer>
#include <QVariantMap>

class Theme : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString accent READ accent NOTIFY changed)
    Q_PROPERTY(QString accentForeground READ accentForeground NOTIFY changed)
    Q_PROPERTY(int radius READ radius NOTIFY changed)
    Q_PROPERTY(bool dark READ dark NOTIFY changed)
    Q_PROPERTY(QString background READ background NOTIFY changed)
    Q_PROPERTY(QString surface READ surface NOTIFY changed)
    Q_PROPERTY(QString sunken READ sunken NOTIFY changed)
    Q_PROPERTY(QString foreground READ foreground NOTIFY changed)
    Q_PROPERTY(QString dim READ dim NOTIFY changed)
    Q_PROPERTY(QString soft READ soft NOTIFY changed)
    Q_PROPERTY(QString selection READ selection NOTIFY changed)
    Q_PROPERTY(QString muted READ muted NOTIFY changed)
    Q_PROPERTY(QString warning READ warning NOTIFY changed)
    Q_PROPERTY(QString danger READ danger NOTIFY changed)
    Q_PROPERTY(QString fontFamily READ fontFamily NOTIFY changed)
    Q_PROPERTY(QVariantMap colors READ colors NOTIFY changed)

  public:
    explicit Theme(const QString &currentDirectory = {}, QObject *parent = nullptr, const QString &hyprctl = {},
                   const QString &fontCommand = {});
    ~Theme() override;
    Theme(const Theme &) = delete;
    Theme &operator=(const Theme &) = delete;
    Theme(Theme &&) = delete;
    Theme &operator=(Theme &&) = delete;

    [[nodiscard]] QString accent() const { return color("accent", "#FFD60A"); }
    [[nodiscard]] QString accentForeground() const;
    [[nodiscard]] int radius() const { return m_radius; }
    [[nodiscard]] bool dark() const { return m_dark; }
    [[nodiscard]] QString background() const { return color("background", m_dark ? "#0e0e10" : "#f6f6f4"); }
    [[nodiscard]] QString surface() const { return color("lighter_background", m_dark ? "#18181b" : "#ffffff"); }
    [[nodiscard]] QString sunken() const { return color("dark_background", m_dark ? "#0a0a0c" : "#ececea"); }
    [[nodiscard]] QString foreground() const { return color("foreground", m_dark ? "#e6e6e6" : "#1c1c1c"); }
    [[nodiscard]] QString dim() const { return color("dark_foreground", "#7a7a80"); }
    [[nodiscard]] QString soft() const { return color("light_foreground", m_dark ? "#b8b8bc" : "#444448"); }
    [[nodiscard]] QString selection() const { return color("selection", m_dark ? "#2a2a30" : "#dcdcd8"); }
    [[nodiscard]] QString muted() const { return color("muted", m_dark ? "#34343a" : "#c8c8c4"); }
    [[nodiscard]] QString warning() const { return color("yellow", "#e5c07b"); }
    [[nodiscard]] QString danger() const { return color("red", "#e06c75"); }
    [[nodiscard]] const QString &fontFamily() const { return m_font; }
    [[nodiscard]] QVariantMap colors() const;

    static QHash<QString, QString> readColors(const QString &path, bool *dark = nullptr);

  Q_SIGNALS:
    void changed();

  private:
    QString color(const char *key, const char *fallback) const;
    void reload();
    void refreshRounding();
    void refreshFont();

    QString m_directory;
    QHash<QString, QString> m_colors;
    bool m_dark = true;
    QFileSystemWatcher m_watcher;
    QTimer m_debounce;
    QString m_hyprctl;
    int m_radius = 0;
    QProcess m_roundingProcess;
    QTimer m_roundingPoll;
    QTimer m_roundingTimeout;
    QString m_fontCommand;
    QString m_font = "monospace";
    QProcess m_fontProcess;
};
