#pragma once

#include <QFileSystemWatcher>
#include <QHash>
#include <QJsonValue>
#include <QLocale>
#include <QTimer>
#include <QTranslator>

class Translator : public QTranslator {
    Q_OBJECT
    Q_PROPERTY(QString language READ language NOTIFY changed)
    Q_PROPERTY(bool rightToLeft READ rightToLeft NOTIFY changed)

  public:
    explicit Translator(const QString &languageFile = {}, QString catalogDirectory = ":/i18n",
                        QObject *parent = nullptr);

    // NOLINTNEXTLINE(bugprone-derived-method-shadowing-base-method)
    [[nodiscard]] const QString &language() const { return m_language; }
    [[nodiscard]] bool rightToLeft() const { return m_rightToLeft; }
    [[nodiscard]] bool isEmpty() const override { return m_strings.isEmpty(); }
    QString translate(const char *context, const char *sourceText, const char *disambiguation = nullptr,
                      int n = -1) const override;

    static QString readLanguage(const QString &path);
    static QString pluralCategory(const QString &language, long long count);
    static QLocale formatLocale(const QString &language);

  Q_SIGNALS:
    void changed();

  private:
    void reload();

    QString m_languageFile;
    QString m_catalogDirectory;
    QString m_language;
    bool m_rightToLeft = false;
    QHash<QString, QJsonValue> m_strings;
    QFileSystemWatcher m_watcher;
    QTimer m_debounce;
};
