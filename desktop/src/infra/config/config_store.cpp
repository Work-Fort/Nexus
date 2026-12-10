#include "infra/config/config_store.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QStandardPaths>
#include <utility>

#include "domain/rules.h"
#include "qtstd.h"

namespace nexusdesktop {

namespace {

QString defaultConfigPath() {
    QString base = qEnvironmentVariable("XDG_CONFIG_HOME");
    if (base.isEmpty())
        base = QStandardPaths::writableLocation(QStandardPaths::ConfigLocation);
    if (base.isEmpty())
        base = QDir::homePath() + "/.config";
    return base + "/nexus-desktop/config.json";
}

}  // namespace

ConfigStore::ConfigStore(QString filePath)
    : m_filePath(filePath.isEmpty() ? defaultConfigPath() : std::move(filePath)) {}

Result<EndpointConfig> ConfigStore::load() {
    QFile file(m_filePath);
    if (!file.exists())
        return {ensureDefaultEndpointConfig({}), {}};
    if (!file.open(QIODevice::ReadOnly))
        return {{}, toStd("Could not open " + m_filePath)};

    QJsonParseError err{};
    const QJsonDocument doc = QJsonDocument::fromJson(file.read(qint64{1024} * 1024), &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        return {{}, toStd("Invalid endpoint config JSON: " + err.errorString())};
    }

    const QJsonObject obj = doc.object();
    EndpointConfig cfg;
    cfg.activeName = toStd(obj.value("active").toString());
    const QJsonArray arr = obj.value("endpoints").toArray();
    for (const auto &val : arr) {
        if (!val.isObject())
            continue;
        const QJsonObject item = val.toObject();
        const EndpointProfile ep{toStd(item.value("name").toString()), toStd(item.value("url").toString())};
        if (validateEndpointProfile(ep).ok()) {
            const auto norm = normalizeEndpointUrl(ep.url);
            if (norm.ok())
                cfg.endpoints.push_back({ep.name, norm.value});
        }
    }
    return {ensureDefaultEndpointConfig(std::move(cfg)), {}};
}

Outcome ConfigStore::save(const EndpointConfig &config) {
    const QFileInfo info(m_filePath);
    if (!QDir().mkpath(info.absolutePath())) {
        return Outcome::failure(toStd("Could not create directory " + info.absolutePath()));
    }

    QJsonArray arr;
    for (const auto &ep : config.endpoints) {
        QJsonObject item;
        item.insert("name", toQ(ep.name));
        item.insert("url", toQ(ep.url));
        arr.append(item);
    }
    QJsonObject root;
    root.insert("active", toQ(config.activeName));
    root.insert("endpoints", arr);

    QSaveFile out(m_filePath);
    out.setDirectWriteFallback(false);
    if (!out.open(QIODevice::WriteOnly)) {
        return Outcome::failure(toStd("Could not write " + m_filePath + ": " + out.errorString()));
    }
    const QByteArray bytes = QJsonDocument(root).toJson(QJsonDocument::Indented);
    if (out.write(bytes) != bytes.size() || !out.commit()) {
        return Outcome::failure(toStd("Failed to commit " + m_filePath + ": " + out.errorString()));
    }
    return Outcome::success();
}

}  // namespace nexusdesktop
