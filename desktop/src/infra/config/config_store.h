#pragma once

#include <QString>

#include "domain/ports.h"

namespace nexusdesktop {

class ConfigStore final : public ConfigStorePort {
  public:
    explicit ConfigStore(QString filePath = {});

    [[nodiscard]] const QString &filePath() const { return m_filePath; }
    [[nodiscard]] Result<EndpointConfig> load() override;
    [[nodiscard]] Outcome save(const EndpointConfig &config) override;

  private:
    QString m_filePath;
};

}  // namespace nexusdesktop
