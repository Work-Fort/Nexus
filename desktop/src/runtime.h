#pragma once

#include <QString>

#include "app/status_service.h"
#include "infra/config/config_store.h"
#include "infra/http/http_client.h"

namespace nexusdesktop {

class Runtime {
  public:
    explicit Runtime(const QString &configPath = {}, const QString &envUrl = {});

    StatusService &statusService() { return m_service; }

  private:
    ConfigStore m_store;
    HttpClient m_client;
    StatusService m_service;
};

}  // namespace nexusdesktop
