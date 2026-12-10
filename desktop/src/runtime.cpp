#include "runtime.h"

#include "qtstd.h"

namespace nexusdesktop {

Runtime::Runtime(const QString &configPath, const QString &envUrl)
    : m_store(configPath), m_client(4000),
      m_service(m_client, m_store, toStd(envUrl.isEmpty() ? qEnvironmentVariable("NEXUS_URL") : envUrl)) {}

}  // namespace nexusdesktop
