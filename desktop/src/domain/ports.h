#pragma once

#include <string>

#include "domain/models.h"
#include "domain/outcome.h"

namespace nexusdesktop {

class NexusClientPort {
  public:
    virtual ~NexusClientPort() = default;

    [[nodiscard]] virtual ClusterSnapshot fetchSnapshot(const std::string &endpointUrl) = 0;
    [[nodiscard]] virtual Outcome setLend(const std::string &endpointUrl) = 0;
    [[nodiscard]] virtual Outcome setReclaim(const std::string &endpointUrl) = 0;
    [[nodiscard]] virtual Outcome setCordon(const std::string &endpointUrl, bool cordoned) = 0;
    [[nodiscard]] virtual Outcome drain(const std::string &endpointUrl) = 0;
};

class ConfigStorePort {
  public:
    virtual ~ConfigStorePort() = default;

    [[nodiscard]] virtual Result<EndpointConfig> load() = 0;
    [[nodiscard]] virtual Outcome save(const EndpointConfig &config) = 0;
};

}  // namespace nexusdesktop
