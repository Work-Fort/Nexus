#pragma once

#include <string>
#include <string_view>

#include "domain/models.h"
#include "domain/ports.h"

namespace nexusdesktop {

class StatusService {
  public:
    StatusService(NexusClientPort &client, ConfigStorePort &store, std::string envUrl = {});

    [[nodiscard]] EndpointConfig loadConfig();
    [[nodiscard]] std::string activeUrl(std::string_view overrideUrl = {});
    [[nodiscard]] std::string activeEndpointName();

    [[nodiscard]] Outcome selectEndpoint(std::string_view name);
    [[nodiscard]] Outcome upsertEndpoint(std::string_view name, std::string_view rawUrl);
    [[nodiscard]] Outcome removeEndpoint(std::string_view name);

    [[nodiscard]] ClusterSnapshot fetchSnapshot(std::string_view overrideUrl = {});
    [[nodiscard]] Outcome setLend(std::string_view overrideUrl = {});
    [[nodiscard]] Outcome setReclaim(std::string_view overrideUrl = {});
    [[nodiscard]] Result<bool> toggleLend(std::string_view overrideUrl = {});
    [[nodiscard]] Outcome setCordon(bool cordoned, std::string_view overrideUrl = {});
    [[nodiscard]] Outcome drain(std::string_view overrideUrl = {});

  private:
    NexusClientPort &m_client;
    ConfigStorePort &m_store;
    std::string m_envUrl;
};

}  // namespace nexusdesktop
