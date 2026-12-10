#pragma once

#include "domain/ports.h"

namespace nexusdesktop {

class HttpClient final : public NexusClientPort {
  public:
    explicit HttpClient(int timeoutMs = 4000);

    [[nodiscard]] ClusterSnapshot fetchSnapshot(const std::string &endpointUrl) override;
    [[nodiscard]] Outcome setAway(const std::string &endpointUrl) override;
    [[nodiscard]] Outcome setBack(const std::string &endpointUrl) override;
    [[nodiscard]] Outcome setCordon(const std::string &endpointUrl, bool cordoned) override;
    [[nodiscard]] Outcome drain(const std::string &endpointUrl) override;

  private:
    int m_timeoutMs = 4000;
};

}  // namespace nexusdesktop
