#pragma once

#include <string>
#include <utility>
#include <vector>

#include "domain/ports.h"

namespace nexusdesktop {

class FakeClientPort final : public NexusClientPort {
  public:
    ClusterSnapshot nextSnapshot;
    Outcome nextOutcome = Outcome::success();
    std::vector<std::string> calls;
    std::string lastEndpoint;

    ClusterSnapshot fetchSnapshot(const std::string &endpointUrl) override {
        lastEndpoint = endpointUrl;
        calls.push_back("fetch:" + endpointUrl);
        ClusterSnapshot copy = nextSnapshot;
        copy.endpointUrl = endpointUrl;
        return copy;
    }

    Outcome setLend(const std::string &endpointUrl) override {
        lastEndpoint = endpointUrl;
        calls.push_back("lend:" + endpointUrl);
        if (nextOutcome.ok())
            nextSnapshot.node.lending = true;
        return nextOutcome;
    }

    Outcome setReclaim(const std::string &endpointUrl) override {
        lastEndpoint = endpointUrl;
        calls.push_back("reclaim:" + endpointUrl);
        if (nextOutcome.ok())
            nextSnapshot.node.lending = false;
        return nextOutcome;
    }

    Outcome setCordon(const std::string &endpointUrl, bool cordoned) override {
        lastEndpoint = endpointUrl;
        calls.push_back(std::string(cordoned ? "cordon:" : "uncordon:") + endpointUrl);
        if (nextOutcome.ok())
            nextSnapshot.node.cordoned = cordoned;
        return nextOutcome;
    }

    Outcome drain(const std::string &endpointUrl) override {
        lastEndpoint = endpointUrl;
        calls.push_back("drain:" + endpointUrl);
        if (nextOutcome.ok()) {
            nextSnapshot.node.cordoned = true;
            nextSnapshot.node.draining = true;
        }
        return nextOutcome;
    }
};

class FakeConfigStore final : public ConfigStorePort {
  public:
    EndpointConfig config;
    Outcome saveOutcome = Outcome::success();
    int saveCount = 0;

    Result<EndpointConfig> load() override { return {config, {}}; }

    Outcome save(const EndpointConfig &updated) override {
        if (!saveOutcome.ok())
            return saveOutcome;
        config = updated;
        ++saveCount;
        return Outcome::success();
    }
};

}  // namespace nexusdesktop
