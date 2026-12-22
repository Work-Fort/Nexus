#include "app/status_service.h"

#include <algorithm>
#include <utility>

#include "domain/contract.h"
#include "domain/rules.h"

namespace nexusdesktop {

namespace {

std::string endpointNameForUrl(const EndpointConfig &cfg, std::string_view url) {
    const auto it = std::find_if(cfg.endpoints.begin(), cfg.endpoints.end(),
                                 [&](const EndpointProfile &ep) { return ep.url == url; });
    if (it != cfg.endpoints.end())
        return it->name;
    return cfg.activeName.empty() ? std::string{"custom"} : cfg.activeName;
}

}  // namespace

StatusService::StatusService(NexusClientPort &client, ConfigStorePort &store, std::string envUrl)
    : m_client(client), m_store(store), m_envUrl(std::move(envUrl)) {}

EndpointConfig StatusService::loadConfig() {
    auto loaded = m_store.load();
    if (!loaded.ok())
        return ensureDefaultEndpointConfig({});
    return ensureDefaultEndpointConfig(std::move(loaded.value));
}

std::string StatusService::activeUrl(std::string_view overrideUrl) {
    const auto cfg = loadConfig();
    if (!overrideUrl.empty())
        return resolveActiveEndpointUrl(cfg, overrideUrl);
    if (!m_envUrl.empty())
        return resolveActiveEndpointUrl(cfg, m_envUrl);
    return resolveActiveEndpointUrl(cfg, {});
}

std::string StatusService::activeEndpointName() {
    const auto cfg = loadConfig();
    return cfg.activeName;
}

Outcome StatusService::selectEndpoint(std::string_view name) {
    if (name.empty())
        return Outcome::failure("Endpoint name is required.");
    auto cfg = loadConfig();
    const bool found = std::any_of(cfg.endpoints.begin(), cfg.endpoints.end(),
                                   [&](const EndpointProfile &ep) { return ep.name == name; });
    if (!found)
        return Outcome::failure("Unknown endpoint: " + std::string{name});
    cfg.activeName = std::string{name};
    return m_store.save(cfg);
}

Outcome StatusService::upsertEndpoint(std::string_view name, std::string_view rawUrl) {
    EndpointProfile ep{std::string{name}, std::string{rawUrl}};
    if (const auto check = validateEndpointProfile(ep); !check.ok())
        return check;
    const auto normalized = normalizeEndpointUrl(rawUrl);
    NEXUS_EXPECT(normalized.ok());
    ep.url = normalized.value;

    auto cfg = loadConfig();
    const auto it = std::find_if(cfg.endpoints.begin(), cfg.endpoints.end(),
                                 [&](const EndpointProfile &cur) { return cur.name == ep.name; });
    if (it != cfg.endpoints.end()) {
        it->url = ep.url;
    } else {
        cfg.endpoints.push_back(ep);
    }
    cfg.activeName = ep.name;
    return m_store.save(cfg);
}

Outcome StatusService::removeEndpoint(std::string_view name) {
    auto cfg = loadConfig();
    if (cfg.endpoints.size() <= 1)
        return Outcome::failure("Cannot remove the last configured endpoint.");
    const auto oldSize = cfg.endpoints.size();
    cfg.endpoints.erase(std::remove_if(cfg.endpoints.begin(), cfg.endpoints.end(),
                                       [&](const EndpointProfile &ep) { return ep.name == name; }),
                        cfg.endpoints.end());
    if (cfg.endpoints.size() == oldSize)
        return Outcome::failure("Unknown endpoint: " + std::string{name});
    cfg = ensureDefaultEndpointConfig(std::move(cfg));
    return m_store.save(cfg);
}

ClusterSnapshot StatusService::fetchSnapshot(std::string_view overrideUrl) {
    const auto cfg = loadConfig();
    const std::string url = activeUrl(overrideUrl);
    auto snap = m_client.fetchSnapshot(url);
    snap.endpointUrl = url;
    snap.endpointName = endpointNameForUrl(cfg, url);
    return snap;
}

Outcome StatusService::setLend(std::string_view overrideUrl) { return m_client.setLend(activeUrl(overrideUrl)); }

Outcome StatusService::setReclaim(std::string_view overrideUrl) { return m_client.setReclaim(activeUrl(overrideUrl)); }

Result<bool> StatusService::toggleLend(std::string_view overrideUrl) {
    const std::string url = activeUrl(overrideUrl);
    const auto snap = m_client.fetchSnapshot(url);
    if (!snap.online)
        return {false, "Nexus daemon unreachable at " + url};
    if (snap.node.lending) {
        const auto res = m_client.setReclaim(url);
        return {false, res.error};
    }
    const auto res = m_client.setLend(url);
    return {true, res.error};
}

Outcome StatusService::setCordon(bool cordoned, std::string_view overrideUrl) {
    return m_client.setCordon(activeUrl(overrideUrl), cordoned);
}

Outcome StatusService::drain(std::string_view overrideUrl) { return m_client.drain(activeUrl(overrideUrl)); }

}  // namespace nexusdesktop
