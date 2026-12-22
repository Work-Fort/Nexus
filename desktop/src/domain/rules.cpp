#include "domain/rules.h"

#include <algorithm>
#include <cctype>

#include "domain/contract.h"

namespace nexusdesktop {

namespace {

std::string trimCopy(std::string_view input) {
    std::size_t start = 0;
    while (start < input.size() && std::isspace(static_cast<unsigned char>(input[start])) != 0)
        ++start;
    std::size_t end = input.size();
    while (end > start && std::isspace(static_cast<unsigned char>(input[end - 1])) != 0)
        --end;
    return std::string{input.substr(start, end - start)};
}

bool containsWhitespace(std::string_view value) {
    return std::any_of(value.begin(), value.end(), [](unsigned char ch) { return std::isspace(ch) != 0; });
}

bool hasScheme(std::string_view url) { return url.rfind("http://", 0) == 0 || url.rfind("https://", 0) == 0; }

std::string ensureDefaultPortIfBareHost(const std::string &hostPart) {
    if (hostPart.find('/') != std::string::npos)
        return hostPart;
    if (!hostPart.empty() && hostPart.front() == '[') {
        const std::size_t close = hostPart.find(']');
        if (close != std::string::npos && close + 1 == hostPart.size())
            return hostPart + ":8377";
        return hostPart;
    }
    if (hostPart.find(':') == std::string::npos)
        return hostPart + ":8377";
    return hostPart;
}

int countActiveVms(const ClusterSnapshot &snapshot) {
    return static_cast<int>(std::count_if(snapshot.vms.begin(), snapshot.vms.end(),
                                          [](const VmItem &vm) { return vm.state == "running"; }));
}

bool allMountsHealthy(const ClusterSnapshot &snapshot) {
    return std::all_of(snapshot.nfsMounts.begin(), snapshot.nfsMounts.end(),
                       [](const NfsMount &m) { return m.mounted && m.error.empty(); });
}

StatusLevel classifySnapshot(const ClusterSnapshot &snapshot, bool nfsHealthy) {
    if (!snapshot.online)
        return StatusLevel::Offline;
    if (!snapshot.queue.halted.empty() || !nfsHealthy)
        return StatusLevel::Degraded;
    if (snapshot.node.cordoned)
        return StatusLevel::Cordoned;
    if (snapshot.node.lending)
        return StatusLevel::Lending;
    if (snapshot.queue.runningJobs > 0 || countActiveVms(snapshot) > 0)
        return StatusLevel::Busy;
    return StatusLevel::Idle;
}

}  // namespace

Result<std::string> normalizeEndpointUrl(std::string_view raw) {
    std::string url = trimCopy(raw);
    if (url.empty())
        return {{}, "Endpoint URL is empty."};
    if (containsWhitespace(url))
        return {{}, "Endpoint URL must not contain whitespace."};
    while (url.size() > 1 && url.back() == '/')
        url.pop_back();
    if (!hasScheme(url)) {
        if (url.find("://") != std::string::npos)
            return {{}, "Endpoint URL must use http:// or https://."};
        url = "http://" + ensureDefaultPortIfBareHost(url);
    }
    NEXUS_EXPECT(hasScheme(url));
    return {std::move(url), {}};
}

Outcome validateEndpointProfile(const EndpointProfile &profile) {
    if (trimCopy(profile.name).empty())
        return Outcome::failure("Endpoint name is required.");
    const auto normalized = normalizeEndpointUrl(profile.url);
    if (!normalized.ok())
        return Outcome::failure(normalized.error);
    return Outcome::success();
}

EndpointConfig ensureDefaultEndpointConfig(EndpointConfig config) {
    if (config.endpoints.empty()) {
        config.endpoints.push_back({"local", kDefaultEndpointUrl});
        config.activeName = "local";
        return config;
    }
    const bool hasActive = std::any_of(config.endpoints.begin(), config.endpoints.end(),
                                       [&](const EndpointProfile &ep) { return ep.name == config.activeName; });
    if (!hasActive)
        config.activeName = config.endpoints.front().name;
    NEXUS_EXPECT(!config.endpoints.empty());
    return config;
}

std::string resolveActiveEndpointUrl(const EndpointConfig &config, std::string_view overrideUrl) {
    if (!trimCopy(overrideUrl).empty()) {
        const auto normalized = normalizeEndpointUrl(overrideUrl);
        if (normalized.ok())
            return normalized.value;
    }
    const auto it = std::find_if(config.endpoints.begin(), config.endpoints.end(),
                                 [&](const EndpointProfile &ep) { return ep.name == config.activeName; });
    if (it != config.endpoints.end())
        return it->url;
    if (!config.endpoints.empty())
        return config.endpoints.front().url;
    return kDefaultEndpointUrl;
}

const char *statusLevelName(StatusLevel level) {
    switch (level) {
    case StatusLevel::Offline:
        return "offline";
    case StatusLevel::Degraded:
        return "degraded";
    case StatusLevel::Cordoned:
        return "cordoned";
    case StatusLevel::Lending:
        return "lending";
    case StatusLevel::Busy:
        return "busy";
    case StatusLevel::Idle:
        return "idle";
    }
    return "offline";
}

StatusSummary summarizeSnapshot(const ClusterSnapshot &snapshot) {
    StatusSummary summary;
    summary.nfsHealthy = allMountsHealthy(snapshot);
    summary.level = classifySnapshot(snapshot, summary.nfsHealthy);
    summary.levelKey = statusLevelName(summary.level);
    summary.nodeName = !snapshot.node.name.empty()       ? snapshot.node.name
                       : !snapshot.queue.machine.empty() ? snapshot.queue.machine
                                                         : snapshot.endpointName;
    summary.runningJobs = snapshot.queue.runningJobs;
    summary.pendingJobs = snapshot.queue.pendingJobs;
    summary.runningVms = countActiveVms(snapshot);
    summary.totalVms = static_cast<int>(snapshot.vms.size());
    const auto &mem = snapshot.queue.memory;
    summary.claimedGib = mem.mainGib + mem.buildsGib + mem.keptGib;
    summary.usableGib = mem.usableGib;
    if (mem.usableGib > 0.0) {
        const double ratio = (summary.claimedGib / mem.usableGib) * 100.0;
        summary.memoryPercent = std::clamp(static_cast<int>(ratio), 0, 100);
    }
    summary.headline = summary.nodeName.empty() ? summary.levelKey : (summary.nodeName + " - " + summary.levelKey);
    NEXUS_EXPECT(!summary.levelKey.empty());
    return summary;
}

}  // namespace nexusdesktop
