#pragma once

#include <string>
#include <string_view>

#include "domain/models.h"
#include "domain/outcome.h"

namespace nexusdesktop {

[[nodiscard]] Result<std::string> normalizeEndpointUrl(std::string_view raw);
[[nodiscard]] Outcome validateEndpointProfile(const EndpointProfile &profile);
[[nodiscard]] EndpointConfig ensureDefaultEndpointConfig(EndpointConfig config);
[[nodiscard]] std::string resolveActiveEndpointUrl(const EndpointConfig &config, std::string_view overrideUrl);
[[nodiscard]] StatusSummary summarizeSnapshot(const ClusterSnapshot &snapshot);
[[nodiscard]] const char *statusLevelName(StatusLevel level);

}  // namespace nexusdesktop
