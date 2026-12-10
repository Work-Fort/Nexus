#pragma once

#include <QByteArray>

#include "domain/models.h"

namespace nexusdesktop {

[[nodiscard]] QByteArray formatStatusJson(const ClusterSnapshot &snapshot, const EndpointConfig &config);
[[nodiscard]] QString formatStatusHuman(const ClusterSnapshot &snapshot);

}  // namespace nexusdesktop
