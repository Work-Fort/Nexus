#pragma once

#include <QStringList>

namespace nexusdesktop {

class StatusService;

class Cli {
  public:
    static bool handles(const QStringList &args);
    static int run(const QStringList &args, StatusService &service);
};

}  // namespace nexusdesktop
