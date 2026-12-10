#include "domain/contract.h"

#include <cstdio>
#include <cstdlib>
#include <string>

namespace nexusdesktop {

void contractViolated(const char *condition, const char *file, int line) {
    const std::string msg =
        std::string("nexus-desktop: assertion failed: ") + condition + " (" + file + ":" + std::to_string(line) + ")\n";
    static_cast<void>(std::fputs(msg.c_str(), stderr));
    static_cast<void>(std::fflush(stderr));
    std::abort();
}

}  // namespace nexusdesktop
