#pragma once

namespace nexusdesktop {

// Prints the failed contract condition and aborts in every build.
[[noreturn]] void contractViolated(const char *condition, const char *file, int line);

}  // namespace nexusdesktop

#define NEXUS_EXPECT(cond)                                                                                             \
    (static_cast<bool>(cond) ? void() : nexusdesktop::contractViolated(#cond, __FILE__, __LINE__))
