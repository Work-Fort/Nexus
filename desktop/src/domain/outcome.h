#pragma once

#include <string>

namespace nexusdesktop {

struct [[nodiscard]] Outcome {
    std::string error;

    [[nodiscard]] bool ok() const { return error.empty(); }

    static Outcome success() { return {}; }
    static Outcome failure(std::string message) { return {std::move(message)}; }
};

template <typename T> struct [[nodiscard]] Result {
    T value{};
    std::string error;

    [[nodiscard]] bool ok() const { return error.empty(); }
};

}  // namespace nexusdesktop
