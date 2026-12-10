# SPDX-License-Identifier: Apache-2.0
# Strict warnings for desktop C++ sources (core, adapters, app, and tests).

!equals(NEXUS_DESKTOP_CORE, 1): QMAKE_CXXFLAGS += -isystem $$[QT_INSTALL_HEADERS]

QMAKE_CXXFLAGS += -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion \
    -Wold-style-cast -Wnon-virtual-dtor -Woverloaded-virtual -Wcast-align \
    -Wnull-dereference -Wdouble-promotion -Wformat=2 -Wimplicit-fallthrough

# CI and `mise run desktop:lint` fail on any warning (NEXUS_DESKTOP_WERROR=1).
equals(NEXUS_DESKTOP_WERROR, 1): QMAKE_CXXFLAGS += -Werror
