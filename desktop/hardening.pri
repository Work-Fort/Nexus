# SPDX-License-Identifier: Apache-2.0
# Defensive assertions and stack/fortification hardening in all builds.

DEFINES += QT_FORCE_ASSERTS
DEFINES += _GLIBCXX_ASSERTIONS

QMAKE_CXXFLAGS += -fstack-protector-strong -fstack-clash-protection
QMAKE_CXXFLAGS += -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3
QMAKE_CXXFLAGS += -fno-omit-frame-pointer
