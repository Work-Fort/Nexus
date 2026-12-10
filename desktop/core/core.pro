# SPDX-License-Identifier: Apache-2.0
# Pure C++17 core static library: no Qt headers, -fno-exceptions -fno-rtti.

TEMPLATE = lib
TARGET = nexus-desktop-core
QT =
CONFIG -= qt
CONFIG += staticlib c++17 release object_parallel_to_source

INCLUDEPATH += $$PWD/../src

QMAKE_CXXFLAGS += -fno-exceptions -fno-rtti

NEXUS_DESKTOP_CORE = 1
include($$PWD/../hardening.pri)
include($$PWD/../warnings.pri)

HEADERS += \
    $$PWD/../src/domain/contract.h \
    $$PWD/../src/domain/models.h \
    $$PWD/../src/domain/outcome.h \
    $$PWD/../src/domain/ports.h \
    $$PWD/../src/domain/rules.h \
    $$PWD/../src/app/status_service.h

SOURCES += \
    $$PWD/../src/domain/contract.cpp \
    $$PWD/../src/domain/rules.cpp \
    $$PWD/../src/app/status_service.cpp
