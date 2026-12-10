# SPDX-License-Identifier: Apache-2.0

QT += core gui network qml quick quickcontrols2 concurrent testlib

CONFIG += c++17 release testcase
TARGET = nexus_desktop_tests
TEMPLATE = app

include(../edges.pri)

HEADERS += \
    $$PWD/fakes.h \
    $$PWD/../src/cli/cli.h \
    $$PWD/../src/ui/backend.h

SOURCES += \
    $$PWD/nexus_desktop_tests.cpp \
    $$PWD/../src/cli/cli.cpp \
    $$PWD/../src/ui/backend.cpp

include(../warnings.pri)

INCLUDEPATH += $$OUT_PWD/..
DEPENDPATH += $$OUT_PWD/..
