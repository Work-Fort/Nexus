# SPDX-License-Identifier: Apache-2.0

QT += core gui network qml quick quickcontrols2 concurrent

CONFIG += c++17 release
TARGET = nexus-desktop
TEMPLATE = app

include(../edges.pri)

HEADERS += \
    $$PWD/../src/cli/cli.h \
    $$PWD/../src/ui/backend.h

SOURCES += \
    $$PWD/../src/main.cpp \
    $$PWD/../src/cli/cli.cpp \
    $$PWD/../src/ui/backend.cpp

include(../warnings.pri)

INCLUDEPATH += $$OUT_PWD/..
DEPENDPATH += $$OUT_PWD/..
