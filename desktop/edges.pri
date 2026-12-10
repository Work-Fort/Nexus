# SPDX-License-Identifier: Apache-2.0
# Shared adapter layer linked by both app and tests against nexus-desktop-core.

INCLUDEPATH += $$PWD/src

include($$PWD/hardening.pri)

LIBS += -L$$OUT_PWD/../core -lnexus-desktop-core
PRE_TARGETDEPS += $$OUT_PWD/../core/libnexus-desktop-core.a

CONFIG += object_parallel_to_source

HEADERS += \
    $$PWD/src/qtstd.h \
    $$PWD/src/runtime.h \
    $$PWD/src/statusjson.h \
    $$PWD/src/infra/config/config_store.h \
    $$PWD/src/infra/http/http_client.h \
    $$PWD/src/infra/omarchy/theme.h \
    $$PWD/src/infra/omarchy/translator.h

SOURCES += \
    $$PWD/src/runtime.cpp \
    $$PWD/src/statusjson.cpp \
    $$PWD/src/infra/config/config_store.cpp \
    $$PWD/src/infra/http/http_client.cpp \
    $$PWD/src/infra/omarchy/theme.cpp \
    $$PWD/src/infra/omarchy/translator.cpp

RESOURCES += $$PWD/src/resources.qrc
