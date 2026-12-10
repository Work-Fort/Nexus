# SPDX-License-Identifier: Apache-2.0
# Three subprojects built in order: the pure C++17 core static library
# (core/core.pro: no Qt, -fno-exceptions -fno-rtti), the desktop GUI/CLI binary
# (app/app.pro), and the offscreen test binary (tests/nexus_desktop_tests.pro).

TEMPLATE = subdirs
SUBDIRS = core app tests

core.subdir = core
app.subdir = app
tests.file = tests/nexus_desktop_tests.pro

app.depends = core
tests.depends = core
