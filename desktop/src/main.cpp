#include <QCoreApplication>
#include <QGuiApplication>
#include <QIcon>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QSaveFile>
#include <QTimer>
#include <QUrl>
#include <cstdlib>
#include <new>
#include <optional>

#include "cli/cli.h"
#include "infra/omarchy/theme.h"
#include "infra/omarchy/translator.h"
#include "runtime.h"
#include "ui/backend.h"
#include "version.h"

namespace {

constexpr const char *Version = NEXUS_DESKTOP_VERSION;

std::optional<int> runCliIfHandled(int argc, char **argv, const QStringList &args) {
    if (!nexusdesktop::Cli::handles(args) && (args.isEmpty() || args.first() == "open"))
        return std::nullopt;
    const QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName("nexus-desktop");
    QCoreApplication::setApplicationVersion(Version);
    Translator translator;
    QCoreApplication::installTranslator(&translator);
    nexusdesktop::Runtime runtime;
    return nexusdesktop::Cli::run(args, runtime.statusService());
}

void scheduleScreenshot(const QQmlApplicationEngine &engine, const QObject *context) {
    QString shot = qEnvironmentVariable("NEXUS_DESKTOP_SCREENSHOT");
    if (shot.isEmpty())
        shot = qEnvironmentVariable("OMARCHY_LOOK_SCREENSHOT");
    if (shot.isEmpty() || engine.rootObjects().isEmpty())
        return;

    auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().constFirst());
    QTimer::singleShot(400, context, [window, shot] {
        QSaveFile file(shot);
        file.setDirectWriteFallback(false);
        bool saved = window != nullptr && file.open(QIODevice::WriteOnly);
        saved = saved && window->grabWindow().save(&file, "PNG");
        saved = saved && file.commit();
        QCoreApplication::exit(saved ? 0 : 1);
    });
}

}  // namespace

int main(int argc, char *argv[]) {
    std::set_new_handler([] { std::abort(); });

    QStringList args;
    args.reserve(argc);
    for (int i = 1; i < argc; ++i) {
        args << QString::fromLocal8Bit(argv[i]);  // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
    }

    if (const std::optional<int> code = runCliIfHandled(argc, argv, args))
        return *code;

    const QGuiApplication app(argc, argv);
    QGuiApplication::setApplicationName("nexus-desktop");
    QGuiApplication::setApplicationVersion(Version);
    QGuiApplication::setDesktopFileName("nexus-desktop");
    QGuiApplication::setWindowIcon(QIcon(":/nexus-desktop.svg"));

    QQuickStyle::setStyle("Material");

    Translator translator;
    QGuiApplication::installTranslator(&translator);
    Theme theme;
    nexusdesktop::Runtime runtime;
    const bool hasScreenshot = !qEnvironmentVariableIsEmpty("NEXUS_DESKTOP_SCREENSHOT")
                               || !qEnvironmentVariableIsEmpty("OMARCHY_LOOK_SCREENSHOT");
    nexusdesktop::Backend backend(runtime.statusService(), !hasScreenshot);

    QQmlApplicationEngine engine;
    engine.rootContext()->setContextProperty("theme", &theme);
    engine.rootContext()->setContextProperty("translator", &translator);
    engine.rootContext()->setContextProperty("backend", &backend);
    engine.load(QUrl("qrc:/Main.qml"));
    if (engine.rootObjects().isEmpty())
        return 1;

    scheduleScreenshot(engine, &app);
    return QGuiApplication::exec();
}
