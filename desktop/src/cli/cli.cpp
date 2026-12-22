#include "cli/cli.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QTextStream>

#include "app/status_service.h"
#include "qtstd.h"
#include "statusjson.h"

namespace nexusdesktop {

namespace {

struct ParsedArgs {
    QString command;
    QString overrideUrl;
    bool json = false;
    QStringList rest;
};

ParsedArgs parseArgs(const QStringList &args) {
    ParsedArgs parsed;
    for (int i = 0; i < args.size(); ++i) {
        const QString &arg = args.at(i);
        if (arg == "--json") {
            parsed.json = true;
        } else if (arg == "--url" && i + 1 < args.size()) {
            parsed.overrideUrl = args.at(++i);
        } else if (arg.startsWith("--url=")) {
            parsed.overrideUrl = arg.mid(6);
        } else if (parsed.command.isEmpty()) {
            parsed.command = arg;
        } else {
            parsed.rest << arg;
        }
    }
    return parsed;
}

void writeOut(const QString &text) {
    QTextStream stream(stdout);
    stream << text << '\n';
}

void writeErr(const QString &text) {
    QTextStream stream(stderr);
    stream << text << '\n';
}

void printUsage() {
    QTextStream stream(stdout);
    stream << "Usage: nexus-desktop <command> [options]\n\n"
              "Commands:\n"
              "  open [--url URL]             Open the Nexus desktop window\n"
              "  status [--json] [--url URL]  Show live Nexus node, workload, NFS, and VM status\n"
              "  lend | reclaim | toggle-lend Lend desktop memory to preemptible jobs, or reclaim it\n"
              "                               (cancels those jobs); cordon keeps jobs off\n"
              "  cordon | uncordon | drain    Control scheduling and node drain on Nexus\n"
              "  endpoints [list|add|use|rm]  Manage saved Nexus daemon URLs\n"
              "  bar install|remove           Install or remove the Omarchy shell bar widget\n";
}

int printOutcome(const Outcome &outcome, const char *okMessage) {
    if (!outcome.ok()) {
        writeErr(toQ(outcome.error));
        return 1;
    }
    writeOut(QLatin1String(okMessage));
    return 0;
}

int runEndpoints(const QStringList &rest, StatusService &service) {
    const QString sub = rest.isEmpty() ? "list" : rest.first();
    if (sub == "list") {
        const auto cfg = service.loadConfig();
        for (const auto &ep : cfg.endpoints) {
            const QChar mark = ep.name == cfg.activeName ? '*' : ' ';
            writeOut(QString("%1 %2 %3").arg(mark).arg(toQ(ep.name), -16).arg(toQ(ep.url)));
        }
        return 0;
    }
    if (sub == "add" && rest.size() >= 3)
        return printOutcome(service.upsertEndpoint(toStd(rest.at(1)), toStd(rest.at(2))), "Endpoint saved");
    if (sub == "use" && rest.size() >= 2)
        return printOutcome(service.selectEndpoint(toStd(rest.at(1))), "Active endpoint updated");
    if ((sub == "remove" || sub == "rm") && rest.size() >= 2)
        return printOutcome(service.removeEndpoint(toStd(rest.at(1))), "Endpoint removed");
    writeErr("Usage: nexus-desktop endpoints [list | add <name> <url> | use <name> | remove <name>]");
    return 1;
}

QString findPluginSource() {
    QString installed = "/usr/share/nexus-virt-desktop-ui/omarchy-plugin";
    if (QFileInfo::exists(installed + "/manifest.json"))
        return installed;
    const QString local = QCoreApplication::applicationDirPath() + "/../../omarchy-plugin";
    if (QFileInfo::exists(local + "/manifest.json"))
        return QFileInfo(local).absoluteFilePath();
    return {};
}

bool runBarCommand(const QString &program, const QStringList &args, QString *output = nullptr) {
    QProcess proc;
    proc.setProcessChannelMode(QProcess::MergedChannels);
    proc.start(program, args);
    if (!proc.waitForStarted(3000)) {
        if (output)
            *output = "Failed to start " + program;
        return false;
    }
    if (!proc.waitForFinished(10000)) {
        proc.kill();
        if (output)
            *output = program + " timed out";
        return false;
    }
    if (output)
        *output = QString::fromUtf8(proc.readAllStandardOutput()).trimmed();
    return proc.exitStatus() == QProcess::NormalExit && proc.exitCode() == 0;
}

int installBarWidget(const QString &source, const QString &linkPath) {
    const QFileInfo existing(linkPath);
    bool reinstall = false;
    if (existing.isSymLink()) {
        if (existing.symLinkTarget() != QFileInfo(source).absoluteFilePath()) {
            writeErr(QString("%1 already links elsewhere; remove it first.").arg(linkPath));
            return 1;
        }
        reinstall = true;
    } else if (existing.exists()) {
        writeErr(QString("%1 exists and is not a symlink; remove it first.").arg(linkPath));
        return 1;
    } else {
        QDir().mkpath(existing.absolutePath());
        if (!QFile::link(source, linkPath)) {
            writeErr(QString("Failed to link %1 -> %2").arg(source, linkPath));
            return 1;
        }
    }
    if (reinstall)
        runBarCommand("omarchy-restart-shell", {});
    else
        runBarCommand("omarchy-shell", {"shell", "rescanPlugins"});

    QString out;
    if (!runBarCommand("omarchy-plugin-enable", {"nexus.bar", "--section", "right"}, &out)) {
        writeErr(out.isEmpty() ? QStringLiteral("Failed to enable nexus.bar on the Omarchy bar.") : out);
        return 1;
    }
    writeOut("Nexus is enabled on the Omarchy bar.");
    return 0;
}

int runBar(const QStringList &rest) {
    const QString sub = rest.isEmpty() ? "install" : rest.first();
    const QString cfgHome = qEnvironmentVariableIsEmpty("XDG_CONFIG_HOME") ? QDir::homePath() + "/.config"
                                                                           : qEnvironmentVariable("XDG_CONFIG_HOME");
    const QString linkPath = cfgHome + "/omarchy/plugins/nexus.bar";
    if (sub == "remove") {
        runBarCommand("omarchy-plugin-disable", {"nexus.bar"});
        if (QFileInfo(linkPath).isSymLink())
            QFile::remove(linkPath);
        runBarCommand("omarchy-shell", {"shell", "rescanPlugins"});
        writeOut("Removed Nexus from the Omarchy bar.");
        return 0;
    }
    if (sub != "install") {
        writeErr("Usage: nexus-desktop bar <install|remove>");
        return 1;
    }
    const QString source = findPluginSource();
    if (source.isEmpty()) {
        writeErr("Could not locate omarchy-plugin files.");
        return 1;
    }
    return installBarWidget(source, linkPath);
}

int runGovernance(const ParsedArgs &parsed, StatusService &service) {
    const std::string url = toStd(parsed.overrideUrl);
    if (parsed.command == "lend")
        return printOutcome(service.setLend(url), "Lending desktop memory to preemptible jobs");
    if (parsed.command == "reclaim")
        return printOutcome(service.setReclaim(url), "Desktop memory reclaimed; preemptible jobs on it cancelled");
    if (parsed.command == "cordon")
        return printOutcome(service.setCordon(true, url), "Node cordoned");
    if (parsed.command == "uncordon")
        return printOutcome(service.setCordon(false, url), "Node uncordoned");
    if (parsed.command == "drain")
        return printOutcome(service.drain(url), "Node drain initiated");
    const auto toggled = service.toggleLend(url);
    if (!toggled.ok()) {
        writeErr(toQ(toggled.error));
        return 1;
    }
    writeOut(toggled.value ? "Lending desktop memory to preemptible jobs"
                           : "Desktop memory reclaimed; preemptible jobs on it cancelled");
    return 0;
}

}  // namespace

bool Cli::handles(const QStringList &args) {
    if (args.isEmpty())
        return false;
    const QString &first = args.first();
    return first == "-h" || first == "--help" || first == "-v" || first == "--version" || first == "status"
           || first == "lend" || first == "reclaim" || first == "toggle-lend" || first == "cordon"
           || first == "uncordon" || first == "drain" || first == "endpoints" || first == "bar";
}

int Cli::run(const QStringList &args, StatusService &service) {
    const ParsedArgs parsed = parseArgs(args);
    if (parsed.command == "-h" || parsed.command == "--help") {
        printUsage();
        return 0;
    }
    if (parsed.command == "-v" || parsed.command == "--version") {
        writeOut(QCoreApplication::applicationName() + " " + QCoreApplication::applicationVersion());
        return 0;
    }
    if (parsed.command == "status") {
        const auto snap = service.fetchSnapshot(toStd(parsed.overrideUrl));
        const auto cfg = service.loadConfig();
        if (parsed.json) {
            QTextStream stream(stdout);
            stream << QString::fromUtf8(formatStatusJson(snap, cfg));
        } else {
            writeOut(formatStatusHuman(snap));
        }
        return snap.online ? 0 : 1;
    }
    if (parsed.command == "endpoints")
        return runEndpoints(parsed.rest, service);
    if (parsed.command == "bar")
        return runBar(parsed.rest);
    if (parsed.command == "lend" || parsed.command == "reclaim" || parsed.command == "toggle-lend"
        || parsed.command == "cordon" || parsed.command == "uncordon" || parsed.command == "drain") {
        return runGovernance(parsed, service);
    }
    printUsage();
    return 1;
}

}  // namespace nexusdesktop
