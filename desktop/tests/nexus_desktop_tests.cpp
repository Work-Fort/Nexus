#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QTest>
#include <QUrl>

#include "app/status_service.h"
#include "cli/cli.h"
#include "domain/rules.h"
#include "fakes.h"
#include "infra/config/config_store.h"
#include "infra/http/http_client.h"
#include "infra/omarchy/theme.h"
#include "infra/omarchy/translator.h"
#include "statusjson.h"
#include "ui/backend.h"

namespace {

QByteArray httpResponse(const QByteArray &statusLine, const QByteArray &body) {
    return statusLine + "\r\nContent-Type: application/json\r\nContent-Length: " + QByteArray::number(body.size())
           + "\r\nConnection: close\r\n\r\n" + body;
}

}  // namespace

// NOLINTNEXTLINE(misc-use-internal-linkage): Q_OBJECT moc macro requires file-scope class.
class NexusDesktopTests : public QObject {
    Q_OBJECT

  private Q_SLOTS:
    void domainNormalizeAndClassify();
    void statusServiceEndpointsAndToggle();
    void configStoreAtomicRoundTrip();
    void httpClientAgainstStubServer();
    void statusJsonOutput();
    void themeReadsColorsToml();
    void translatorLoadsCatalog();
    void qmlWindowLoadsWithoutWarnings();
};

void NexusDesktopTests::domainNormalizeAndClassify() {
    using namespace nexusdesktop;

    const auto bare = normalizeEndpointUrl("primary-lan");
    QVERIFY(bare.ok());
    QCOMPARE(bare.value, std::string("http://primary-lan:8377"));

    const auto proxy = normalizeEndpointUrl("https://nexus.internal/");
    QVERIFY(proxy.ok());
    QCOMPARE(proxy.value, std::string("https://nexus.internal"));

    const auto bad = normalizeEndpointUrl("   ");
    QVERIFY(!bad.ok());

    ClusterSnapshot snap;
    snap.online = true;
    snap.node.name = "alpha";
    snap.queue.runningJobs = 2;
    snap.queue.memory = {32.0, 16.0, 0.0, 96.0};
    snap.nfsMounts.push_back({"datasets", "/mnt/datasets", "", "rdma", true, ""});
    const StatusSummary sum = summarizeSnapshot(snap);
    QCOMPARE(sum.level, StatusLevel::Busy);
    QCOMPARE(sum.levelKey, std::string("busy"));
    QCOMPARE(sum.memoryPercent, 50);

    snap.nfsMounts[0].mounted = false;
    QCOMPARE(summarizeSnapshot(snap).level, StatusLevel::Degraded);
}

void NexusDesktopTests::statusServiceEndpointsAndToggle() {
    using namespace nexusdesktop;

    FakeClientPort client;
    client.nextSnapshot.online = true;
    client.nextSnapshot.node.name = "node-lan";

    FakeConfigStore store;
    StatusService svc(client, store);

    QVERIFY(svc.upsertEndpoint("lan", "node-lan.local").ok());
    QCOMPARE(svc.activeUrl(), std::string("http://node-lan.local:8377"));

    const auto toggledOn = svc.toggleLend();
    QVERIFY(toggledOn.ok());
    QVERIFY(toggledOn.value);
    QVERIFY(client.nextSnapshot.node.lending);

    const auto toggledOff = svc.toggleLend();
    QVERIFY(toggledOff.ok());
    QVERIFY(!toggledOff.value);
    QVERIFY(!client.nextSnapshot.node.lending);
}

void NexusDesktopTests::configStoreAtomicRoundTrip() {
    const QTemporaryDir dir;
    QVERIFY(dir.isValid());
    nexusdesktop::ConfigStore store(dir.path() + "/cfg/config.json");

    nexusdesktop::EndpointConfig cfg;
    cfg.activeName = "vpn";
    cfg.endpoints.push_back({"local", "http://127.0.0.1:8377"});
    cfg.endpoints.push_back({"vpn", "https://cluster.example.net"});

    QVERIFY(store.save(cfg).ok());
    const auto loaded = store.load();
    QVERIFY(loaded.ok());
    QCOMPARE(loaded.value.activeName, std::string("vpn"));
    QCOMPARE(loaded.value.endpoints.size(), std::size_t{2});
    QCOMPARE(loaded.value.endpoints[1].url, std::string("https://cluster.example.net"));
}

void NexusDesktopTests::httpClientAgainstStubServer() {
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost, 0));

    QObject::connect(&server, &QTcpServer::newConnection, &server, [&server] {
        while (QTcpSocket *sock = server.nextPendingConnection()) {
            QObject::connect(sock, &QTcpSocket::readyRead, sock, [sock] {
                const QByteArray req = sock->readAll();
                const QByteArray firstLine = req.split('\n').value(0);
                if (firstLine.startsWith("GET /v1/queue ")) {
                    sock->write(httpResponse(
                        "HTTP/1.1 200 OK",
                        R"({"machine":"stub-node","current_job":"job-1","counts":{"running":1,"pending":2},"memory":{"main_gib":24,"usable_gib":96}})"));
                } else if (firstLine.startsWith("GET /v1/node/status ")) {
                    sock->write(httpResponse(
                        "HTTP/1.1 200 OK",
                        R"({"name":"stub-node","schedule":{"cordoned":false},"lend":{"mode":"lending","borrowed_preemptible_gib":16}})"));
                } else if (firstLine.startsWith("GET /v1/cluster/consensus ")) {
                    sock->write(httpResponse("HTTP/1.1 200 OK", R"({"enabled":true,"term":5,"leader":true})"));
                } else if (firstLine.startsWith("GET /v1/storage/nfs ")) {
                    sock->write(httpResponse(
                        "HTTP/1.1 200 OK",
                        R"({"mounts":[{"name":"ds","mount_point":"/mnt/ds","mounted":true,"active_transport":"rdma"}]})"));
                } else if (firstLine.startsWith("GET /v1/vms ")) {
                    sock->write(httpResponse("HTTP/1.1 404 Not Found", R"({"detail":"disabled"})"));
                } else if (firstLine.startsWith("POST /v1/node/lend ")) {
                    sock->write(httpResponse("HTTP/1.1 200 OK", R"({})"));
                } else {
                    sock->write(httpResponse("HTTP/1.1 404 Not Found", R"({})"));
                }
                sock->disconnectFromHost();
            });
            QObject::connect(sock, &QTcpSocket::disconnected, sock, &QObject::deleteLater);
        }
    });

    const std::string base = QString("http://127.0.0.1:%1").arg(server.serverPort()).toStdString();
    nexusdesktop::HttpClient client(2000);
    const auto snap = client.fetchSnapshot(base);
    QVERIFY(snap.online);
    QCOMPARE(snap.node.name, std::string("stub-node"));
    QVERIFY(snap.node.lending);
    QCOMPARE(snap.node.lentGib, 16);
    QVERIFY(snap.consensus.leader);
    QCOMPARE(snap.nfsMounts.size(), std::size_t{1});
    QCOMPARE(snap.nfsMounts[0].transport, std::string("rdma"));
    QVERIFY(!snap.vmsEnabled);
    QVERIFY(client.setLend(base).ok());
}

void NexusDesktopTests::statusJsonOutput() {
    nexusdesktop::ClusterSnapshot snap;
    snap.online = true;
    snap.endpointName = "local";
    snap.endpointUrl = nexusdesktop::kDefaultEndpointUrl;
    snap.node.name = "primary";
    snap.queue.runningJobs = 1;
    snap.queue.pendingJobs = 3;
    snap.nfsMounts.push_back({"models", "/mnt/models", "", "rdma", true, ""});

    const auto cfg = nexusdesktop::ensureDefaultEndpointConfig({});
    const QByteArray raw = nexusdesktop::formatStatusJson(snap, cfg);
    const QJsonObject obj = QJsonDocument::fromJson(raw).object();
    QVERIFY(obj.value("online").toBool());
    QCOMPARE(obj.value("summary").toObject().value("level").toString(), QString("busy"));
    QCOMPARE(obj.value("summary").toObject().value("running_jobs").toInt(), 1);
}

void NexusDesktopTests::themeReadsColorsToml() {
    const QTemporaryDir dir;
    QVERIFY(dir.isValid());
    QDir().mkpath(dir.path() + "/theme");
    QFile f(dir.path() + "/theme/colors.toml");
    QVERIFY(f.open(QIODevice::WriteOnly));
    f.write("mode = \"light\"\nbackground = \"#f6f6f4\"\nforeground = \"#1c1c1c\"\naccent = \"#225588\"\n");
    f.close();

    const Theme theme(dir.path());
    QVERIFY(!theme.dark());
    QCOMPARE(theme.background(), QString("#f6f6f4"));
    QCOMPARE(theme.accent(), QString("#225588"));
    QCOMPARE(theme.accentForeground(), QString("white"));
}

void NexusDesktopTests::translatorLoadsCatalog() {
    const QTemporaryDir dir;
    QVERIFY(dir.isValid());
    QFile langFile(dir.path() + "/language");
    QVERIFY(langFile.open(QIODevice::WriteOnly));
    langFile.write("en\n");
    langFile.close();

    const Translator translator(langFile.fileName(), ":/i18n");
    QCOMPARE(translator.language(), QString("en"));
}

void NexusDesktopTests::qmlWindowLoadsWithoutWarnings() {
    const QTemporaryDir dir;
    QVERIFY(dir.isValid());
    QDir().mkpath(dir.path() + "/theme");
    Theme theme(dir.path());
    QFile langFile(dir.path() + "/language");
    QVERIFY(langFile.open(QIODevice::WriteOnly));
    langFile.write("en\n");
    langFile.close();
    Translator translator(langFile.fileName(), ":/i18n");

    nexusdesktop::FakeClientPort client;
    client.nextSnapshot.online = true;
    client.nextSnapshot.node.name = "primary-lan";
    client.nextSnapshot.queue.runningJobs = 1;
    nexusdesktop::FakeConfigStore store;
    nexusdesktop::StatusService svc(client, store);
    nexusdesktop::Backend backend(svc, false);
    backend.applySnapshotForTest(client.nextSnapshot, nexusdesktop::ensureDefaultEndpointConfig({}));

    QQuickStyle::setStyle("Material");
    QQmlApplicationEngine engine;
    QStringList warnings;
    QObject::connect(&engine, &QQmlEngine::warnings, &engine, [&warnings](const QList<QQmlError> &errs) {
        for (const auto &e : errs)
            warnings << e.toString();
    });
    engine.rootContext()->setContextProperty("theme", &theme);
    engine.rootContext()->setContextProperty("translator", &translator);
    engine.rootContext()->setContextProperty("backend", &backend);
    engine.load(QUrl("qrc:/Main.qml"));

    QVERIFY2(!engine.rootObjects().isEmpty(), qPrintable(warnings.join("\n")));
    QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join("\n")));
}

QTEST_MAIN(NexusDesktopTests)
#include "nexus_desktop_tests.moc"
