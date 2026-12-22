#include "infra/http/http_client.h"

#include <QEventLoop>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>
#include <QUrl>

#include "qtstd.h"

namespace nexusdesktop {

namespace {

constexpr qint64 kMaxResponseBytes = qint64{2} * 1024 * 1024;

struct HttpReply {
    int status = 0;
    QByteArray body;
    QString error;
};

HttpReply sendRequest(const QString &method, const QString &urlText, const QByteArray &payload, int timeoutMs) {
    QNetworkAccessManager nam;
    QNetworkRequest req{QUrl{urlText}};
    req.setTransferTimeout(timeoutMs);
    if (!payload.isEmpty())
        req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");

    QNetworkReply *reply = method == "POST" ? nam.post(req, payload) : nam.get(req);
    QEventLoop loop;
    QTimer guard;
    guard.setSingleShot(true);
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QObject::connect(&guard, &QTimer::timeout, reply, &QNetworkReply::abort);
    guard.start(timeoutMs + 500);
    loop.exec();

    HttpReply out;
    out.status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    out.body = reply->read(kMaxResponseBytes);
    if (reply->error() != QNetworkReply::NoError)
        out.error = reply->errorString();
    reply->deleteLater();
    return out;
}

bool isOkHttp(const HttpReply &reply) { return reply.status >= 200 && reply.status < 300; }

void parseQueueJson(const QByteArray &raw, ClusterSnapshot &snap) {
    const QJsonObject obj = QJsonDocument::fromJson(raw).object();
    snap.queue.machine = toStd(obj.value("machine").toString());
    snap.queue.version = toStd(obj.value("version").toString());
    snap.queue.paused = obj.value("paused").toBool();
    snap.queue.halted = toStd(obj.value("halted").toString());
    snap.queue.currentJob = toStd(obj.value("current_job").toString());
    snap.queue.currentStep = toStd(obj.value("current_step").toString());
    const QJsonObject counts = obj.value("counts").toObject();
    snap.queue.runningJobs = counts.value("running").toInt();
    if (snap.queue.runningJobs == 0 && !snap.queue.currentJob.empty())
        snap.queue.runningJobs = 1;
    snap.queue.pendingJobs = counts.value("pending").toInt() + obj.value("builds_pending").toInt();
    const QJsonObject mem = obj.value("memory").toObject();
    snap.queue.memory.mainGib = mem.value("main_gib").toDouble();
    snap.queue.memory.buildsGib = mem.value("builds_gib").toDouble();
    snap.queue.memory.keptGib = mem.value("kept_gib").toDouble();
    snap.queue.memory.usableGib = mem.value("usable_gib").toDouble();
}

void parseConsensusJson(const QJsonObject &obj, ConsensusState &out) {
    out.enabled = obj.value("enabled").toBool();
    out.term = static_cast<std::uint64_t>(obj.value("term").toInteger());
    out.leader = obj.value("leader").toBool();
    out.leaderId = toStd(obj.value("leader_id").toString());
    out.holdingVip = obj.value("holding_vip").toBool();
    out.vipCidr = toStd(obj.value("vip_cidr").toString());
}

void parseNodeStatusJson(const QByteArray &raw, ClusterSnapshot &snap) {
    const QJsonObject obj = QJsonDocument::fromJson(raw).object();
    snap.node.name = toStd(obj.value("name").toString());
    const QJsonObject sched = obj.value("schedule").toObject();
    snap.node.cordoned = sched.value("cordoned").toBool();
    snap.node.draining = sched.value("draining").toBool();
    snap.node.ephemeral = sched.value("ephemeral").toBool();
    const QJsonArray taints = sched.value("taints").toArray();
    for (const auto &tVal : taints) {
        const QJsonObject t = tVal.toObject();
        snap.node.taints.push_back(toStd(t.value("key").toString() + ":" + t.value("effect").toString()));
    }
    const QJsonObject lendObj = obj.value("lend").toObject();
    snap.node.lending = lendObj.value("mode").toString() == QLatin1String("lending");
    snap.node.lentGib = lendObj.value("borrowed_preemptible_gib").toInt();
    if (obj.value("consensus").isObject())
        parseConsensusJson(obj.value("consensus").toObject(), snap.consensus);
    const QJsonArray ports = obj.value("rdma_ports").toArray();
    for (const auto &pVal : ports) {
        const QJsonObject p = pVal.toObject();
        const QString desc = QString("%1:%2 (%3)")
                                 .arg(p.value("device").toString())
                                 .arg(p.value("port").toInt())
                                 .arg(p.value("state").toString());
        snap.node.rdmaLinks.push_back(toStd(desc));
    }
}

void parseNfsJson(const QByteArray &raw, ClusterSnapshot &snap) {
    const QJsonArray mounts = QJsonDocument::fromJson(raw).object().value("mounts").toArray();
    for (const auto &val : mounts) {
        const QJsonObject m = val.toObject();
        NfsMount item;
        item.name = toStd(m.value("name").toString());
        item.mountPoint = toStd(m.value("mount_point").toString());
        item.source = toStd(m.value("source").toString());
        item.transport = toStd(m.value("active_transport").toString());
        item.mounted = m.value("mounted").toBool();
        item.error = toStd(m.value("error").toString());
        snap.nfsMounts.push_back(std::move(item));
    }
}

void parseVmsJson(const QByteArray &raw, ClusterSnapshot &snap) {
    const QJsonArray arr = QJsonDocument::fromJson(raw).array();
    snap.vmsEnabled = true;
    for (const auto &val : arr) {
        const QJsonObject v = val.toObject();
        VmItem vm;
        vm.id = toStd(v.value("id").toString());
        vm.name = toStd(v.value("name").toString());
        vm.state = toStd(v.value("state").toString());
        vm.runtime = toStd(v.value("runtime").toString());
        vm.ip = toStd(v.value("ip").toString());
        vm.image = toStd(v.value("image").toString());
        snap.vms.push_back(std::move(vm));
    }
}

Outcome postControl(const std::string &endpointUrl, const char *path, const QByteArray &body, int timeoutMs) {
    const QString target = toQ(endpointUrl) + QLatin1String(path);
    const HttpReply reply = sendRequest("POST", target, body, timeoutMs);
    if (isOkHttp(reply))
        return Outcome::success();
    if (!reply.error.isEmpty())
        return Outcome::failure(toStd(reply.error));
    return Outcome::failure("HTTP " + std::to_string(reply.status));
}

}  // namespace

HttpClient::HttpClient(int timeoutMs) : m_timeoutMs(timeoutMs > 0 ? timeoutMs : 4000) {}

ClusterSnapshot HttpClient::fetchSnapshot(const std::string &endpointUrl) {
    ClusterSnapshot snap;
    snap.endpointUrl = endpointUrl;
    const QString base = toQ(endpointUrl);

    const HttpReply qReply = sendRequest("GET", base + "/v1/queue", {}, m_timeoutMs);
    if (isOkHttp(qReply)) {
        snap.online = true;
        parseQueueJson(qReply.body, snap);
    }

    const HttpReply nReply = sendRequest("GET", base + "/v1/node/status", {}, m_timeoutMs);
    if (isOkHttp(nReply)) {
        snap.online = true;
        parseNodeStatusJson(nReply.body, snap);
    }

    const HttpReply cReply = sendRequest("GET", base + "/v1/cluster/consensus", {}, m_timeoutMs);
    if (isOkHttp(cReply)) {
        snap.online = true;
        parseConsensusJson(QJsonDocument::fromJson(cReply.body).object(), snap.consensus);
    }

    const HttpReply nfsReply = sendRequest("GET", base + "/v1/storage/nfs", {}, m_timeoutMs);
    if (isOkHttp(nfsReply)) {
        snap.online = true;
        parseNfsJson(nfsReply.body, snap);
    }

    const HttpReply vmReply = sendRequest("GET", base + "/v1/vms", {}, m_timeoutMs);
    if (isOkHttp(vmReply)) {
        snap.online = true;
        parseVmsJson(vmReply.body, snap);
    }

    if (!snap.online) {
        snap.error = !qReply.error.isEmpty()   ? toStd(qReply.error)
                     : !nReply.error.isEmpty() ? toStd(nReply.error)
                                               : "Nexus daemon unreachable";
    }
    return snap;
}

Outcome HttpClient::setLend(const std::string &endpointUrl) {
    return postControl(endpointUrl, "/v1/node/lend", {}, m_timeoutMs);
}

Outcome HttpClient::setReclaim(const std::string &endpointUrl) {
    return postControl(endpointUrl, "/v1/node/reclaim", {}, m_timeoutMs);
}

Outcome HttpClient::setCordon(const std::string &endpointUrl, bool cordoned) {
    const QByteArray payload = cordoned ? R"({"cordoned":true})" : R"({"cordoned":false})";
    return postControl(endpointUrl, "/v1/node/cordon", payload, m_timeoutMs);
}

Outcome HttpClient::drain(const std::string &endpointUrl) {
    return postControl(endpointUrl, "/v1/node/drain", "{}", m_timeoutMs);
}

}  // namespace nexusdesktop
