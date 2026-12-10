#include "ui/backend.h"

#include <QDesktopServices>
#include <QUrl>
#include <QVariantMap>
#include <QtConcurrent/QtConcurrentRun>
#include <utility>

#include "domain/rules.h"
#include "qtstd.h"

namespace nexusdesktop {

namespace {

QVariantList buildEndpointList(const EndpointConfig &config) {
    QVariantList list;
    for (const auto &ep : config.endpoints) {
        QVariantMap row;
        row.insert("name", toQ(ep.name));
        row.insert("url", toQ(ep.url));
        row.insert("active", ep.name == config.activeName);
        list.append(row);
    }
    return list;
}

QVariantList buildMountList(const std::vector<NfsMount> &mounts) {
    QVariantList list;
    for (const auto &m : mounts) {
        QVariantMap row;
        row.insert("name", toQ(m.name));
        row.insert("mountPoint", toQ(m.mountPoint));
        row.insert("transport", toQ(m.transport.empty() ? std::string{"unmounted"} : m.transport));
        row.insert("mounted", m.mounted);
        row.insert("error", toQ(m.error));
        list.append(row);
    }
    return list;
}

QVariantList buildVmList(const std::vector<VmItem> &vms) {
    QVariantList list;
    for (const auto &vm : vms) {
        QVariantMap row;
        row.insert("name", toQ(vm.name));
        row.insert("state", toQ(vm.state));
        row.insert("runtime", toQ(vm.runtime));
        row.insert("ip", toQ(vm.ip));
        list.append(row);
    }
    return list;
}

QString formatConsensusLine(const ClusterSnapshot &snapshot) {
    if (!snapshot.online)
        return Backend::tr("Daemon unreachable");
    if (!snapshot.consensus.enabled)
        return Backend::tr("Single-node (Raft off)");
    const QString role = snapshot.consensus.leader ? Backend::tr("Raft leader") : Backend::tr("Raft follower");
    QString out = QString("%1 · term %2").arg(role).arg(snapshot.consensus.term);
    if (snapshot.consensus.holdingVip && !snapshot.consensus.vipCidr.empty()) {
        out += QString(" · VIP %1").arg(toQ(snapshot.consensus.vipCidr));
    }
    return out;
}

}  // namespace

Backend::Backend(StatusService &service, bool autoRefresh, QObject *parent) : QObject(parent), m_service(service) {
    syncConfigFields(m_service.loadConfig());
    connect(&m_watcher, &QFutureWatcher<WorkerResult>::finished, this, [this] {
        m_busy = false;
        applyResult(m_watcher.result());
    });
    if (autoRefresh)
        refresh();
}

QString Backend::error() const { return toQ(m_snapshot.error); }
QString Backend::endpointName() const { return toQ(m_snapshot.endpointName); }
QString Backend::endpointUrl() const { return toQ(m_snapshot.endpointUrl); }
QString Backend::awayReason() const { return toQ(m_snapshot.node.awayReason); }
QString Backend::currentJob() const { return toQ(m_snapshot.queue.currentJob); }
QString Backend::version() const { return toQ(m_snapshot.queue.version); }
QString Backend::halted() const { return toQ(m_snapshot.queue.halted); }

void Backend::refresh() {
    runWorker([this] {
        const std::scoped_lock lock(m_mutex);
        return WorkerResult{m_service.fetchSnapshot(), m_service.loadConfig(), {}, true};
    });
}

void Backend::toggleAway() {
    runWorker([this] {
        const std::scoped_lock lock(m_mutex);
        const auto res = m_service.toggleAway();
        WorkerResult out{m_service.fetchSnapshot(), m_service.loadConfig(), {}, true};
        out.notice =
            res.ok() ? (res.value ? tr("Away mode enabled.") : tr("Workstation mode restored.")) : toQ(res.error);
        return out;
    });
}

void Backend::toggleCordon() {
    runWorker([this] {
        const std::scoped_lock lock(m_mutex);
        const bool next = !m_snapshot.node.cordoned;
        const auto res = m_service.setCordon(next);
        WorkerResult out{m_service.fetchSnapshot(), m_service.loadConfig(), {}, true};
        out.notice = res.ok() ? (next ? tr("Node cordoned.") : tr("Node uncordoned.")) : toQ(res.error);
        return out;
    });
}

void Backend::drain() {
    runWorker([this] {
        const std::scoped_lock lock(m_mutex);
        const auto res = m_service.drain();
        WorkerResult out{m_service.fetchSnapshot(), m_service.loadConfig(), {}, true};
        out.notice = res.ok() ? tr("Node drain initiated.") : toQ(res.error);
        return out;
    });
}

void Backend::selectEndpoint(const QString &name) {
    runWorker([this, name] {
        const std::scoped_lock lock(m_mutex);
        const auto res = m_service.selectEndpoint(toStd(name));
        if (!res.ok())
            return WorkerResult{{}, m_service.loadConfig(), toQ(res.error), false};
        return WorkerResult{m_service.fetchSnapshot(), m_service.loadConfig(), tr("Switched endpoint."), true};
    });
}

void Backend::addEndpoint(const QString &name, const QString &url) {
    runWorker([this, name, url] {
        const std::scoped_lock lock(m_mutex);
        const auto res = m_service.upsertEndpoint(toStd(name), toStd(url));
        if (!res.ok())
            return WorkerResult{{}, m_service.loadConfig(), toQ(res.error), false};
        return WorkerResult{m_service.fetchSnapshot(), m_service.loadConfig(), tr("Endpoint saved."), true};
    });
}

void Backend::removeEndpoint(const QString &name) {
    runWorker([this, name] {
        const std::scoped_lock lock(m_mutex);
        const auto res = m_service.removeEndpoint(toStd(name));
        if (!res.ok())
            return WorkerResult{{}, m_service.loadConfig(), toQ(res.error), false};
        return WorkerResult{m_service.fetchSnapshot(), m_service.loadConfig(), tr("Endpoint removed."), true};
    });
}

void Backend::openWebUi() const {
    const QString target =
        toQ(m_snapshot.endpointUrl.empty() ? std::string{kDefaultEndpointUrl} : m_snapshot.endpointUrl) + "/ui/";
    QDesktopServices::openUrl(QUrl{target});
}

void Backend::applySnapshotForTest(const ClusterSnapshot &snapshot, const EndpointConfig &config) {
    applyResult(WorkerResult{snapshot, config, {}, true});
}

void Backend::runWorker(std::function<WorkerResult()> task) {
    if (m_busy)
        return;
    m_busy = true;
    Q_EMIT changed();
    m_watcher.setFuture(QtConcurrent::run(std::move(task)));
}

void Backend::syncConfigFields(const EndpointConfig &config) {
    m_config = config;
    m_endpoints = buildEndpointList(config);
    m_activeEndpointIndex = 0;
    for (std::size_t i = 0; i < config.endpoints.size(); ++i) {
        if (config.endpoints[i].name == config.activeName) {
            m_activeEndpointIndex = static_cast<int>(i);
            break;
        }
    }
    m_snapshot.endpointName = config.activeName;
    m_snapshot.endpointUrl = resolveActiveEndpointUrl(config, {});
}

void Backend::applyResult(const WorkerResult &result) {
    syncConfigFields(result.config);
    if (result.hasResult) {
        m_snapshot = result.snapshot;
        const StatusSummary sum = summarizeSnapshot(m_snapshot);
        m_levelKey = toQ(sum.levelKey);
        m_nodeName = toQ(sum.nodeName);
        m_consensusSummary = formatConsensusLine(m_snapshot);
        m_memoryPercent = sum.memoryPercent;
        m_claimedGib = sum.claimedGib;
        m_usableGib = sum.usableGib;
        m_nfsMounts = buildMountList(m_snapshot.nfsMounts);
        m_vms = buildVmList(m_snapshot.vms);
    }
    m_notice = result.notice;
    Q_EMIT changed();
}

}  // namespace nexusdesktop
