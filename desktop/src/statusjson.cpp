#include "statusjson.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStringList>

#include "domain/rules.h"
#include "qtstd.h"

namespace nexusdesktop {

namespace {

QJsonArray toJsonStringArray(const std::vector<std::string> &items) {
    QJsonArray arr;
    for (const auto &item : items)
        arr.append(toQ(item));
    return arr;
}

QJsonArray mountsToJson(const std::vector<NfsMount> &mounts) {
    QJsonArray arr;
    for (const auto &m : mounts) {
        QJsonObject obj;
        obj.insert("name", toQ(m.name));
        obj.insert("mount_point", toQ(m.mountPoint));
        obj.insert("source", toQ(m.source));
        obj.insert("transport", toQ(m.transport));
        obj.insert("mounted", m.mounted);
        obj.insert("error", toQ(m.error));
        arr.append(obj);
    }
    return arr;
}

QJsonArray vmsToJson(const std::vector<VmItem> &vms) {
    QJsonArray arr;
    for (const auto &vm : vms) {
        QJsonObject obj;
        obj.insert("id", toQ(vm.id));
        obj.insert("name", toQ(vm.name));
        obj.insert("state", toQ(vm.state));
        obj.insert("runtime", toQ(vm.runtime));
        obj.insert("ip", toQ(vm.ip));
        obj.insert("image", toQ(vm.image));
        arr.append(obj);
    }
    return arr;
}

QJsonArray endpointsToJson(const EndpointConfig &config) {
    QJsonArray arr;
    for (const auto &ep : config.endpoints) {
        QJsonObject obj;
        obj.insert("name", toQ(ep.name));
        obj.insert("url", toQ(ep.url));
        arr.append(obj);
    }
    return arr;
}

QJsonObject summaryToJson(const StatusSummary &sum) {
    QJsonObject obj;
    obj.insert("level", toQ(sum.levelKey));
    obj.insert("node_name", toQ(sum.nodeName));
    obj.insert("headline", toQ(sum.headline));
    obj.insert("running_jobs", sum.runningJobs);
    obj.insert("pending_jobs", sum.pendingJobs);
    obj.insert("running_vms", sum.runningVms);
    obj.insert("total_vms", sum.totalVms);
    obj.insert("memory_percent", sum.memoryPercent);
    obj.insert("claimed_gib", sum.claimedGib);
    obj.insert("usable_gib", sum.usableGib);
    obj.insert("nfs_healthy", sum.nfsHealthy);
    return obj;
}

QJsonObject queueToJson(const QueueSnapshot &queue) {
    QJsonObject obj;
    obj.insert("machine", toQ(queue.machine));
    obj.insert("version", toQ(queue.version));
    obj.insert("paused", queue.paused);
    obj.insert("halted", toQ(queue.halted));
    obj.insert("current_job", toQ(queue.currentJob));
    obj.insert("current_step", toQ(queue.currentStep));
    return obj;
}

QJsonObject nodeToJson(const NodeGovernance &node) {
    QJsonObject obj;
    obj.insert("name", toQ(node.name));
    obj.insert("lending", node.lending);
    obj.insert("lent_gib", node.lentGib);
    obj.insert("cordoned", node.cordoned);
    obj.insert("draining", node.draining);
    obj.insert("ephemeral", node.ephemeral);
    obj.insert("taints", toJsonStringArray(node.taints));
    obj.insert("rdma_links", toJsonStringArray(node.rdmaLinks));
    return obj;
}

QJsonObject consensusToJson(const ConsensusState &cons) {
    QJsonObject obj;
    obj.insert("enabled", cons.enabled);
    obj.insert("term", static_cast<qint64>(cons.term));
    obj.insert("leader", cons.leader);
    obj.insert("leader_id", toQ(cons.leaderId));
    obj.insert("holding_vip", cons.holdingVip);
    obj.insert("vip_cidr", toQ(cons.vipCidr));
    return obj;
}

}  // namespace

QByteArray formatStatusJson(const ClusterSnapshot &snapshot, const EndpointConfig &config) {
    const StatusSummary sum = summarizeSnapshot(snapshot);
    QJsonObject root;
    root.insert("endpoint_name", toQ(snapshot.endpointName));
    root.insert("endpoint_url", toQ(snapshot.endpointUrl));
    root.insert("online", snapshot.online);
    root.insert("error", toQ(snapshot.error));
    root.insert("summary", summaryToJson(sum));
    root.insert("queue", queueToJson(snapshot.queue));
    root.insert("node", nodeToJson(snapshot.node));
    root.insert("consensus", consensusToJson(snapshot.consensus));
    root.insert("nfs_mounts", mountsToJson(snapshot.nfsMounts));
    root.insert("vms_enabled", snapshot.vmsEnabled);
    root.insert("vms", vmsToJson(snapshot.vms));
    root.insert("active_endpoint", toQ(config.activeName));
    root.insert("endpoints", endpointsToJson(config));
    return QJsonDocument(root).toJson(QJsonDocument::Compact) + '\n';
}

QString formatStatusHuman(const ClusterSnapshot &snapshot) {
    const StatusSummary sum = summarizeSnapshot(snapshot);
    if (!snapshot.online) {
        return QString("Nexus (%1): offline (%2)").arg(toQ(snapshot.endpointUrl), toQ(snapshot.error));
    }

    QStringList lines;
    lines << QString("Node: %1 (%2) [%3]").arg(toQ(sum.nodeName), toQ(snapshot.endpointUrl), toQ(sum.levelKey));
    if (snapshot.consensus.enabled) {
        QString cons = QString("Consensus: %1 · term %2")
                           .arg(snapshot.consensus.leader ? "leader" : "follower")
                           .arg(snapshot.consensus.term);
        if (snapshot.consensus.holdingVip && !snapshot.consensus.vipCidr.empty()) {
            cons += QString(" · VIP %1").arg(toQ(snapshot.consensus.vipCidr));
        }
        lines << cons;
    }
    lines << QString("Desktop memory: %1 · %2")
                 .arg(snapshot.node.lending ? QString("lending %1 GiB").arg(snapshot.node.lentGib)
                                            : QString("reserved"),
                      snapshot.node.cordoned ? (snapshot.node.draining ? "cordoned/draining" : "cordoned")
                                             : "schedulable");
    lines << QString("Workloads: %1 running, %2 pending").arg(sum.runningJobs).arg(sum.pendingJobs);
    if (sum.usableGib > 0.0) {
        lines << QString("Memory claimed: %1 / %2 GiB").arg(sum.claimedGib, 0, 'f', 1).arg(sum.usableGib, 0, 'f', 1);
    }
    if (snapshot.vmsEnabled) {
        lines << QString("MicroVMs: %1 running / %2 total").arg(sum.runningVms).arg(sum.totalVms);
    }
    return lines.join('\n');
}

}  // namespace nexusdesktop
