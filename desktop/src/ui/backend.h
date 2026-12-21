#pragma once

#include <QFutureWatcher>
#include <QObject>
#include <QString>
#include <QVariantList>
#include <mutex>

#include "app/status_service.h"

namespace nexusdesktop {

class Backend : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool online READ online NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(QString levelKey READ levelKey NOTIFY changed)
    Q_PROPERTY(QString nodeName READ nodeName NOTIFY changed)
    Q_PROPERTY(QString endpointName READ endpointName NOTIFY changed)
    Q_PROPERTY(QString endpointUrl READ endpointUrl NOTIFY changed)
    Q_PROPERTY(int activeEndpointIndex READ activeEndpointIndex NOTIFY changed)
    Q_PROPERTY(QVariantList endpoints READ endpoints NOTIFY changed)
    Q_PROPERTY(bool lending READ lending NOTIFY changed)
    Q_PROPERTY(int lentGib READ lentGib NOTIFY changed)
    Q_PROPERTY(bool cordoned READ cordoned NOTIFY changed)
    Q_PROPERTY(bool draining READ draining NOTIFY changed)
    Q_PROPERTY(bool ephemeral READ ephemeral NOTIFY changed)
    Q_PROPERTY(QString consensusSummary READ consensusSummary NOTIFY changed)
    Q_PROPERTY(int runningJobs READ runningJobs NOTIFY changed)
    Q_PROPERTY(int pendingJobs READ pendingJobs NOTIFY changed)
    Q_PROPERTY(QString currentJob READ currentJob NOTIFY changed)
    Q_PROPERTY(QString version READ version NOTIFY changed)
    Q_PROPERTY(QString halted READ halted NOTIFY changed)
    Q_PROPERTY(int memoryPercent READ memoryPercent NOTIFY changed)
    Q_PROPERTY(double claimedGib READ claimedGib NOTIFY changed)
    Q_PROPERTY(double usableGib READ usableGib NOTIFY changed)
    Q_PROPERTY(QVariantList nfsMounts READ nfsMounts NOTIFY changed)
    Q_PROPERTY(QVariantList vms READ vms NOTIFY changed)
    Q_PROPERTY(bool vmsEnabled READ vmsEnabled NOTIFY changed)
    Q_PROPERTY(QString notice READ notice NOTIFY changed)

  public:
    explicit Backend(StatusService &service, bool autoRefresh = true, QObject *parent = nullptr);

    [[nodiscard]] bool busy() const { return m_busy; }
    [[nodiscard]] bool online() const { return m_snapshot.online; }
    [[nodiscard]] QString error() const;
    [[nodiscard]] const QString &levelKey() const { return m_levelKey; }
    [[nodiscard]] const QString &nodeName() const { return m_nodeName; }
    [[nodiscard]] QString endpointName() const;
    [[nodiscard]] QString endpointUrl() const;
    [[nodiscard]] int activeEndpointIndex() const { return m_activeEndpointIndex; }
    [[nodiscard]] QVariantList endpoints() const { return m_endpoints; }
    [[nodiscard]] bool lending() const { return m_snapshot.node.lending; }
    [[nodiscard]] int lentGib() const { return m_snapshot.node.lentGib; }
    [[nodiscard]] bool cordoned() const { return m_snapshot.node.cordoned; }
    [[nodiscard]] bool draining() const { return m_snapshot.node.draining; }
    [[nodiscard]] bool ephemeral() const { return m_snapshot.node.ephemeral; }
    [[nodiscard]] const QString &consensusSummary() const { return m_consensusSummary; }
    [[nodiscard]] int runningJobs() const { return m_snapshot.queue.runningJobs; }
    [[nodiscard]] int pendingJobs() const { return m_snapshot.queue.pendingJobs; }
    [[nodiscard]] QString currentJob() const;
    [[nodiscard]] QString version() const;
    [[nodiscard]] QString halted() const;
    [[nodiscard]] int memoryPercent() const { return m_memoryPercent; }
    [[nodiscard]] double claimedGib() const { return m_claimedGib; }
    [[nodiscard]] double usableGib() const { return m_usableGib; }
    [[nodiscard]] QVariantList nfsMounts() const { return m_nfsMounts; }
    [[nodiscard]] QVariantList vms() const { return m_vms; }
    [[nodiscard]] bool vmsEnabled() const { return m_snapshot.vmsEnabled; }
    [[nodiscard]] const QString &notice() const { return m_notice; }

    Q_INVOKABLE void refresh();
    Q_INVOKABLE void toggleLend();
    Q_INVOKABLE void toggleCordon();
    Q_INVOKABLE void drain();
    Q_INVOKABLE void selectEndpoint(const QString &name);
    Q_INVOKABLE void addEndpoint(const QString &name, const QString &url);
    Q_INVOKABLE void removeEndpoint(const QString &name);
    Q_INVOKABLE void openWebUi() const;

    void applySnapshotForTest(const ClusterSnapshot &snapshot, const EndpointConfig &config);

  Q_SIGNALS:
    void changed();

  private:
    struct WorkerResult {
        ClusterSnapshot snapshot;
        EndpointConfig config;
        QString notice;
        bool hasResult = false;
    };

    void runWorker(std::function<WorkerResult()> task);
    void applyResult(const WorkerResult &result);
    void syncConfigFields(const EndpointConfig &config);

    StatusService &m_service;
    std::mutex m_mutex;
    ClusterSnapshot m_snapshot;
    EndpointConfig m_config;
    QString m_levelKey = "offline";
    QString m_nodeName = "local";
    QString m_consensusSummary;
    int m_memoryPercent = -1;
    double m_claimedGib = 0.0;
    double m_usableGib = 0.0;
    QVariantList m_endpoints;
    int m_activeEndpointIndex = 0;
    QVariantList m_nfsMounts;
    QVariantList m_vms;
    QString m_notice;
    bool m_busy = false;
    QFutureWatcher<WorkerResult> m_watcher;
};

}  // namespace nexusdesktop
