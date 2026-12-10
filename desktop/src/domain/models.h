#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace nexusdesktop {

inline constexpr const char *kDefaultEndpointUrl = "http://127.0.0.1:8377";

struct EndpointProfile {
    std::string name;
    std::string url;
};

struct EndpointConfig {
    std::string activeName;
    std::vector<EndpointProfile> endpoints;
};

struct MemoryClaims {
    double mainGib = 0.0;
    double buildsGib = 0.0;
    double keptGib = 0.0;
    double usableGib = 0.0;
};

struct QueueSnapshot {
    std::string machine;
    std::string version;
    bool paused = false;
    std::string halted;
    std::string currentJob;
    std::string currentStep;
    int runningJobs = 0;
    int pendingJobs = 0;
    MemoryClaims memory;
};

struct NodeGovernance {
    std::string name;
    bool away = false;
    std::string awayReason;
    bool cordoned = false;
    bool draining = false;
    bool ephemeral = false;
    std::vector<std::string> taints;
    std::vector<std::string> rdmaLinks;
};

struct ConsensusState {
    bool enabled = false;
    std::uint64_t term = 0;
    bool leader = false;
    std::string leaderId;
    bool holdingVip = false;
    std::string vipCidr;
};

struct NfsMount {
    std::string name;
    std::string mountPoint;
    std::string source;
    std::string transport;
    bool mounted = false;
    std::string error;
};

struct VmItem {
    std::string id;
    std::string name;
    std::string state;
    std::string runtime;
    std::string ip;
    std::string image;
};

struct ClusterSnapshot {
    std::string endpointName;
    std::string endpointUrl;
    bool online = false;
    std::string error;
    QueueSnapshot queue;
    NodeGovernance node;
    ConsensusState consensus;
    std::vector<NfsMount> nfsMounts;
    bool vmsEnabled = false;
    std::vector<VmItem> vms;
};

enum class StatusLevel : std::uint8_t {
    Offline,
    Degraded,
    Cordoned,
    Away,
    Busy,
    Idle,
};

struct StatusSummary {
    StatusLevel level = StatusLevel::Offline;
    std::string levelKey;
    std::string nodeName;
    std::string headline;
    int runningJobs = 0;
    int pendingJobs = 0;
    int runningVms = 0;
    int totalVms = 0;
    int memoryPercent = -1;
    double claimedGib = 0.0;
    double usableGib = 0.0;
    bool nfsHealthy = true;
};

}  // namespace nexusdesktop
