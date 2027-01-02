// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"io"
	"net/http"
	"os"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// ClusterCoordinator is this node's membership in the consensus group. A nil coordinator
// means consensus is off.
type ClusterCoordinator interface {
	// StateReader reads the replicated state; nil without a replicated state machine.
	StateReader() rootdomain.ClusterStateReader
	Status() (term uint64, leader bool, leaderID string, commitIndex uint64)
	AwaitCaughtUp(ctx context.Context, max time.Duration) bool
	Propose(ctx context.Context, cmd rootdomain.CoordinationCommand) (uint64, error)
	ProposeChecked(ctx context.Context, cmd rootdomain.CoordinationCommand) error
	SyncableOp(op rootdomain.CoordinationOp) bool
	ValidateSyncCommand(cmd rootdomain.CoordinationCommand) error
	AddVoter(ctx context.Context, peer rootdomain.PeerConfig) error
	AddLearner(ctx context.Context, peer rootdomain.PeerConfig) error
	RemoveNode(ctx context.Context, id string) error
	Peers() []rootdomain.PeerConfig
	Directory() []rootdomain.ClusterNodeRecord
	RemovedNodes() map[string]bool
	// ProposeOrForward applies cmd on the leader: directly when this node leads, else by
	// forwarding it to the leader's sync endpoint with client.
	ProposeOrForward(ctx context.Context, client *http.Client, cmd rootdomain.CoordinationCommand) error
	// NodeSchedule reads a node's replicated cordon flag and taints.
	NodeSchedule(nodeID string) (cordoned bool, taints []string, found bool)
	// SetNodeScheduleObserver registers fn for replicated cordon/taint changes and snapshot restores.
	SetNodeScheduleObserver(fn func(nodeID string, cordoned bool, taints []string))
}

// ObservationStore is the convergent store of observations the nodes gossip.
type ObservationStore interface {
	Set(key string, value any, timestamp int64, nodeID string) error
	Snapshot() rootdomain.GossipSnapshot
	Merge(remote rootdomain.GossipSnapshot)
}

// VIPStatus reports the cluster's virtual IP on this node.
type VIPStatus interface {
	Holding() bool
	VirtualCIDR() string
}

// LendControl lends the interactive workstation's memory and takes it back.
type LendControl interface {
	LendMemory(ctx context.Context) (rootdomain.LendStatus, error)
	ReclaimMemory(ctx context.Context) (rootdomain.LendStatus, error)
}

// OCIArtifacts publishes and fetches artifacts in an OCI registry.
type OCIArtifacts interface {
	Push(ctx context.Context, repo, tag string, files []rootdomain.ArtifactFile) (string, error)
	Pull(ctx context.Context, repo, ref string) ([]rootdomain.ArtifactFile, error)
}

// NFSMounts reconciles the shared NFS mounts.
type NFSMounts interface {
	Status(ctx context.Context, specs []rootdomain.NFSMountSpec) ([]rootdomain.NFSMountStatus, error)
	EnsureMounted(ctx context.Context, spec rootdomain.NFSMountSpec) (rootdomain.NFSMountStatus, error)
	Unmount(ctx context.Context, mountPoint string, lazy bool) error
	UnmountAll(ctx context.Context, specs []rootdomain.NFSMountSpec, lazy bool) error
}

// PeerEndpoints reaches peers over their primary and fallback links.
type PeerEndpoints interface {
	Known(peer string) bool
	Peers() []string
	ForceFallback(on bool)
	ForcedFallback() bool
	Do(ctx context.Context, client *http.Client, peer, method, path string, body []byte, contentType string) (*http.Response, string, error)
}

// LinkControl reports and overrides the routing mode of the primary cluster link.
type LinkControl interface {
	Status() rootdomain.LinkStatus
	SetManualMode(mode string) (rootdomain.LinkStatus, error)
}

// BundleInfo describes a staged bundle. Path is its directory on the host, empty when the
// store keeps it in the database.
type BundleInfo struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	Files     []string  `json:"files"`
	SizeBytes int64     `json:"size_bytes"`
	SHA256    string    `json:"sha256"`
	UpdatedAt time.Time `json:"updated_at"`
}

// BundleStore stages remote tool scripts and input bundles.
type BundleStore interface {
	// Root is the directory the bundles are in; empty when they are in the database.
	Root() string
	List() ([]BundleInfo, error)
	Get(name string) (*BundleInfo, error)
	PutFile(name, relPath string, mode os.FileMode, r io.Reader) (*BundleInfo, error)
	PutArchive(name string, r io.Reader) (*BundleInfo, error)
	ExportArchive(name string, w io.Writer) error
	Delete(name string) error
}
