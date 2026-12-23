package steprun

import (
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// CloudBackend is what a provider adapter gives a pool: its runtime and staging store.
type CloudBackend struct {
	Runtime rootdomain.WorkloadRuntime
	Store   rootdomain.StagingStore
}

// CloudBackendFactory builds the backend of a pool, or reports false when the pool's
// provider has no working runtime on this node (the pool then stays unbrokered).
type CloudBackendFactory func(name string, pool *domain.CloudPool) (CloudBackend, bool)

// NewRemoteRunner is the remote runner of a configured cloud pool over its backend.
func NewRemoteRunner(name string, pool *domain.CloudPool, b CloudBackend, clusterID string) *RemoteRunner {
	return &RemoteRunner{
		Pool:          name,
		Provider:      pool.Provider,
		Runtime:       b.Runtime,
		Store:         b.Store,
		Prefix:        pool.Staging.Prefix,
		ClusterID:     clusterID,
		StagerImage:   pool.StagerImage,
		Poll:          time.Duration(pool.PollSeconds) * time.Second,
		AdoptWait:     time.Duration(pool.AdoptWaitSeconds) * time.Second,
		MaxConcurrent: pool.MaxConcurrent,
		MaxQueue:      time.Duration(pool.MaxQueueMinutes) * time.Minute,
	}
}

// RemoteRunners builds the remote runner of every pool whose provider has a working
// runtime here (factory reports true). Pools without one are left out, so their jobs
// keep waiting as cloud_pool_not_brokered.
func RemoteRunners(pools domain.CloudPools, factory CloudBackendFactory, clusterID string) map[string]*RemoteRunner {
	out := map[string]*RemoteRunner{}
	if factory == nil {
		return out
	}
	for _, name := range pools.Names() {
		p := pools[name]
		if p == nil {
			continue
		}
		b, ok := factory(name, p)
		if !ok || b.Runtime == nil || b.Store == nil {
			continue
		}
		out[name] = NewRemoteRunner(name, p, b, clusterID)
	}
	return out
}
