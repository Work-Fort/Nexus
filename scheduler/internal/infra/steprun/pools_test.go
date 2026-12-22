package steprun

import (
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/cloud/cloudfake"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestRemoteRunnersOnlyForWorkingPools(t *testing.T) {
	pools := domain.CloudPools{
		"ok":   {MaxConcurrent: 3, MaxQueueMinutes: 7, PollSeconds: 2, StagerImage: "stager@sha256:x", Staging: domain.CloudPoolStaging{Prefix: "p"}},
		"none": {MaxConcurrent: 1},
	}
	factory := func(name string, _ *domain.CloudPool) (CloudBackend, bool) {
		if name != "ok" {
			return CloudBackend{}, false
		}
		return CloudBackend{Runtime: cloudfake.NewRuntime(name), Store: cloudfake.NewStore()}, true
	}
	got := RemoteRunners(pools, factory, "cluster-1")
	if len(got) != 1 || got["ok"] == nil {
		t.Fatalf("runners = %v", got)
	}
	r := got["ok"]
	if r.MaxConcurrent != 3 || r.MaxQueue != 7*time.Minute || r.Poll != 2*time.Second || r.Prefix != "p" || r.ClusterID != "cluster-1" {
		t.Fatalf("runner = %+v", r)
	}
	if len(RemoteRunners(pools, nil, "c")) != 0 {
		t.Fatal("a nil factory brokers nothing")
	}
}
