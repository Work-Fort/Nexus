// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/nftables"
)

// fakeBrokerHost swaps the host lookups: which cgroups exist and starting the
// engine slice.
func fakeBrokerHost(t *testing.T, existing ...string) {
	t.Helper()
	oldExists, oldEnsure := cgroupExists, ensureEngineSlice
	t.Cleanup(func() { cgroupExists, ensureEngineSlice = oldExists, oldEnsure })
	cgroupExists = func(rel string) bool { return slices.Contains(existing, rel) }
	ensureEngineSlice = func(context.Context, int) error { return nil }
}

type recordedSpec struct {
	MetadataBlock        []string `json:"metadata_block"`
	MetadataBlockCgroups []struct {
		Path string `json:"path"`
	} `json:"metadata_block_cgroups"`
}

func recordingEnforcer(applied *[]recordedSpec) func(string) *nftables.HelperEnforcer {
	return func(bin string) *nftables.HelperEnforcer {
		return nftables.NewHelperEnforcer(bin,
			nftables.WithApply(func(_ context.Context, payload []byte) error {
				var s recordedSpec
				if err := json.Unmarshal(payload, &s); err != nil {
					return err
				}
				*applied = append(*applied, s)
				return nil
			}),
			nftables.WithCgroupLookups(func(string) (uint64, error) { return 42, nil }, func() (string, error) { return "system.slice/nexus.service", nil }))
	}
}

func found(string) (string, error) { return "/usr/bin/nexus-nft", nil }

// The block is installed when the helper is created, so it is in the table
// before RestoreVMs reconciles networks, and the reconcile's apply keeps it.
func TestPrepareFirewallInstallsBlockBeforeRestore(t *testing.T) {
	engine := domain.UserEngineCgroup(1000)
	fakeBrokerHost(t, engine)
	var applied []recordedSpec
	he, err := prepareFirewall(context.Background(), "nexus-nft", true, 1000, found, recordingEnforcer(&applied))
	if err != nil {
		t.Fatal(err)
	}
	if he == nil || len(applied) == 0 {
		t.Fatalf("block not applied when the helper was created: %+v", applied)
	}
	last := applied[len(applied)-1]
	if len(last.MetadataBlock) == 0 || len(last.MetadataBlockCgroups) != 1 || last.MetadataBlockCgroups[0].Path != engine {
		t.Fatalf("installed spec: %+v", last)
	}
	// what RestoreVMs' network reconcile does next
	if err := he.SyncNetworks(context.Background(), nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	after := applied[len(applied)-1]
	if !slices.Equal(after.MetadataBlock, last.MetadataBlock) || len(after.MetadataBlockCgroups) != 1 {
		t.Fatalf("network reconcile wiped the block: %+v", after)
	}
}

func TestPrepareFirewallBrokerRefusals(t *testing.T) {
	fakeBrokerHost(t) // no workload cgroup exists
	var applied []recordedSpec
	if _, err := prepareFirewall(context.Background(), "nexus-nft", true, 1000, found, recordingEnforcer(&applied)); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("no workload cgroup: %v", err)
	}
	if _, err := prepareFirewall(context.Background(), "", true, 1000, found, recordingEnforcer(&applied)); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("no helper: %v", err)
	}
	missing := func(string) (string, error) { return "", errors.New("not found") }
	if _, err := prepareFirewall(context.Background(), "nexus-nft", true, 1000, missing, recordingEnforcer(&applied)); err == nil {
		t.Fatal("helper not found: started anyway")
	}
	// only the system nexus.slice: engines would run unmatched
	fakeBrokerHost(t, "nexus.slice")
	if _, err := prepareFirewall(context.Background(), "nexus-nft", true, 1000, found, recordingEnforcer(&applied)); !errors.Is(err, domain.ErrWorkloadOutsideMatchedCgroup) {
		t.Fatalf("engine slice unmatched: %v", err)
	}
	// not a broker: no block, no refusal
	applied = nil
	he, err := prepareFirewall(context.Background(), "nexus-nft", false, 1000, found, recordingEnforcer(&applied))
	if err != nil || he == nil || len(applied) != 0 {
		t.Fatalf("non-broker: he=%v err=%v applied=%v", he, err, applied)
	}
}
