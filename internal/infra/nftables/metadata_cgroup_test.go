// SPDX-License-Identifier: Apache-2.0

package nftables

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func fakeStat(ids map[string]uint64) func(string) (uint64, error) {
	return func(rel string) (uint64, error) {
		if id, ok := ids[rel]; ok {
			return id, nil
		}
		return 0, errors.New("no such cgroup")
	}
}

func TestResolveCgroupLevelAndID(t *testing.T) {
	stat := fakeStat(map[string]uint64{"nexus.slice": 11, "nexus.slice/nexus-tools.slice": 22})
	m, err := ResolveCgroup("/nexus.slice", stat)
	if err != nil || m != (CgroupMatch{Path: "nexus.slice", Level: 1, ID: 11}) {
		t.Fatalf("got %+v, %v", m, err)
	}
	m, err = ResolveCgroup("nexus-tools.slice", stat)
	if err != nil || m != (CgroupMatch{Path: "nexus.slice/nexus-tools.slice", Level: 2, ID: 22}) {
		t.Fatalf("got %+v, %v", m, err)
	}
	if _, err := ResolveCgroup("missing.slice", stat); err == nil {
		t.Fatal("want error for missing cgroup")
	}
}

func TestBuildPlanMetadataCgroupOutputRules(t *testing.T) {
	plan, err := BuildPlan(PolicySpec{
		MetadataBlock: domain.DefaultMetadataAddresses,
		MetadataBlockCgroups: []CgroupMatch{
			{Path: "nexus.slice/nexus-tools.slice", Level: 2, ID: 22},
			{Path: "nexus.slice", Level: 1, ID: 11},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.OutputRules) != 4 {
		t.Fatalf("output rules = %d, want 4: %+v", len(plan.OutputRules), plan.OutputRules)
	}
	want := []struct {
		comment string
		dst     string
		level   uint32
		id      uint64
	}{
		{"metadata-block:169.254.169.254@nexus.slice#11", "169.254.169.254/32", 1, 11},
		{"metadata-block:fd00:ec2::254@nexus.slice#11", "fd00:ec2::254/128", 1, 11},
		{"metadata-block:169.254.169.254@nexus.slice/nexus-tools.slice#22", "169.254.169.254/32", 2, 22},
		{"metadata-block:fd00:ec2::254@nexus.slice/nexus-tools.slice#22", "fd00:ec2::254/128", 2, 22},
	}
	for i, w := range want {
		r := plan.OutputRules[i]
		if r.Chain != "output" || r.Comment != w.comment || r.DstCIDR != w.dst || r.CgroupLevel != w.level || r.CgroupID != w.id || r.Verdict != VerdictDrop {
			t.Fatalf("rule %d = %+v, want %+v", i, r, w)
		}
	}
	// Output rules do not count as forward metadata addresses.
	if got := plan.MetadataBlockAddresses(); len(got) != 2 {
		t.Fatalf("MetadataBlockAddresses = %v", got)
	}
}

func TestBuildPlanNoCgroupsNoOutputRules(t *testing.T) {
	plan, err := BuildPlan(PolicySpec{MetadataBlock: domain.DefaultMetadataAddresses})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.OutputRules) != 0 {
		t.Fatalf("output rules = %+v, want none", plan.OutputRules)
	}
	plan, err = BuildPlan(PolicySpec{MetadataBlockCgroups: []CgroupMatch{{Path: "nexus.slice", Level: 1, ID: 11}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.OutputRules) != 0 {
		t.Fatalf("cgroups without addresses emitted %+v", plan.OutputRules)
	}
}

func TestBuildPlanRejectsBadCgroupMatch(t *testing.T) {
	for _, m := range []CgroupMatch{
		{Path: "nexus.slice", Level: 1, ID: 0},
		{Path: "nexus.slice", Level: 2, ID: 5},
		{Path: "..", Level: 1, ID: 5},
	} {
		if _, err := BuildPlan(PolicySpec{MetadataBlock: domain.DefaultMetadataAddresses, MetadataBlockCgroups: []CgroupMatch{m}}); err == nil {
			t.Fatalf("want error for %+v", m)
		}
	}
}

func TestPolicySpecCgroupsRoundTrip(t *testing.T) {
	in := PolicySpec{MetadataBlock: []string{"169.254.169.254"}, MetadataBlockCgroups: []CgroupMatch{{Path: "nexus.slice", Level: 1, ID: 1 << 40}}}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out PolicySpec
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.MetadataBlockCgroups) != 1 || out.MetadataBlockCgroups[0] != in.MetadataBlockCgroups[0] {
		t.Fatalf("round trip = %+v", out.MetadataBlockCgroups)
	}
}

func newCgroupEnforcer(t *testing.T, ids map[string]uint64, self string) (*HelperEnforcer, *[]PolicySpec) {
	t.Helper()
	var payloads []PolicySpec
	e := NewHelperEnforcer("nexus-nft")
	e.run = func(_ context.Context, payload []byte) error {
		var s PolicySpec
		if err := json.Unmarshal(payload, &s); err != nil {
			return err
		}
		payloads = append(payloads, s)
		return nil
	}
	e.statCgroup = fakeStat(ids)
	e.selfCgroup = func() (string, error) { return self, nil }
	return e, &payloads
}

func TestHelperEnforcerMetadataCgroupsKeptAcrossApplies(t *testing.T) {
	ids := map[string]uint64{"nexus.slice": 11}
	e, payloads := newCgroupEnforcer(t, ids, "system.slice/nexus.service")
	ctx := context.Background()
	if err := e.SetMetadataBlock(ctx, domain.DefaultMetadataAddresses); err != nil {
		t.Fatal(err)
	}
	if err := e.SetMetadataBlockCgroups(ctx, domain.DefaultWorkloadCgroups); err != nil {
		t.Fatal(err)
	}
	ids["nexus.slice"] = 99 // recreated cgroup: later applies re-resolve
	if err := e.SyncNetworks(ctx, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	ps := *payloads
	if len(ps) != 3 {
		t.Fatalf("applies = %d", len(ps))
	}
	if len(ps[1].MetadataBlockCgroups) != 1 || ps[1].MetadataBlockCgroups[0] != (CgroupMatch{Path: "nexus.slice", Level: 1, ID: 11}) {
		t.Fatalf("apply 1 cgroups = %+v", ps[1].MetadataBlockCgroups)
	}
	if len(ps[2].MetadataBlockCgroups) != 1 || ps[2].MetadataBlockCgroups[0].ID != 99 || len(ps[2].MetadataBlock) != 2 {
		t.Fatalf("sync lost or kept stale cgroups: %+v", ps[2])
	}
	plan, err := BuildPlan(ps[2])
	if err != nil || len(plan.OutputRules) != 2 {
		t.Fatalf("plan output rules = %v, %v", plan, err)
	}
	if got := e.MetadataBlockCgroups(); len(got) != 1 || got[0] != "nexus.slice" {
		t.Fatalf("MetadataBlockCgroups() = %v", got)
	}
	if err := e.SetMetadataBlockCgroups(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if last := (*payloads)[len(*payloads)-1]; len(last.MetadataBlockCgroups) != 0 {
		t.Fatalf("empty list kept cgroups: %+v", last)
	}
}

func TestHelperEnforcerMetadataCgroupsRefusals(t *testing.T) {
	ctx := context.Background()
	e, payloads := newCgroupEnforcer(t, map[string]uint64{"nexus.slice": 11}, "nexus.slice/nexus-daemon.service")
	if err := e.SetMetadataBlockCgroups(ctx, []string{"nexus.slice"}); !errors.Is(err, domain.ErrValidation) || !strings.Contains(err.Error(), "daemon") {
		t.Fatalf("daemon cgroup err = %v", err)
	}
	if len(*payloads) != 0 {
		t.Fatal("refused set applied")
	}

	e, _ = newCgroupEnforcer(t, map[string]uint64{}, "system.slice/nexus.service")
	if err := e.SetMetadataBlockCgroups(ctx, []string{"nexus.slice"}); err == nil {
		t.Fatal("want error for unresolvable cgroup")
	}
	if got := e.MetadataBlockCgroups(); len(got) != 0 {
		t.Fatalf("cgroups kept after failed apply: %v", got)
	}
	if err := e.SetMetadataBlockCgroups(ctx, []string{".."}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("bad path err = %v", err)
	}
	if err := NewHelperEnforcer("").SetMetadataBlockCgroups(ctx, domain.DefaultWorkloadCgroups); err == nil {
		t.Fatal("want error without helper")
	}
}
