// SPDX-License-Identifier: Apache-2.0

package nftables

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestEnsureMetadataBlockReappliesWhenLiveTableLostIt(t *testing.T) {
	applies := 0
	live := `[]`
	e := NewHelperEnforcer("nexus-nft",
		WithApply(func(context.Context, []byte) error { applies++; return nil }),
		WithStatus(func(context.Context) ([]byte, error) { return []byte(live), nil }))
	ctx := context.Background()
	if re, err := e.EnsureMetadataBlock(ctx); err != nil || re {
		t.Fatalf("no block set: reapplied=%v err=%v", re, err)
	}
	if err := e.SetMetadataBlock(ctx, []string{"169.254.169.254", "fd00:ec2::254"}); err != nil {
		t.Fatal(err)
	}
	applies = 0
	// flushed table
	if re, err := e.EnsureMetadataBlock(ctx); err != nil || !re || applies != 1 {
		t.Fatalf("flushed: reapplied=%v err=%v applies=%d", re, err, applies)
	}
	live = `["169.254.169.254","fd00:ec2::254"]`
	if re, err := e.EnsureMetadataBlock(ctx); err != nil || re || applies != 1 {
		t.Fatalf("intact: reapplied=%v err=%v applies=%d", re, err, applies)
	}
	got, err := e.LiveMetadataBlock(ctx)
	if err != nil || len(got) != 2 {
		t.Fatalf("live: %v %v", got, err)
	}
}

func TestMetadataAddressesFromComments(t *testing.T) {
	got := MetadataAddressesFromComments([]string{"metadata-block:fd00:ec2::254", "other", "metadata-block:169.254.169.254@nexus.slice", "metadata-block:169.254.169.254", "metadata-block:169.254.169.254"})
	if len(got) != 2 || got[0] != "169.254.169.254" || got[1] != "fd00:ec2::254" {
		t.Fatalf("got %v", got)
	}
}

func TestEnsureMetadataBlockReappliesOnCgroupChange(t *testing.T) {
	ctx := context.Background()
	ids := map[string]uint64{"nexus.slice": 11}
	var lastSpec PolicySpec
	applies := 0
	e := NewHelperEnforcer("nexus-nft",
		WithApply(func(_ context.Context, payload []byte) error {
			applies++
			lastSpec = PolicySpec{}
			return json.Unmarshal(payload, &lastSpec)
		}),
		WithCgroupLookups(func(rel string) (uint64, error) {
			id, ok := ids[rel]
			if !ok {
				return 0, errors.New("no such cgroup")
			}
			return id, nil
		}, func() (string, error) { return "system.slice/nexus.service", nil }))
	// live mirrors the last applied spec, as the kernel table would.
	dropOutput := false
	e.status = func(context.Context) ([]byte, error) {
		st := LiveMetadataStatus{Forward: lastSpec.MetadataBlock}
		if !dropOutput {
			rules, err := metadataCgroupRules(lastSpec.MetadataBlock, lastSpec.MetadataBlockCgroups)
			if err != nil {
				return nil, err
			}
			var comments []string
			for _, r := range rules {
				comments = append(comments, r.Comment)
			}
			st.Output = LiveCgroupRulesFromComments(comments)
		}
		return json.Marshal(st)
	}
	if err := e.SetMetadataBlock(ctx, []string{"169.254.169.254", "fd00:ec2::254"}); err != nil {
		t.Fatal(err)
	}
	if err := e.SetMetadataBlockCgroups(ctx, []string{"nexus.slice"}); err != nil {
		t.Fatal(err)
	}
	applies = 0
	if re, err := e.EnsureMetadataBlock(ctx); err != nil || re || applies != 0 {
		t.Fatalf("intact: reapplied=%v err=%v applies=%d", re, err, applies)
	}
	// slice recreated: new cgroup ID
	ids["nexus.slice"] = 99
	if re, err := e.EnsureMetadataBlock(ctx); err != nil || !re || applies != 1 {
		t.Fatalf("cgroup id change: reapplied=%v err=%v applies=%d", re, err, applies)
	}
	if got := lastSpec.MetadataBlockCgroups; len(got) != 1 || got[0].ID != 99 {
		t.Fatalf("reapply did not use the new id: %+v", got)
	}
	if re, err := e.EnsureMetadataBlock(ctx); err != nil || re || applies != 1 {
		t.Fatalf("after reapply: reapplied=%v err=%v applies=%d", re, err, applies)
	}
	// output chain deleted
	dropOutput = true
	if re, err := e.EnsureMetadataBlock(ctx); err != nil || !re || applies != 2 {
		t.Fatalf("output chain gone: reapplied=%v err=%v applies=%d", re, err, applies)
	}
	dropOutput = false
	// slice gone: re-apply fails closed with an error
	delete(ids, "nexus.slice")
	if re, err := e.EnsureMetadataBlock(ctx); err == nil || !re {
		t.Fatalf("slice gone: reapplied=%v err=%v", re, err)
	}
}

func TestLiveMetadataStatusReadsLegacyList(t *testing.T) {
	e := NewHelperEnforcer("nexus-nft", WithStatus(func(context.Context) ([]byte, error) { return []byte(`["169.254.169.254"]`), nil }))
	st, err := e.LiveMetadataStatus(context.Background())
	if err != nil || len(st.Forward) != 1 || len(st.Output) != 0 {
		t.Fatalf("got %+v %v", st, err)
	}
}

func TestLiveCgroupRulesFromComments(t *testing.T) {
	got := LiveCgroupRulesFromComments([]string{
		"metadata-block:169.254.169.254@user.slice/user-1000.slice/user@1000.service/nexus.slice#42",
		"metadata-block:169.254.169.254", "metadata-block:1.2.3.4@x#0", "metadata-block:1.2.3.4@x", "other",
	})
	if len(got) != 1 || got[0].Path != "user.slice/user-1000.slice/user@1000.service/nexus.slice" || got[0].ID != 42 || got[0].Address != "169.254.169.254" {
		t.Fatalf("got %+v", got)
	}
}
