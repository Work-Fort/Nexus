// SPDX-License-Identifier: Apache-2.0

package nftables

import (
	"context"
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
