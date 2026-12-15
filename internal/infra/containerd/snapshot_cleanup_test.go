// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/containerd/errdefs"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestMapSnapshotRemoveErr(t *testing.T) {
	if err := mapSnapshotRemoveErr("s", nil); err != nil {
		t.Errorf("nil: %v", err)
	}
	if err := mapSnapshotRemoveErr("s", fmt.Errorf("gone: %w", errdefs.ErrNotFound)); err != nil {
		t.Errorf("not found: %v, want nil", err)
	}
	if err := mapSnapshotRemoveErr("s", fmt.Errorf("children: %w", errdefs.ErrFailedPrecondition)); !errors.Is(err, domain.ErrSnapshotInUse) {
		t.Errorf("failed precondition: %v, want ErrSnapshotInUse", err)
	}
	boom := errors.New("boom")
	err := mapSnapshotRemoveErr("s", boom)
	if !errors.Is(err, boom) || errors.Is(err, domain.ErrSnapshotInUse) {
		t.Errorf("other: %v", err)
	}
}

// chainSnapshotter removes snapshots like containerd: one with children (in
// the chain or outside it) is in use.
type chainSnapshotter struct {
	parents map[string]string
	fail    map[string]error
	removed []string
}

func (f *chainSnapshotter) remove(_ context.Context, name string) error {
	if err := f.fail[name]; err != nil {
		return err
	}
	if _, ok := f.parents[name]; !ok {
		return nil
	}
	for _, p := range f.parents {
		if p == name {
			return fmt.Errorf("%s: %w", name, domain.ErrSnapshotInUse)
		}
	}
	delete(f.parents, name)
	f.removed = append(f.removed, name)
	return nil
}

func TestRemoveSnapshotChainLeafFirst(t *testing.T) {
	all := map[string]string{
		"vm@a": "image-layer",
		"vm@b": "vm@a",
		"vm@c": "vm@b",
		"vm@d": "vm@a", // a second branch
	}
	f := &chainSnapshotter{parents: map[string]string{"image-layer": ""}}
	for k, v := range all {
		f.parents[k] = v
	}
	if err := removeSnapshotChain(context.Background(), all, f.remove); err != nil {
		t.Fatal(err)
	}
	if len(f.removed) != 4 {
		t.Fatalf("removed = %v, want all four", f.removed)
	}
	if slices.Index(f.removed, "vm@a") != 3 {
		t.Errorf("removed = %v, want the root last", f.removed)
	}
	if slices.Index(f.removed, "vm@c") > slices.Index(f.removed, "vm@b") {
		t.Errorf("removed = %v, want children before parents", f.removed)
	}
}

func TestRemoveSnapshotChainKeepsSnapshotsInUse(t *testing.T) {
	chain := map[string]string{
		"vm@a": "",
		"vm@b": "vm@a",
		"vm@c": "vm@b",
	}
	f := &chainSnapshotter{parents: map[string]string{"clone-snap": "vm@b"}}
	for k, v := range chain {
		f.parents[k] = v
	}
	if err := removeSnapshotChain(context.Background(), chain, f.remove); err != nil {
		t.Fatalf("in-use snapshots are not an error: %v", err)
	}
	if !slices.Equal(f.removed, []string{"vm@c"}) {
		t.Errorf("removed = %v, want only vm@c", f.removed)
	}
}

func TestRemoveSnapshotChainReportsOtherErrors(t *testing.T) {
	boom := errors.New("boom")
	chain := map[string]string{"vm@a": "", "vm@b": "vm@a", "vm@x": ""}
	f := &chainSnapshotter{parents: map[string]string{}, fail: map[string]error{"vm@b": boom}}
	for k, v := range chain {
		f.parents[k] = v
	}
	err := removeSnapshotChain(context.Background(), chain, f.remove)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want boom", err)
	}
	if !slices.Equal(f.removed, []string{"vm@x"}) {
		t.Errorf("removed = %v, want the unaffected snapshot only", f.removed)
	}
}
