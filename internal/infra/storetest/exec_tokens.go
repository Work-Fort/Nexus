// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// RunExecTokens checks an ExecTokenStore: tokens are found by hash only, bound
// to a run, and gone for good once they ended.
func RunExecTokens(t *testing.T, newStore func(t *testing.T) domain.ExecTokenStore) {
	t.Helper()
	ctx := context.Background()
	add := func(t *testing.T, s domain.ExecTokenStore, id, vm, run string) {
		t.Helper()
		must(t, s.CreateExecToken(ctx, &domain.ExecToken{ID: id, VMID: vm, Owner: "o", RunID: run,
			CreatedAt: now, ExpiresAt: now.Add(time.Minute)}, "hash-"+id))
	}
	// kept checks which of the tokens a to d are left, and their runs.
	kept := func(t *testing.T, s domain.ExecTokenStore, want map[string]string) {
		t.Helper()
		for _, id := range []string{"a", "b", "c", "d"} {
			got, err := s.ExecTokenByHash(ctx, "hash-"+id)
			run, ok := want[id]
			if !ok {
				if !errors.Is(err, domain.ErrNotFound) {
					t.Errorf("token %s = %+v, %v, want ErrNotFound", id, got, err)
				}
				continue
			}
			if err != nil || got.ID != id || got.RunID != run {
				t.Errorf("token %s = %+v, %v, want run %q", id, got, err, run)
			}
		}
	}
	t.Run("Read", func(t *testing.T) {
		s := newStore(t)
		add(t, s, "a", "vm-1", "run-1")
		got, err := s.ExecTokenByHash(ctx, "hash-a")
		if err != nil || got.VMID != "vm-1" || got.Owner != "o" || !got.CreatedAt.Equal(now) || !got.ExpiresAt.Equal(now.Add(time.Minute)) {
			t.Fatalf("token = %+v, %v", got, err)
		}
		if ttl, err := s.ExecTokenDefaultTTL(ctx); err != nil || ttl != 15*time.Minute {
			t.Fatalf("default lifetime = %v, %v", ttl, err)
		}
	})
	t.Run("Bind", func(t *testing.T) {
		s := newStore(t)
		add(t, s, "a", "vm-1", "")
		add(t, s, "b", "vm-1", "run-1")
		add(t, s, "c", "vm-1", "run-2")
		add(t, s, "d", "vm-2", "run-1")
		must(t, s.BindExecTokens(ctx, "vm-1", "run-2"))
		kept(t, s, map[string]string{"a": "run-2", "c": "run-2", "d": "run-1"})
		add(t, s, "b", "vm-1", "")
		must(t, s.BindExecTokens(ctx, "vm-1", "")) // no run: only those for the next one stay
		kept(t, s, map[string]string{"b": "", "d": "run-1"})
	})
	t.Run("Delete", func(t *testing.T) {
		s := newStore(t)
		for _, id := range []string{"a", "b", "c"} {
			add(t, s, id, "vm-1", "run-1")
		}
		add(t, s, "d", "vm-2", "run-1")
		must(t, s.DeleteExecToken(ctx, "vm-1", "a"))
		must(t, s.DeleteExecToken(ctx, "vm-1", "a"))
		must(t, s.DeleteExecToken(ctx, "vm-1", "d")) // another VM's
		kept(t, s, map[string]string{"b": "run-1", "c": "run-1", "d": "run-1"})
		must(t, s.DeleteExecTokens(ctx, "vm-1"))
		must(t, s.DeleteExecTokens(ctx, "vm-1"))
		kept(t, s, map[string]string{"d": "run-1"})
	})
	t.Run("ExpiredAreRemoved", func(t *testing.T) {
		s := newStore(t)
		add(t, s, "a", "vm-1", "run-1")
		must(t, s.CreateExecToken(ctx, &domain.ExecToken{ID: "b", VMID: "vm-2", CreatedAt: now.Add(time.Minute), ExpiresAt: now.Add(time.Hour)}, "hash-b"))
		kept(t, s, map[string]string{"b": ""})
	})
}
