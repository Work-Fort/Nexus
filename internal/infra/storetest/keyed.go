// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// KeyedFactory returns a new, empty keyed store.
type KeyedFactory func(t *testing.T) domain.KeyedStore

// RunKeyed checks a KeyedStore: reservation and replay, completion,
// release, monotonic use, and the fence that conditional cleanup takes.
func RunKeyed(t *testing.T, newStore KeyedFactory) {
	t.Helper()
	ctx := context.Background()
	rec := func(key, hash string) *domain.KeyedRecord {
		return &domain.KeyedRecord{Caller: "oidc:a", Owner: "o", Operation: "create-drive", Key: key,
			RequestHash: hash, Kind: domain.KeyedKindDrive, CreatedAt: now}
	}
	t.Run("ReserveReplayRelease", func(t *testing.T) {
		s := newStore(t)
		if got, err := s.ReserveKeyed(ctx, rec("k", "h1")); err != nil || got != nil {
			t.Fatalf("reserve = %+v, %v", got, err)
		}
		got, err := s.ReserveKeyed(ctx, rec("k", "h2"))
		if err != nil || got == nil || got.Status != domain.KeyedPending || got.RequestHash != "h1" {
			t.Fatalf("second reserve = %+v, %v", got, err)
		}
		// Another caller has its own replay key.
		other := rec("k", "h1")
		other.Caller = "oidc:b"
		if got, err := s.ReserveKeyed(ctx, other); err != nil || got != nil {
			t.Fatalf("other caller = %+v, %v", got, err)
		}
		if err := s.ReleaseKeyed(ctx, "oidc:a", "o", "create-drive", "k"); err != nil {
			t.Fatal(err)
		}
		if got, err := s.ReserveKeyed(ctx, rec("k", "h3")); err != nil || got != nil {
			t.Fatalf("reserve after release = %+v, %v", got, err)
		}
		if err := s.CompleteKeyed(ctx, "oidc:a", "o", "create-drive", "k", "d1", 1); err != nil {
			t.Fatal(err)
		}
		// A completed record is never released.
		if err := s.ReleaseKeyed(ctx, "oidc:a", "o", "create-drive", "k"); err != nil {
			t.Fatal(err)
		}
		got, err = s.ReserveKeyed(ctx, rec("k", "h3"))
		if err != nil || got == nil || got.Status != domain.KeyedCreated || got.ResourceID != "d1" || got.CreateRevision != 1 {
			t.Fatalf("replay = %+v, %v", got, err)
		}
	})
	created := func(t *testing.T, s domain.KeyedStore, key, id string) {
		t.Helper()
		if _, err := s.ReserveKeyed(ctx, rec(key, "h")); err != nil {
			t.Fatal(err)
		}
		if err := s.CompleteKeyed(ctx, "oidc:a", "o", "create-drive", key, id, 1); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("FenceChecks", func(t *testing.T) {
		s := newStore(t)
		created(t, s, "k1", "d1")
		created(t, s, "k2", "d2")
		created(t, s, "k3", "d3")
		if _, err := s.FenceKeyedResource(ctx, domain.KeyedKindDrive, "d1", "other", 1); !errors.Is(err, domain.ErrKeyedChanged) {
			t.Fatalf("wrong key: %v", err)
		}
		if err := s.NoteKeyedResource(ctx, domain.KeyedKindDrive, "d2", false); err != nil {
			t.Fatal(err)
		}
		if _, err := s.FenceKeyedResource(ctx, domain.KeyedKindDrive, "d2", "k2", 1); !errors.Is(err, domain.ErrKeyedChanged) {
			t.Fatalf("edited: %v", err)
		}
		if err := s.NoteKeyedResource(ctx, domain.KeyedKindDrive, "d3", true); err != nil {
			t.Fatal(err)
		}
		if _, err := s.FenceKeyedResource(ctx, domain.KeyedKindDrive, "d3", "k3", 1); !errors.Is(err, domain.ErrKeyedInUse) {
			t.Fatalf("used: %v", err)
		}
		// A failed check leaves no fence: uses go on.
		if err := s.NoteKeyedResource(ctx, domain.KeyedKindDrive, "d1", false); err != nil {
			t.Fatalf("use after refused fence: %v", err)
		}
	})
	t.Run("FenceRefusesUses", func(t *testing.T) {
		s := newStore(t)
		created(t, s, "k", "d")
		if _, err := s.FenceKeyedResource(ctx, domain.KeyedKindDrive, "d", "k", 1); err != nil {
			t.Fatal(err)
		}
		if err := s.NoteKeyedResource(ctx, domain.KeyedKindDrive, "d", true); !errors.Is(err, domain.ErrKeyedFenced) {
			t.Fatalf("use after fence: %v", err)
		}
		// A retried cleanup passes the fence again.
		if _, err := s.FenceKeyedResource(ctx, domain.KeyedKindDrive, "d", "k", 1); err != nil {
			t.Fatalf("refence: %v", err)
		}
		if err := s.UnfenceKeyedResource(ctx, domain.KeyedKindDrive, "d"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.FenceKeyedResource(ctx, domain.KeyedKindDrive, "d", "k", 1); err != nil {
			t.Fatal(err)
		}
		if err := s.MarkKeyedRemoved(ctx, domain.KeyedKindDrive, "d"); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetKeyedByResource(ctx, domain.KeyedKindDrive, "d")
		if err != nil || got.Status != domain.KeyedRemoved {
			t.Fatalf("after removal = %+v, %v", got, err)
		}
		// Resources without a record are left alone.
		if err := s.NoteKeyedResource(ctx, domain.KeyedKindDrive, "nope", true); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetKeyedByResource(ctx, domain.KeyedKindDrive, "nope"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("missing: %v", err)
		}
	})
}
