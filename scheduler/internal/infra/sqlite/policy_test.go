// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

func TestPolicyRevisionsStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if _, err := store.GetActivePolicy(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("empty active err = %v, want ErrNotFound", err)
	}
	zero := int64(0)
	first, err := store.PutPolicyRevision(ctx, domain.PolicyRevision{RawPolicy: "a", SHA256: "sa", UpdatedBy: "u", Comment: "c1"}, &zero)
	if err != nil || first.Revision != 1 {
		t.Fatalf("first put = %+v, %v", first, err)
	}
	if _, err := store.PutPolicyRevision(ctx, domain.PolicyRevision{RawPolicy: "x", SHA256: "sx", UpdatedBy: "u"}, &zero); !errors.Is(err, domain.ErrPolicyConflict) {
		t.Fatalf("stale put err = %v, want ErrPolicyConflict", err)
	}
	second, err := store.PutPolicyRevision(ctx, domain.PolicyRevision{RawPolicy: "b", SHA256: "sb", UpdatedBy: "u"}, nil)
	if err != nil || second.Revision != 2 {
		t.Fatalf("second put = %+v, %v", second, err)
	}
	active, err := store.GetActivePolicy(ctx)
	if err != nil || active.Revision != 2 || active.RawPolicy != "b" || active.CreatedAt.IsZero() {
		t.Fatalf("active = %+v, %v", active, err)
	}
	list, err := store.ListPolicyRevisions(ctx)
	if err != nil || len(list) != 2 || list[0].Revision != 2 || list[0].RawPolicy != "" || list[1].Comment != "c1" {
		t.Fatalf("list = %+v, %v", list, err)
	}
	old, err := store.GetPolicyRevision(ctx, 1)
	if err != nil || old.RawPolicy != "a" {
		t.Fatalf("revision 1 = %+v, %v", old, err)
	}
	if _, err := store.GetPolicyRevision(ctx, 9); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing revision err = %v", err)
	}
}
