package sqlite

import (
	"context"
	"database/sql"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/pressly/goose/v3"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/storetest"
)

// A binary that predates migration 013 (it embeds 001..012 only) still opens a database holding
// isolated jobs of every state, and its legacy job queries see none of them: lists are empty and
// lookups of the isolated ids find nothing, so it can neither run, cancel nor requeue them.
func TestIsolatedDowngradeBarrier(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nexus.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i, st := range []string{"pending", "running", "failed", "cancelled", "done"} {
		head := "head"
		hj := "job" + st
		id := domain.IsolatedMemberJobID(head, hj, 1, 1)
		raw := []byte(`{"id":"` + id + `","isolation":{"profile":1}}`)
		b := domain.IsolatedBinding{Head: head, HeadJob: hj, HeadGeneration: 1, Member: "m", MemberJobID: id, Attempt: 1,
			JobDigest: domain.JobDigest(raw), Isolation: domain.IsolationReq{Profile: 1}}
		if _, err := s.AdmitIsolated(ctx, b, raw, false, nil); err != nil {
			t.Fatal(err)
		}
		if st == "running" || st == "done" {
			storetest.Claim(t, s, id)
		}
		if st == "done" {
			storetest.RecordPassed(t, s, id)
		}
		if st != "pending" && st != "running" {
			if err := s.FinishIsolated(ctx, id, st, "", false, domain.CleanupVerified); err != nil {
				t.Fatal(err)
			}
		}
		ids = append(ids, id)
		// a head-side isolated job too
		if err := s.CreateIsolatedHeadJob(ctx, "hd"+string(rune('a'+i)), raw, b.Isolation, domain.IsolatedHeadIntent{HeadJob: hj, HeadGeneration: 1, Version: 1}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, "hd"+string(rune('a'+i)))
	}
	_ = s.Close()

	// the old binary's migration set: everything before 013
	old := fstest.MapFS{}
	sub, _ := fs.Sub(migrations, "migrations")
	entries, _ := fs.ReadDir(sub, ".")
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "013_") {
			continue
		}
		b, _ := fs.ReadFile(sub, e.Name())
		old[e.Name()] = &fstest.MapFile{Data: b}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	p, err := goose.NewProvider(goose.DialectSQLite3, db, old)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatalf("an older binary cannot open the upgraded database: %v", err)
	}
	legacy := newStore(db)
	list, n, err := legacy.ListJobs(ctx, domain.JobFilter{})
	if err != nil || n != 0 || len(list) != 0 {
		t.Fatalf("legacy list after downgrade: %d %d %v", len(list), n, err)
	}
	for _, id := range ids {
		var c int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE id = ?", id).Scan(&c); err != nil || c != 0 {
			t.Errorf("legacy jobs hold isolated id %s (%d, %v)", id, c, err)
		}
	}
}
