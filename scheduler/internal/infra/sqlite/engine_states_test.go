package sqlite_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

func TestEngineStateStore(t *testing.T) {
	ctx := context.Background()
	s, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	server := domain.ServerSpec{Engine: "env-engine", ImageTag: "v1", ModelsDir: "a/b", Env: map[string]string{"X": "1"}}
	st := &domain.EngineState{Name: "one", Description: "d", Server: server, Hash: domain.EngineStateHash(server)}
	if created, err := s.PutEngineState(ctx, st); err != nil || !created {
		t.Fatalf("put: %v %v", created, err)
	}
	got, err := s.GetEngineState(ctx, "one")
	if err != nil || got.Server.Env["X"] != "1" || got.Hash != st.Hash || got.Verify != nil {
		t.Fatalf("get: %+v %v", got, err)
	}
	v := domain.EngineVerify{At: time.Now().UTC(), OK: false, Problems: []string{"p"}}
	if ok, err := s.SetEngineVerify(ctx, "one", "stale", v); err != nil || ok {
		t.Errorf("a result for another version was kept: %v %v", ok, err)
	}
	if ok, err := s.SetEngineVerify(ctx, "one", st.Hash, v); err != nil || !ok {
		t.Fatalf("verify: %v %v", ok, err)
	}
	if got, _ = s.GetEngineState(ctx, "one"); got.Verify == nil || got.Verify.OK || got.Verify.Problems[0] != "p" {
		t.Errorf("stored verify: %+v", got.Verify)
	}
	server.ImageTag = "v2"
	st = &domain.EngineState{Name: "one", Server: server, Hash: domain.EngineStateHash(server)}
	if created, err := s.PutEngineState(ctx, st); err != nil || created {
		t.Fatalf("replace: %v %v", created, err)
	}
	if got, _ = s.GetEngineState(ctx, "one"); got.Verify != nil || got.Server.ImageTag != "v2" || got.CreatedAt.IsZero() {
		t.Errorf("after a change: %+v", got)
	}
	list, total, err := s.ListEngineStates(ctx, 10, 0)
	if err != nil || total != 1 || len(list) != 1 {
		t.Fatalf("list: %v %d %v", list, total, err)
	}
	if err := s.DeleteEngineState(ctx, "one"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteEngineState(ctx, "one"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	if _, err := s.GetEngineState(ctx, "one"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("get after delete: %v", err)
	}
}
