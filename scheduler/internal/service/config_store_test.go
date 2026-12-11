// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

func TestServiceDBConfigCRUDAndValidation(t *testing.T) {
	st, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	var validated int
	svc, _ := service.New(service.Config{Policy: &domain.Policy{}}, service.Deps{
		Store: st,
		ValidateDBConfig: func(snap domain.DBConfigSnapshot) error {
			validated++
			if raw, ok := snap.Tools["bad_tool"]; ok && len(raw) > 0 {
				return errors.New("tool rejected by validator")
			}
			return nil
		},
	})
	ctx := context.Background()

	if err := svc.PutConfigTool(ctx, "bench", json.RawMessage(`{"argv":["/bin/true"]}`)); err != nil {
		t.Fatalf("PutConfigTool: %v", err)
	}
	if err := svc.PutConfigTool(ctx, "bad_tool", json.RawMessage(`{"argv":["/bin/true"]}`)); !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("invalid tool err = %v, want ErrValidation", err)
	}
	if err := svc.PutConfigTool(ctx, "BadName", json.RawMessage(`{}`)); !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("bad name err = %v, want ErrValidation", err)
	}

	if err := svc.PutConfigEngine(ctx, "llama", json.RawMessage(`{"image_name":"llama:1"}`)); err != nil {
		t.Fatalf("PutConfigEngine: %v", err)
	}
	if err := svc.PutConfigSection(ctx, domain.ConfigSectionBaseline, json.RawMessage(`{"manage":false}`)); err != nil {
		t.Fatalf("PutConfigSection baseline: %v", err)
	}

	snap, err := svc.GetDBConfig(ctx)
	if err != nil {
		t.Fatalf("GetDBConfig: %v", err)
	}
	if len(snap.Tools) != 1 || len(snap.Engines) != 1 || len(snap.Baseline) == 0 {
		t.Fatalf("GetDBConfig unexpected: %+v", snap)
	}

	// Non-overwrite import refuses duplicate tool
	if _, err := svc.ImportDBConfig(ctx, domain.DBConfigSnapshot{
		Tools: map[string]json.RawMessage{"bench": json.RawMessage(`{"argv":["/bin/false"]}`)},
	}, false); !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("ImportDBConfig duplicate without overwrite = %v, want ErrValidation", err)
	}

	// Overwrite import replaces cleanly
	replaced, err := svc.ImportDBConfig(ctx, domain.DBConfigSnapshot{
		Tools:   map[string]json.RawMessage{"new_tool": json.RawMessage(`{"argv":["/bin/echo"]}`)},
		Engines: map[string]json.RawMessage{},
	}, true)
	if err != nil {
		t.Fatalf("ImportDBConfig overwrite: %v", err)
	}
	if len(replaced.Tools) != 1 || len(replaced.Engines) != 0 || len(replaced.Baseline) != 0 {
		t.Fatalf("replaced snapshot unexpected: %+v", replaced)
	}
	if validated < 4 {
		t.Fatalf("expected validator to be invoked on each mutation, got %d", validated)
	}
}
