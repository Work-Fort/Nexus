// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

func TestConfigStoreCRUDAndPersistence(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "nexus.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if err := st.PutConfigTool(ctx, "bench", json.RawMessage(`{"argv":["/bin/echo"]}`)); err != nil {
		t.Fatalf("PutConfigTool: %v", err)
	}
	if err := st.PutConfigEngine(ctx, "llama", json.RawMessage(`{"image_name":"llama:1"}`)); err != nil {
		t.Fatalf("PutConfigEngine: %v", err)
	}
	if err := st.PutConfigSection(ctx, domain.ConfigSectionBaseline, json.RawMessage(`{"manage":false}`)); err != nil {
		t.Fatalf("PutConfigSection: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()

	tools, err := reopened.ListConfigTools(ctx)
	if err != nil || len(tools) != 1 || string(tools["bench"]) != `{"argv":["/bin/echo"]}` {
		t.Fatalf("ListConfigTools after reopen = %v, %v", tools, err)
	}
	engines, err := reopened.ListConfigEngines(ctx)
	if err != nil || len(engines) != 1 || string(engines["llama"]) != `{"image_name":"llama:1"}` {
		t.Fatalf("ListConfigEngines after reopen = %v, %v", engines, err)
	}
	raw, ok, err := reopened.GetConfigSection(ctx, domain.ConfigSectionBaseline)
	if err != nil || !ok || string(raw) != `{"manage":false}` {
		t.Fatalf("GetConfigSection = %q, %v, %v", string(raw), ok, err)
	}

	if err := reopened.DeleteConfigTool(ctx, "bench"); err != nil {
		t.Fatalf("DeleteConfigTool: %v", err)
	}
	if err := reopened.DeleteConfigTool(ctx, "bench"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("second DeleteConfigTool = %v, want ErrNotFound", err)
	}
	if err := reopened.DeleteConfigSection(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("DeleteConfigSection missing = %v, want ErrNotFound", err)
	}
}
