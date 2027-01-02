// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

func TestOpenReadOnlyConcurrentWithActiveWALWriter(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wal space.db")
	writer, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()

	ctx := context.Background()
	if err := writer.PutConfigTool(ctx, "echo", json.RawMessage(`{"argv":["/bin/echo"]}`)); err != nil {
		t.Fatal(err)
	}
	if err := writer.PutConfigSection(ctx, domain.ConfigSectionBaseline, json.RawMessage(`{"unit_sha256":"`+strings.Repeat("a", 64)+`"}`)); err != nil {
		t.Fatal(err)
	}

	ro, err := sqlite.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer func() { _ = ro.Close() }()

	tools, err := ro.ListConfigTools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("ro.ListConfigTools = %v, %v", tools, err)
	}
	raw, ok, err := ro.GetConfigSection(ctx, domain.ConfigSectionBaseline)
	if err != nil || !ok || len(raw) == 0 {
		t.Fatalf("ro.GetConfigSection = %q, %v, %v", string(raw), ok, err)
	}
}
