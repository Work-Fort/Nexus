// SPDX-License-Identifier: Apache-2.0
package misetasks

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type fakeCmd struct {
	jsonOut string
}

func (f fakeCmd) Run(_ context.Context, _, _ string, _ ...string) ([]byte, error) {
	return []byte(f.jsonOut), nil
}

func TestDiscover_ParsesMiseTasksAndNexusHeaders(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tasksDir := filepath.Join(dir, ".mise", "tasks")
	if err := os.MkdirAll(tasksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tasksDir, "lint"), []byte("#!/bin/sh\n#MISE description=\"lint\"\n#NEXUS memory_gib=4\ngolangci-lint run\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tasksDir, "test"), []byte("#!/bin/sh\n#MISE description=\"test\"\n#NEXUS memory_gib=8\n#NEXUS workspace_mib=2048\n#NEXUS cache=gocache\n#NEXUS shards=2\ngo test ./...\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	raw, _ := json.Marshal([]rawMiseTask{
		{Name: "lint", File: ".mise/tasks/lint"},
		{Name: "test", File: filepath.Join(tasksDir, "test"), Depends: []string{"lint"}},
	})

	d := &Discoverer{Cmd: fakeCmd{jsonOut: string(raw)}}
	g, err := d.Discover(context.Background(), dir)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if !reflect.DeepEqual(g.Levels(), [][]string{{"lint"}, {"test"}}) {
		t.Errorf("Levels = %v, want [[lint] [test]]", g.Levels())
	}
	if g.Tasks["test"].Nexus.Shards != 2 || g.Tasks["test"].Nexus.WorkspaceMiB != 2048 {
		t.Errorf("test nexus cfg = %+v", g.Tasks["test"].Nexus)
	}

	// Bad #NEXUS header fails discovery cleanly.
	if err := os.WriteFile(filepath.Join(tasksDir, "test"), []byte("#NEXUS bogus=1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Discover(context.Background(), dir); err == nil {
		t.Fatal("expected error for invalid #NEXUS header")
	}
}
