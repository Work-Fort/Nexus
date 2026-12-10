// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDistributorCLI_LocalExecution(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "unit.o")
	payload, err := json.Marshal(map[string]any{
		"common": map[string]any{
			"file": "/bin/sh",
			"args": []string{"-c"},
		},
		"jobs": []map[string]any{
			{"args": []string{"touch " + out}, "outputs": []string{out}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	jobsFile := filepath.Join(dir, "dtlto.json")
	if err := os.WriteFile(jobsFile, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	err = run(context.Background(), []string{"--local", "--batch-size=4", jobsFile}, func(string) string {
		return "http://unused.example:8377"
	}, &stderr)
	if err != nil {
		t.Fatalf("run failed: %v (stderr=%s)", err, stderr.String())
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("expected output %s to exist: %v", out, err)
	}
}

func TestDistributorCLI_RequiresJobsFile(t *testing.T) {
	var stderr bytes.Buffer
	if err := run(context.Background(), nil, func(string) string { return "" }, &stderr); err == nil {
		t.Fatal("expected usage error with no positional args")
	}
}
