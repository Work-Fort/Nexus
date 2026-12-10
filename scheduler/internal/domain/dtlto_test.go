// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

func TestDTLTOParseResolveAndBatch(t *testing.T) {
	raw := []byte(`{
		"common": {
			"file": "/usr/bin/clang++",
			"args": ["-c", "-O2", "-x", "ir"],
			"inputs": ["summary.thinlto.bc"]
		},
		"jobs": [
			{"args": ["-fthinlto-index=a.bc", "a.bc", "-o", "a.o"], "inputs": ["a.bc"], "outputs": ["a.o"]},
			{"args": ["-fthinlto-index=b.bc", "b.bc", "-o", "b.o"], "inputs": ["b.bc"], "outputs": ["b.o"]},
			{"args": ["-fthinlto-index=c.bc", "c.bc", "-o", "c.o"], "inputs": ["c.bc"], "outputs": ["c.o"]}
		]
	}`)

	jf, err := ParseDTLTOJobFile(raw)
	if err != nil {
		t.Fatalf("ParseDTLTOJobFile: %v", err)
	}
	tasks, err := jf.ResolveTasks()
	if err != nil {
		t.Fatalf("ResolveTasks: %v", err)
	}
	if len(tasks) != 3 {
		t.Fatalf("got %d tasks, want 3", len(tasks))
	}
	if tasks[1].File != "/usr/bin/clang++" || len(tasks[1].Args) != 8 || len(tasks[1].Inputs) != 2 || tasks[1].Outputs[0] != "b.o" {
		t.Fatalf("unexpected resolved task[1]: %+v", tasks[1])
	}

	plan, batches, err := BuildDTLTOJobGroup("lld-42", "ghcr.io/example/clang:22", tasks, 2)
	if err != nil {
		t.Fatalf("BuildDTLTOJobGroup: %v", err)
	}
	if len(batches) != 2 || len(batches[0]) != 2 || len(batches[1]) != 1 {
		t.Fatalf("unexpected batches: %+v", batches)
	}
	if len(plan.Jobs) != 2 || plan.Jobs[0].ID != "lld-42/dtlto-0000" || plan.Jobs[1].ShardTotal != 2 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
}

func TestDTLTOValidationErrors(t *testing.T) {
	if _, err := ParseDTLTOJobFile([]byte(`{not json`)); err == nil || !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("expected ErrValidation on bad JSON, got %v", err)
	}
	if _, err := ParseDTLTOJobFile([]byte(`{"common":{},"jobs":[{"outputs":["a.o"]}]}`)); err == nil || !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("expected ErrValidation on missing common.file, got %v", err)
	}
	if _, err := ParseDTLTOJobFile([]byte(`{"common":{"file":"clang"},"jobs":[{"args":["-c"]}]}`)); err == nil || !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("expected ErrValidation on missing outputs, got %v", err)
	}
}
