package client

import (
	"strings"
	"testing"
	"time"

	"nexus/internal/domain"
)

func TestMoveLine(t *testing.T) {
	at := time.Now()
	got := MoveLine(domain.ModelMove{Unit: "fam", Direction: domain.MoveRetire, Bytes: 3 << 30, Seconds: 41.6, At: at, Why: "for a step of job j1"})
	if got != "fam retired to cold storage, 3.0 GiB in 42 s (for a step of job j1)" {
		t.Errorf("retire: %q", got)
	}
	got = MoveLine(domain.ModelMove{Unit: "fam", Direction: domain.MoveStage, Bytes: 1 << 20, Seconds: 1})
	if got != "fam staged on the fast disk, 1.0 MiB in 1 s" {
		t.Errorf("stage: %q", got)
	}
	got = MoveLine(domain.ModelMove{Unit: "fam", Direction: domain.MoveRetire, Skipped: "the copy failed"})
	if got != "fam not retired to cold storage: the copy failed" {
		t.Errorf("skipped: %q", got)
	}
}

func TestTierLines(t *testing.T) {
	job := []byte(`{"run":{"staging":{"phase":"preparing","text":"staging fam from cold storage","unit":"fam","since":"2026-12-01T10:00:00Z","done_bytes":1048576,"total_bytes":3145728},
		"moves":[{"unit":"old","direction":"retire","bytes":1024,"seconds":2,"at":"2026-12-01T10:00:00Z"}]}}`)
	got := strings.Join(TierLines(job), "\n")
	for _, want := range []string{"preparing the models: staging fam from cold storage (1.0 MiB of 3.0 MiB)", "model old retired to cold storage, 1.0 KiB in 2 s"} {
		if !strings.Contains(got, want) {
			t.Errorf("lines %q lack %q", got, want)
		}
	}
	if TierLines([]byte(`{"run":{}}`)) != nil || TierLines([]byte(`not json`)) != nil {
		t.Error("a job without moves has lines")
	}
}
