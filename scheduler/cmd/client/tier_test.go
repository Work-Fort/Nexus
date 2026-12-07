package client

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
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
	none, part, all := int64(0), int64(1<<20), int64(3<<30)
	got = MoveLine(domain.ModelMove{Unit: "fam", Direction: domain.MoveRetire, Peer: "store", Bytes: 3 << 30, Seconds: 9, CopiedBytes: &none})
	if got != "fam retired to store's cold storage, 3.0 GiB in 9 s, nothing copied: cold storage held it already" {
		t.Errorf("already there: %q", got)
	}
	got = MoveLine(domain.ModelMove{Unit: "fam", Direction: domain.MoveRetire, Bytes: 3 << 30, Seconds: 9, CopiedBytes: &part})
	if got != "fam retired to cold storage, 3.0 GiB in 9 s, 1.0 MiB copied: cold storage held the rest" {
		t.Errorf("partly there: %q", got)
	}
	got = MoveLine(domain.ModelMove{Unit: "fam", Direction: domain.MoveRetire, Bytes: 3 << 30, Seconds: 9, CopiedBytes: &all})
	if got != "fam retired to cold storage, 3.0 GiB in 9 s" {
		t.Errorf("all copied: %q", got)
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

// nexus disk lists the units with tiering on or off; the header says which, and only the
// preview says "would".
func TestPrintDiskTierUnits(t *testing.T) {
	st := &domain.DiskStatus{Enabled: true, Tiering: &domain.TierStatus{FastRoot: "models", ColdRoot: "cold-models", SettleMin: 15,
		Units: []domain.TierPreviewUnit{
			{Rel: "old", Bytes: 40, LastFrom: "job", RetireOrder: 1},
			{Rel: "held", Bytes: 40, LastFrom: "files", Pin: "held by a peer for staging"},
		}}}
	var on bytes.Buffer
	printDisk(&on, st)
	for _, want := range []string{"units on models in retire order (retired only when a step's disk check on the fast volume would fail):", "retire #1", "kept: held by a peer for staging"} {
		if !strings.Contains(on.String(), want) {
			t.Errorf("on: missing %q in\n%s", want, on.String())
		}
	}
	if strings.Contains(on.String(), "would be retired") || strings.Contains(on.String(), "preview") {
		t.Errorf("on: preview wording:\n%s", on.String())
	}
	st.Tiering.Preview = true
	var off bytes.Buffer
	printDisk(&off, st)
	if !strings.Contains(off.String(), "tiering is off; preview of models (fast) to cold-models (cold), in the order units would be retired:") || strings.Contains(off.String(), "retired only when") {
		t.Errorf("off:\n%s", off.String())
	}
}

// With cold storage on a peer, the moves and the disk status name it; a peer's unit taken into
// cold storage here is an intake.
func TestColdOnAPeerLines(t *testing.T) {
	if got := MoveLine(domain.ModelMove{Unit: "fam", Direction: domain.MoveRetire, Peer: "store", Bytes: 1 << 20, Seconds: 2}); got != "fam retired to store's cold storage, 1.0 MiB in 2 s" {
		t.Errorf("retire: %q", got)
	}
	if got := MoveLine(domain.ModelMove{Unit: "fam", Direction: domain.MoveIntake, Peer: "laptop", Skipped: "busy"}); got != "fam not taken into cold storage from laptop: busy" {
		t.Errorf("intake: %q", got)
	}
	st := &domain.DiskStatus{Enabled: true, Tiering: &domain.TierStatus{FastRoot: "models", ColdPeer: "store", SettleMin: 15,
		Intakes: []domain.TierIntake{{Unit: "big", Peer: "laptop", State: domain.IntakeCopying, DoneBytes: 1 << 30, TotalBytes: 3 << 30}}}}
	var b bytes.Buffer
	printDisk(&b, st)
	for _, want := range []string{"between models (fast) and store's cold storage (cold)", "big from laptop into cold storage: copying, 1.0 GiB of 3.0 GiB"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in\n%s", want, b.String())
		}
	}
}
