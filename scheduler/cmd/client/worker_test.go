package client

import (
	"strings"
	"testing"
	"time"
)

func TestWaitingColumn(t *testing.T) {
	for _, c := range []struct {
		resource, lease string
		w               *workerBrief
		want            string
	}{
		{"harness", "", nil, "harness"},
		{"", "head/j1", nil, "lease for head/j1"},
		{"", "", &workerBrief{Peer: "periph", State: "waiting", Position: "after its current job"}, "periph's lane (after its current job)"},
		{"", "", &workerBrief{Peer: "periph", State: "waiting"}, "periph's lane"},
		{"", "", &workerBrief{Peer: "periph", State: "granted"}, "worker on periph"},
		{"", "", &workerBrief{Peer: "periph", State: "released"}, ""},
		{"", "", nil, ""},
	} {
		if got := waitingColumn(c.resource, c.lease, c.w); got != c.want {
			t.Errorf("%+v: %q, want %q", c, got, c.want)
		}
	}
}

func TestWorkerLine(t *testing.T) {
	for _, c := range []struct{ name, job, want string }{
		{"granted", `{"run":{"worker":{"peer":"periph","lease":"periph-j1","state":"granted","address":"10.0.0.2:50052"}}}`,
			"worker on periph: granted · lease periph-j1 · reached at 10.0.0.2:50052"},
		{"waiting", `{"run":{"worker":{"peer":"periph","state":"waiting","position":"after its current job"}}}`,
			"worker on periph: waiting · after its current job"},
		{"failed", `{"run":{"worker":{"peer":"periph","lease":"l1","state":"failed","error":"worker_unreachable"}}}`,
			"worker on periph: failed · lease l1 · error worker_unreachable"},
		{"single machine", `{"id":"j1","run":{"engine":"e"}}`, ""},
		{"no run", `{"id":"j1"}`, ""},
		{"not json", `x`, ""},
	} {
		if got := WorkerLine([]byte(c.job)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	now := time.Date(2026, 12, 1, 10, 0, 40, 0, time.UTC)
	full := `{"run":{"worker":{"peer":"periph","lease":"j1.w2","holder":"head-box/j1","state":"granted","address":"10.0.0.2:50052","acquired_at":"2026-12-01T09:50:00Z","renewed_at":"2026-12-01T10:00:10Z","duration_s":120,"transitions":1}}}`
	want := "worker on periph: granted · lease j1.w2 · holder head-box/j1 · acquired 2026-12-01 09:50:00 UTC · renewed 30 s ago · ttl 120 s · transitions 1 · reached at 10.0.0.2:50052"
	if got := workerLineAt([]byte(full), now); got != want {
		t.Errorf("a full record:\n%q\nwant\n%q", got, want)
	}
	if strings.Contains(WorkerLine([]byte(`{"run":{}}`)), "worker") {
		t.Error("a line for a job without a worker")
	}
}

func TestLeaseLine(t *testing.T) {
	job := `{"spec":{"lease":{"holder":"head-box/j1","ttl_s":120,"transitions":1}},"lease_for":{"machine":"head-box","job":"j1"}}`
	want := "lease for job j1 on head-box · holder head-box/j1 · ttl 120 s · transitions 1 · look at it: nexus --machine head-box status j1"
	if got := LeaseLine([]byte(job)); got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got := LeaseLine([]byte(`{"spec":{}}`)); got != "" {
		t.Errorf("a line for a job that is no lease: %q", got)
	}
}
