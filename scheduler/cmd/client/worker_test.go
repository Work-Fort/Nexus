package client

import "testing"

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
		{"", "", &workerBrief{Peer: "periph", State: "granted"}, ""},
		{"", "", nil, ""},
	} {
		if got := waitingColumn(c.resource, c.lease, c.w); got != c.want {
			t.Errorf("%+v: %q, want %q", c, got, c.want)
		}
	}
}
