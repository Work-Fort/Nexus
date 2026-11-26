package client

import (
	"strings"
	"testing"
)

// A machines.yaml url with a short host warns once per host; fully qualified names, addresses
// and localhost are quiet.
func TestMachinesShortHostWarnings(t *testing.T) {
	m, err := LoadMachines(writeMachines(t, "machines:\n"+
		"  - {name: a, url: \"http://box-1:8377\"}\n"+
		"  - {name: b, url: \"http://box-1:8378\"}\n"+
		"  - {name: c, url: \"http://head.example.internal:8377\"}\n"+
		"  - {name: d, url: \"http://100.64.0.1:8377\"}\n"+
		"  - {name: e, url: \"http://localhost:8377\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	w := m.ShortWarnings()
	if len(w) != 1 || !strings.Contains(w[0], `"box-1"`) || !strings.Contains(w[0], "machines.yaml") {
		t.Fatalf("warnings %v", w)
	}
	q, err := LoadMachines(writeMachines(t, "machines:\n  - {name: c, url: \"http://head.example.internal:8377\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if w := q.ShortWarnings(); len(w) != 0 {
		t.Errorf("fully qualified: warnings %v", w)
	}
}
