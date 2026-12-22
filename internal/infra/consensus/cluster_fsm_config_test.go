// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"encoding/json"
	"testing"
)

func applyConfig(t *testing.T, fsm *ClusterFSM, body, pre string) {
	t.Helper()
	b, _ := json.Marshal(CoordinationCommand{Op: OpSetConfig, Key: "cloud_pools", Payload: json.RawMessage(body), Precondition: pre})
	if err := fsm.Apply(b); err != nil {
		t.Fatalf("apply must never fail on a precondition (log replay): %v", err)
	}
}

func TestClusterFSM_SetConfigPreconditionAndObserver(t *testing.T) {
	t.Parallel()
	fsm, err := NewClusterFSM(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsm.Close() }()
	var seen []string
	fsm.SetConfigObserver(func(section string, body json.RawMessage) { seen = append(seen, section+"="+string(body)) })

	applyConfig(t, fsm, `{"a":{}}`, ConfigAbsent)
	applyConfig(t, fsm, `{"b":{}}`, ConfigAbsent) // stale: section exists now
	rec, ok, err := fsm.ConfigSection("cloud_pools")
	if err != nil || !ok || string(rec.Body) != `{"a":{}}` {
		t.Fatalf("stale precondition overwrote: %s %v %v", rec.Body, ok, err)
	}
	applyConfig(t, fsm, `{"c":{}}`, ConfigBodyHash(json.RawMessage(`{"a":{}}`)))
	applyConfig(t, fsm, `{"d":{}}`, "") // no precondition: written
	rec, _, _ = fsm.ConfigSection("cloud_pools")
	if string(rec.Body) != `{"d":{}}` {
		t.Fatalf("body = %s", rec.Body)
	}
	want := []string{`cloud_pools={"a":{}}`, `cloud_pools={"c":{}}`, `cloud_pools={"d":{}}`}
	if len(seen) != len(want) {
		t.Fatalf("observer saw %v, want %v", seen, want)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("observer saw %v, want %v", seen, want)
		}
	}
}
