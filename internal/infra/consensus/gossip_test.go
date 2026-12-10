// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestObservationalStore_CRDTPropertiesAndHTTP(t *testing.T) {
	t.Parallel()
	a := NewObservationalStore()
	b := NewObservationalStore()
	c := NewObservationalStore()

	_ = a.Set("inventory:node1", map[string]int{"gpu": 1}, 10, "node1")
	_ = b.Set("inventory:node1", map[string]int{"gpu": 2}, 20, "node2")
	_ = b.Set("links:n1-n2", map[string]float64{"gbps": 24.8}, 15, "node2")
	_ = c.Set("images:node3", []string{"gufo:v1"}, 12, "node3")

	a.IncCounter("jobs_completed", "node1", 3)
	b.IncCounter("jobs_completed", "node2", 5)
	c.IncCounter("jobs_completed", "node3", 2)

	// Commutative & associative merge: Merge(A, B, C) == Merge(C, B, A).
	ab := NewObservationalStore()
	ab.Merge(a.Snapshot())
	ab.Merge(b.Snapshot())
	ab.Merge(c.Snapshot())

	cba := NewObservationalStore()
	cba.Merge(c.Snapshot())
	cba.Merge(b.Snapshot())
	cba.Merge(a.Snapshot())
	// Repeat merge checks idempotency.
	cba.Merge(a.Snapshot())
	cba.Merge(b.Snapshot())

	if !reflect.DeepEqual(ab.Snapshot(), cba.Snapshot()) {
		t.Fatalf("CRDT convergence failed:\nab=%+v\ncba=%+v", ab.Snapshot(), cba.Snapshot())
	}
	if ab.CounterTotal("jobs_completed") != 10 {
		t.Errorf("CounterTotal = %d, want 10", ab.CounterTotal("jobs_completed"))
	}
	if got := string(ab.Snapshot().Entries["inventory:node1"].Value); got != `{"gpu":2}` {
		t.Errorf("LWW inventory:node1 = %s, want {\"gpu\":2}", got)
	}

	// HTTP /v1/gossip/merge endpoint round-trip.
	srv := httptest.NewServer(c.Handler())
	defer srv.Close()
	payload, _ := json.Marshal(ab.Snapshot())
	resp, err := srv.Client().Post(srv.URL+"/v1/gossip/merge", "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || c.CounterTotal("jobs_completed") != 10 {
		t.Errorf("HTTP gossip merge status=%d total=%d", resp.StatusCode, c.CounterTotal("jobs_completed"))
	}
}
