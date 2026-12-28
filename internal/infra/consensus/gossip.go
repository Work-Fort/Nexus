// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"encoding/json"
	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"net/http"
)

// GossipRecord holds one timestamped LWW entry in the observational CRDT store.
type GossipRecord = rootdomain.GossipRecord

// GossipSnapshot exchanges LWW observational records (inventory, links, caches, images)
// and per-node monotonic G-Counters (ledger_counters).
type GossipSnapshot = rootdomain.GossipSnapshot

// ObservationalStore is the domain's LWW-Map + G-Counter CRDT store served over HTTP.
type ObservationalStore struct {
	*rootdomain.ObservationalStore
}

// NewObservationalStore creates an empty ObservationalStore.
func NewObservationalStore() *ObservationalStore {
	return &ObservationalStore{ObservationalStore: rootdomain.NewObservationalStore()}
}

// Handler serves `GET /v1/gossip/state` and `POST /v1/gossip/merge`.
func (s *ObservationalStore) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/gossip/state", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		_ = json.NewEncoder(w).Encode(s.Snapshot())
	})
	mux.HandleFunc("/v1/gossip/merge", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var snap GossipSnapshot
		if err := json.NewDecoder(r.Body).Decode(&snap); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.Merge(snap)
		_ = json.NewEncoder(w).Encode(s.Snapshot())
	})
	return mux
}
