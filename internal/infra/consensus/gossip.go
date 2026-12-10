// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"encoding/json"
	"maps"
	"net/http"
	"sync"
)

// GossipRecord holds one timestamped LWW entry in the observational CRDT store.
type GossipRecord struct {
	Key       string          `json:"key"`
	Value     json.RawMessage `json:"value"`
	Timestamp int64           `json:"timestamp"`
	NodeID    string          `json:"node_id"`
}

// GossipSnapshot exchanges LWW observational records (inventory, links, caches, images)
// and per-node monotonic G-Counters (ledger_counters).
type GossipSnapshot struct {
	Entries  map[string]GossipRecord      `json:"entries,omitempty"`
	Counters map[string]map[string]uint64 `json:"counters,omitempty"`
}

// ObservationalStore implements a convergent LWW-Map + G-Counter CRDT store.
type ObservationalStore struct {
	mu       sync.RWMutex
	entries  map[string]GossipRecord
	counters map[string]map[string]uint64
}

// NewObservationalStore creates an empty ObservationalStore.
func NewObservationalStore() *ObservationalStore {
	return &ObservationalStore{
		entries:  make(map[string]GossipRecord),
		counters: make(map[string]map[string]uint64),
	}
}

func recordWins(a, b GossipRecord) bool {
	if a.Timestamp != b.Timestamp {
		return a.Timestamp > b.Timestamp
	}
	return a.NodeID > b.NodeID
}

// Set updates key with timestamped LWW semantics; deterministic tie-break uses NodeID.
func (s *ObservationalStore) Set(key string, value any, timestamp int64, nodeID string) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	rec := GossipRecord{Key: key, Value: raw, Timestamp: timestamp, NodeID: nodeID}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.entries[key]; !ok || recordWins(rec, cur) {
		s.entries[key] = rec
	}
	return nil
}

// IncCounter increments a per-counter, per-node monotonic G-Counter slot.
func (s *ObservationalStore) IncCounter(counterName, nodeID string, delta uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.counters[counterName] == nil {
		s.counters[counterName] = make(map[string]uint64)
	}
	s.counters[counterName][nodeID] += delta
}

// CounterTotal returns the sum across all nodes for counterName.
func (s *ObservationalStore) CounterTotal(counterName string) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var sum uint64
	for _, v := range s.counters[counterName] {
		sum += v
	}
	return sum
}

// Merge applies remote state using commutative, associative, idempotent CRDT join semantics.
func (s *ObservationalStore) Merge(remote GossipSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, rec := range remote.Entries {
		if cur, ok := s.entries[k]; !ok || recordWins(rec, cur) {
			cp := rec
			cp.Value = append([]byte(nil), rec.Value...)
			s.entries[k] = cp
		}
	}
	for counterName, nodes := range remote.Counters {
		if s.counters[counterName] == nil {
			s.counters[counterName] = make(map[string]uint64)
		}
		for nodeID, val := range nodes {
			if val > s.counters[counterName][nodeID] {
				s.counters[counterName][nodeID] = val
			}
		}
	}
}

// Snapshot returns a deep copy safe for network serialization or comparison.
func (s *ObservationalStore) Snapshot() GossipSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := GossipSnapshot{
		Entries:  make(map[string]GossipRecord, len(s.entries)),
		Counters: make(map[string]map[string]uint64, len(s.counters)),
	}
	for k, v := range s.entries {
		cp := v
		cp.Value = append([]byte(nil), v.Value...)
		out.Entries[k] = cp
	}
	for k, m := range s.counters {
		out.Counters[k] = maps.Clone(m)
	}
	return out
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
