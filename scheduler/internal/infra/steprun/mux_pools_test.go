// SPDX-License-Identifier: Apache-2.0
package steprun

import (
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/cloud/cloudfake"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestMuxUpdatePoolsLive(t *testing.T) {
	var mu sync.Mutex
	builds := map[string]int{}
	factory := func(name string, _ *domain.CloudPool) (CloudBackend, bool) {
		mu.Lock()
		builds[name]++
		mu.Unlock()
		if name == "broken" {
			return CloudBackend{}, false
		}
		return CloudBackend{Runtime: cloudfake.NewRuntime(name), Store: cloudfake.NewStore()}, true
	}
	m := &Mux{}
	defer m.Close()
	if got := m.UpdatePools(nil, factory, "c"); len(got) != 0 || m.RemoteFor("cloud:a") != nil {
		t.Fatalf("empty pools brokered %v", got)
	}

	// a pool added later (a replicated PUT) is brokered at once
	got := m.UpdatePools(domain.CloudPools{"a": {MaxConcurrent: 1}, "broken": {}}, factory, "c")
	if len(got) != 1 || got[0] != "a" {
		t.Fatalf("brokered = %v", got)
	}
	first := m.RemoteFor("cloud:a")
	if first == nil || first.MaxConcurrent != 1 {
		t.Fatalf("runner a = %+v", first)
	}
	if _, _, err := m.remoteFor("cloud:broken"); err == nil {
		t.Fatal("an unbuildable pool must stay unbrokered")
	}

	// an unchanged definition keeps its runner
	m.UpdatePools(domain.CloudPools{"a": {MaxConcurrent: 1}}, factory, "c")
	if m.RemoteFor("cloud:a") != first || builds["a"] != 1 {
		t.Fatalf("unchanged pool rebuilt (builds=%d)", builds["a"])
	}

	// a changed definition swaps in a new runner; the old one is retired, not closed
	m.UpdatePools(domain.CloudPools{"a": {MaxConcurrent: 4}}, factory, "c")
	second := m.RemoteFor("cloud:a")
	if second == first || second.MaxConcurrent != 4 {
		t.Fatalf("changed pool not rebuilt: %+v", second)
	}
	if len(m.retired) != 1 || m.retired[0] != first {
		t.Fatalf("retired = %v", m.retired)
	}

	// a removed pool is no longer brokered
	m.UpdatePools(domain.CloudPools{}, factory, "c")
	if m.RemoteFor("cloud:a") != nil || len(m.retired) != 2 {
		t.Fatalf("removed pool still brokered (retired=%d)", len(m.retired))
	}
}

func TestMuxUpdatePoolsConcurrentReads(t *testing.T) {
	factory := func(name string, _ *domain.CloudPool) (CloudBackend, bool) {
		return CloudBackend{Runtime: cloudfake.NewRuntime(name), Store: cloudfake.NewStore()}, true
	}
	m := &Mux{}
	defer m.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			m.UpdatePools(domain.CloudPools{"a": {MaxConcurrent: i % 3}}, factory, "c")
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_ = m.CloudProvider("cloud:a")
		}
	}()
	wg.Wait()
}
