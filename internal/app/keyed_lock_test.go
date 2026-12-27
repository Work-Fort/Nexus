// SPDX-License-Identifier: Apache-2.0
package app

import (
	"sync"
	"testing"
)

func TestKeyedLockMapReleasesEntries(t *testing.T) {
	var m keyedLockMap
	var wg sync.WaitGroup
	counter := 0
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := m.lock("a")
			counter++
			unlock()
		}()
	}
	wg.Wait()
	if counter != 50 {
		t.Fatalf("counter %d", counter)
	}
	if n := m.size(); n != 0 {
		t.Fatalf("%d lock entries left after every unlock", n)
	}
	for i := 0; i < 1000; i++ {
		m.lock(string(rune('a'+i%26)) + string(rune(i)))()
	}
	if n := m.size(); n != 0 {
		t.Fatalf("%d lock entries leaked", n)
	}
}
