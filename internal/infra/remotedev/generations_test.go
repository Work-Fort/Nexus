// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"path/filepath"
	"testing"
)

func TestFileGenerationsSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "lease-generation")
	g := NewFileGenerations(path)
	var last uint64
	for i := 0; i < 3; i++ {
		n, err := g.Next()
		if err != nil || n <= last {
			t.Fatalf("next %d after %d: %v", n, last, err)
		}
		last = n
	}
	// A restarted daemon reads the persisted counter.
	n, err := NewFileGenerations(path).Next()
	if err != nil || n <= last {
		t.Fatalf("after restart got %d, want > %d (%v)", n, last, err)
	}
}
