// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/storetest"
)

// TestConformance runs the shared store suite against SQLite: in memory, or in a file for
// the tests that open the same database again.
func TestConformance(t *testing.T) {
	storetest.RunAll(t, func(t *testing.T) func() (storetest.Store, error) {
		path := filepath.Join(t.TempDir(), "nexus.db")
		return func() (storetest.Store, error) { return sqlite.Open(path) }
	})
}
