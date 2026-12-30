// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/internal/infra/storetest"
)

func TestConformance(t *testing.T) {
	storetest.RunAll(t, func(t *testing.T) storetest.Store {
		s, err := sqlite.Open(":memory:")
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	})
}

func TestKeyedConformance(t *testing.T) {
	storetest.RunKeyed(t, func(t *testing.T) domain.KeyedStore {
		s, err := sqlite.Open(":memory:")
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	})
}

func TestDriveCredentialConformance(t *testing.T) {
	storetest.RunDriveCredentials(t, func(t *testing.T) domain.DriveCredentialStore {
		s, err := sqlite.Open(":memory:")
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	})
}

func TestExecTokenConformance(t *testing.T) {
	storetest.RunExecTokens(t, func(t *testing.T) domain.ExecTokenStore {
		s, err := sqlite.Open(":memory:")
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	})
}
