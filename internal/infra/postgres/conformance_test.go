// SPDX-License-Identifier: Apache-2.0
package postgres_test

import (
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/storetest"
)

// TestConformance runs the shared store suite against PostgreSQL. Each
// subtest gets its own schema; without a postgres:// NEXUS_DB it skips (see
// testDSN).
func TestConformance(t *testing.T) {
	testDSN(t) // skip early, once, when there is no database
	storetest.RunAll(t, func(t *testing.T) storetest.Store {
		return openTestStore(t)
	})
}

// TestKeyedConformance runs the keyed store suite against PostgreSQL.
func TestKeyedConformance(t *testing.T) {
	testDSN(t)
	storetest.RunKeyed(t, func(t *testing.T) domain.KeyedStore { return openTestStore(t) })
}

// TestDriveCredentialConformance runs the drive credential suite against
// PostgreSQL.
func TestDriveCredentialConformance(t *testing.T) {
	testDSN(t)
	storetest.RunDriveCredentials(t, func(t *testing.T) domain.DriveCredentialStore { return openTestStore(t) })
}

func TestExecTokenConformance(t *testing.T) {
	storetest.RunExecTokens(t, func(t *testing.T) domain.ExecTokenStore { return openTestStore(t) })
}
