// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// A tier change is written with synchronous=FULL (durable at commit), and
// the store goes back to its normal setting for everything else.
func TestUpdateDriveTierIsDurableAndRestoresSync(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "nexus.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := s.CreateDrive(ctx, &domain.Drive{ID: "drv-1", Name: "data", SizeBytes: 1 << 20, MountPath: "/d", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}

	if err := s.UpdateDriveTier(ctx, "drv-1", domain.DriveTierCold, now); err != nil {
		t.Fatal(err)
	}
	var after int
	if err := s.db.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != 1 {
		t.Fatalf("synchronous after a tier update = %d, want 1 (NORMAL)", after)
	}
	d, err := s.GetDrive(ctx, "drv-1")
	if err != nil {
		t.Fatal(err)
	}
	if d.Tier != domain.DriveTierCold {
		t.Fatalf("tier = %q, want cold", d.Tier)
	}
	if err := s.UpdateDriveTier(ctx, "missing", domain.DriveTierHot, now); err == nil {
		t.Fatal("update of a missing drive succeeded")
	}
	if err := s.db.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&after); err != nil || after != 1 {
		t.Fatalf("synchronous after a failed tier update = %d (%v), want 1", after, err)
	}
}
