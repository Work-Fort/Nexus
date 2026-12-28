// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// DriveCredentialFactory returns a new, empty drive credential store.
type DriveCredentialFactory func(t *testing.T) domain.DriveCredentialStore

// RunDriveCredentials checks a DriveCredentialStore: creation and replay,
// lookup, update and listing.
func RunDriveCredentials(t *testing.T, newStore DriveCredentialFactory) {
	t.Helper()
	ctx := context.Background()
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	// e1 credentials use the named issuer profile "app"; others the default.
	cred := func(drive, enrollment string, created time.Time) *domain.DriveCredential {
		profile := ""
		if enrollment == "e1" {
			profile = "app"
		}
		return &domain.DriveCredential{DriveID: drive, EnrollmentID: enrollment, NodeID: "n1", PrincipalID: "p1",
			IssuerProfile: profile, IdempotencyKey: "k1", RequestHash: "h1", Status: domain.DriveCredentialPending,
			CreatedAt: created, UpdatedAt: created}
	}
	create := func(t *testing.T, s domain.DriveCredentialStore, c *domain.DriveCredential) {
		t.Helper()
		if got, err := s.CreateDriveCredential(ctx, c); err != nil || got != nil {
			t.Fatalf("create = %+v, %v", got, err)
		}
	}
	check := func(t *testing.T, got, want *domain.DriveCredential) {
		t.Helper()
		g, w := *got, *want
		for _, p := range [][2]*time.Time{
			{&g.NotBefore, &w.NotBefore}, {&g.NotAfter, &w.NotAfter}, {&g.LastRenewedAt, &w.LastRenewedAt},
			{&g.CreatedAt, &w.CreatedAt}, {&g.UpdatedAt, &w.UpdatedAt},
		} {
			if !p[0].Equal(*p[1]) || p[0].IsZero() != p[1].IsZero() {
				t.Fatalf("time = %v, want %v (record %+v)", *p[0], *p[1], got)
			}
			*p[0], *p[1] = time.Time{}, time.Time{}
		}
		if g != w {
			t.Fatalf("record = %+v, want %+v", g, w)
		}
	}

	t.Run("CreateReplay", func(t *testing.T) {
		s := newStore(t)
		first := cred("d1", "e1", base)
		create(t, s, first)
		second := cred("d1", "e1", base.Add(time.Hour))
		second.RequestHash = "h2"
		got, err := s.CreateDriveCredential(ctx, second)
		if err != nil || got == nil {
			t.Fatalf("replay = %+v, %v", got, err)
		}
		check(t, got, first)
		stored, err := s.GetDriveCredential(ctx, "d1", "e1")
		if err != nil {
			t.Fatal(err)
		}
		check(t, stored, first)
	})
	t.Run("NotFound", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.GetDriveCredential(ctx, "d1", "e1"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("get: %v", err)
		}
		if err := s.UpdateDriveCredential(ctx, cred("d1", "e1", base)); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("update: %v", err)
		}
	})
	t.Run("Update", func(t *testing.T) {
		s := newStore(t)
		c := cred("d1", "e1", base)
		create(t, s, c)
		c.Status = domain.DriveCredentialEnrolled
		c.CSRFingerprint, c.CSRPEM = "fp", "csr"
		c.CertSerial, c.CertSHA256 = "01", "sha"
		c.NotBefore, c.NotAfter = base.Add(time.Minute), base.Add(24*time.Hour)
		c.LastRenewedAt, c.UpdatedAt = base.Add(time.Hour), base.Add(2*time.Hour)
		if err := s.UpdateDriveCredential(ctx, c); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetDriveCredential(ctx, "d1", "e1")
		if err != nil {
			t.Fatal(err)
		}
		check(t, got, c)
	})
	t.Run("List", func(t *testing.T) {
		s := newStore(t)
		create(t, s, cred("d2", "e1", base.Add(time.Second)))
		create(t, s, cred("d1", "e2", base.Add(2*time.Second)))
		create(t, s, cred("d1", "e1", base))
		for drive, want := range map[string][]string{
			"":   {"d1/e1", "d2/e1", "d1/e2"},
			"d1": {"d1/e1", "d1/e2"},
			"d3": nil,
		} {
			list, err := s.ListDriveCredentials(ctx, drive)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, c := range list {
				got = append(got, c.DriveID+"/"+c.EnrollmentID)
				if want := cred(c.DriveID, c.EnrollmentID, base).IssuerProfile; c.IssuerProfile != want {
					t.Fatalf("%s/%s issuer profile = %q, want %q", c.DriveID, c.EnrollmentID, c.IssuerProfile, want)
				}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("list %q = %v, want %v", drive, got, want)
			}
		}
	})
}
