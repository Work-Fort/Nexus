// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

func TestLeaseUntilRevokedAndLongDurations(t *testing.T) {
	s, _, id := lendServer(t)
	path := "/v1/remote-devices/" + id + "/lease"
	resp, body := s.doAs(mtlsCaller("agent-a"), http.MethodPost, path, map[string]any{"until_revoked": true})
	if resp.StatusCode != http.StatusOK || body["until_revoked"] != true || body["expires_at"] != nil {
		t.Fatalf("until_revoked lease: %d %v", resp.StatusCode, body)
	}
	dev, _ := s.mgr.Get(id)
	if dev.Lease == nil || !dev.Lease.UntilRevoked || dev.Lease.ExpiresAt != nil {
		t.Fatalf("lease = %+v", dev.Lease)
	}
	// A deadline beyond int32 seconds, through expires_at, ends until_revoked.
	far := time.Now().Add(100 * 365 * 24 * time.Hour).UTC().Truncate(time.Second)
	resp, body = s.doAs(mtlsCaller("alice"), http.MethodPatch, path, map[string]any{"expires_at": far.Format(time.RFC3339)})
	if resp.StatusCode != http.StatusOK || body["until_revoked"] != nil || body["expires_at"] != far.Format(time.RFC3339) {
		t.Fatalf("far extend: %d %v", resp.StatusCode, body)
	}
	// until_revoked removes the deadline again.
	resp, body = s.doAs(mtlsCaller("alice"), http.MethodPatch, path, map[string]any{"until_revoked": true})
	if resp.StatusCode != http.StatusOK || body["until_revoked"] != true || body["expires_at"] != nil {
		t.Fatalf("until_revoked extend: %d %v", resp.StatusCode, body)
	}
	// It still ends cleanly on unlease.
	if resp, body := s.doAs(mtlsCaller("alice"), http.MethodDelete, path, nil); resp.StatusCode/100 != 2 {
		t.Fatalf("unlease: %d %v", resp.StatusCode, body)
	}
	if dev, _ := s.mgr.Get(id); dev.Lease != nil {
		t.Fatalf("lease after unlease = %+v", dev.Lease)
	}
	// Absent fields (an older sender) keep the finite default, never forever.
	resp, body = s.doAs(mtlsCaller("agent-a"), http.MethodPost, path, nil)
	if resp.StatusCode != http.StatusOK || body["until_revoked"] != nil || body["expires_at"] == nil {
		t.Fatalf("default lease: %d %v", resp.StatusCode, body)
	}
	exp, _ := time.Parse(time.RFC3339, body["expires_at"].(string))
	if d := time.Until(exp); d <= 0 || d > remotedev.DefaultStandaloneTTL+time.Minute {
		t.Fatalf("default lease expires in %v", d)
	}
}

// denyingAuthz denies every check and records them.
type denyingAuthz struct {
	mu     sync.Mutex
	reqs   []domain.RemoteDeviceAuthzRequest
	reason string
}

func (a *denyingAuthz) CheckDeviceUse(_ context.Context, req domain.RemoteDeviceAuthzRequest) (bool, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reqs = append(a.reqs, req)
	return false, a.reason, nil
}

func TestOwnerLendIneligibleRecipientRefused(t *testing.T) {
	for _, reason := range []string{"unknown_principal", "missing_capability"} {
		t.Run(reason, func(t *testing.T) {
			pe, err := auth.ParsePolicy([]byte(`{"nexus": [
				{"principals": ["alice"], "capabilities": ["vm:read"]},
				{"principals": ["agent-a"], "capabilities": ["device:use"]}
			]}`))
			if err != nil {
				t.Fatal(err)
			}
			az := &denyingAuthz{reason: reason}
			s := newRDevServerWith(t, rdevOptions{policy: pe, authz: az})
			s.mgr.SetVMResolver(func(_ context.Context, ref string) (remotedev.VMNetwork, error) {
				return remotedev.VMNetwork{ID: "vm-" + ref, Gateway: "127.0.0.1", Owner: "bob", RunsAs: "agent-bob"}, nil
			})
			s.connect("?owner=alice", "SER1")
			id := deviceID(t, s)
			resp, body := s.doAs(mtlsCaller("alice"), http.MethodPost, "/v1/remote-devices/"+id+"/lease", map[string]any{"vm_id": "phone"})
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("lend to ineligible recipient: %d %v", resp.StatusCode, body)
			}
			// One owner_lend check of the VM's runs_as identity, never the lender.
			if len(az.reqs) != 1 || !az.reqs[0].OwnerLend || az.reqs[0].Principal != "agent-bob" {
				t.Fatalf("authz = %+v", az.reqs)
			}
			// A non-owner's denied standing check is never retried as owner_lend.
			az.reqs = nil
			resp, _ = s.doAs(mtlsCaller("agent-a"), http.MethodPost, "/v1/remote-devices/"+id+"/lease", nil)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("standing denied: %d", resp.StatusCode)
			}
			for _, r := range az.reqs {
				if r.OwnerLend {
					t.Fatalf("denied standing check retried as owner_lend: %+v", az.reqs)
				}
			}
			if dev, _ := s.mgr.Get(id); dev.Lease != nil {
				t.Fatalf("lease = %+v", dev.Lease)
			}
		})
	}
}
