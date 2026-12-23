// SPDX-License-Identifier: Apache-2.0
package vmguard

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// A forwarded rollback runs on the peer as the trusted host, which can't
// check vm:launch on the drive's VMs for the caller, so the caller needs
// both drive:create and vm:launch without a vm_scope.
func TestForwardedDriveRollbackNeedsUnscopedVMLaunch(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["both"], "capabilities": ["drive:create", "vm:launch"]},
		{"principals": ["drives"], "capabilities": ["drive:create"]},
		{"principals": ["scoped"], "capabilities": ["drive:create"]},
		{"principals": ["scoped"], "capabilities": ["vm:launch"], "vm_scope": {"tags": ["agent"]}}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	authorize := func(who, method, path string) *Refusal {
		r := httptest.NewRequest(method, path, nil)
		c := Caller{Principal: auth.Principal{Subject: who, AuthMethod: "apikey"}, Policy: pe}
		_, refusal := Authorize(r, c, Peer{}, path)
		return refusal
	}
	if refusal := authorize("both", http.MethodPost, "/v1/drive-snapshots/s1/rollback"); refusal != nil {
		t.Errorf("unscoped drive:create and vm:launch: refused %+v", refusal)
	}
	for _, who := range []string{"drives", "scoped"} {
		if refusal := authorize(who, http.MethodPost, "/v1/drive-snapshots/s1/rollback"); refusal == nil || refusal.Status != http.StatusForbidden {
			t.Errorf("%s: rollback forwarded: %+v", who, refusal)
		}
		// Restoring as a new drive touches no VM.
		if refusal := authorize(who, http.MethodPost, "/v1/drive-snapshots/s1/restore"); refusal != nil {
			t.Errorf("%s: restore refused %+v", who, refusal)
		}
	}
}
