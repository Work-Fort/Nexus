// SPDX-License-Identifier: Apache-2.0
package vmguard

import (
	"net/http"
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// Reassigning a VM's owner is never forwarded for a caller without node:admin
// over every VM: the peer would see this host, a cluster peer, not the caller.
func TestOwnerRouteNeedsNodeAdmin(t *testing.T) {
	r := ParseRoute(http.MethodPut, "/v1/vms/web/owner")
	if r.kind != routeRemote || !slices.Equal(r.caps, []string{auth.CapNodeAdmin}) {
		t.Fatalf("route = %+v, want remote node:admin", r)
	}
}
