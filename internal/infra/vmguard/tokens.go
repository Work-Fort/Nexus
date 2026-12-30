// SPDX-License-Identifier: Apache-2.0
package vmguard

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// HeaderExecTokenCaller carries a domain.ExecTokenCaller, as JSON, to the host
// of a VM whose exec tokens are minted or revoked through this one. A host
// believes it only from a cluster peer, and never forwards a client's own.
const HeaderExecTokenCaller = "X-Nexus-Exec-Token-Caller"

// authorizeTokens checks the caller's own rights on the VM whose exec tokens r
// mints or revokes, with or without a policy, and has the VM's host check that
// the caller is the VM's creator, which only that host knows.
func authorizeTokens(r *http.Request, c Caller, peer Peer, route Route) (*Pass, *Refusal) {
	identity := domain.CreatorIdentity(c.Principal)
	if identity == "" {
		return nil, forbidden("exec tokens need an authenticated caller")
	}
	vm, err := lookup(r.Context(), peer, route.ref)
	if err != nil {
		return nil, unreadable(err)
	}
	if vm.ID != route.ref {
		return nil, &Refusal{Status: http.StatusNotFound, Title: "not found", Detail: "exec tokens need the VM's ID, not its name"}
	}
	if c.Policy != nil {
		if !c.Policy.VMLaunchAccess(c.Principal, vm.ID).Allows(vm.Owner, vm.Tags) {
			return nil, forbidden("VM is outside the vm_scope of your vm:launch permission")
		}
		if route.mint && !c.Policy.VMExecAccess(c.Principal, vm.ID).Allows(vm.Owner, vm.Tags) {
			return nil, forbidden("VM is outside the vm_scope of your vm:exec permission")
		}
	}
	if identity == vm.RunsAs || auth.RunsIn(c.Principal, vm.RunsAs) {
		return nil, forbidden("the identity that runs in a VM may not manage its exec tokens")
	}
	caller, err := json.Marshal(domain.ExecTokenCaller{Identity: identity, Owner: vm.Owner, Tags: vm.Tags})
	if err != nil {
		return nil, unreadable(err)
	}
	return &Pass{
		path:        "/v1/vms/" + strings.Join(append([]string{vm.ID}, route.rest...), "/"),
		tokenCaller: string(caller),
	}, nil
}
