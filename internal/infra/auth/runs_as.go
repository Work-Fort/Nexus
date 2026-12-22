// SPDX-License-Identifier: Apache-2.0
package auth

// RunsAsExempt reports whether p is never refused for being the identity that
// runs in a VM: the local host and cluster peers. A client certificate without
// the agent suffix counts as a peer. Unlike a vm_scope, this does not depend on
// the policy, so that every agent is covered, also one the policy lets act on
// all VMs.
func RunsAsExempt(p Principal) bool {
	switch p.AuthMethod {
	case "loopback":
		return p.Subject == "loopback"
	case "peer_token":
		return true
	case "mtls":
		return p.PeerID != ""
	}
	return false
}

// RunsIn reports whether p is the identity that runs in a VM whose runs_as is
// runsAs, and so may not stop, change or delete that VM. The comparison is
// exact. An OIDC person runs in a VM only when runs_as names it as
// "oidc:<subject>", never by a bare name, which belongs to an agent.
func RunsIn(p Principal, runsAs string) bool {
	return runsAs != "" && !RunsAsExempt(p) && p.Identity() == runsAs
}
