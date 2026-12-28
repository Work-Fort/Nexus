// SPDX-License-Identifier: Apache-2.0
package auth

import "github.com/Work-Fort/Nexus/internal/domain"

// RunsAsExempt reports whether p is never refused for being the identity that
// runs in a VM: the local host and cluster peers. A client certificate without
// the agent suffix counts as a peer. Unlike a vm_scope, this does not depend on
// the policy, so that every agent is covered, also one the policy lets act on
// all VMs.
func RunsAsExempt(p Principal) bool { return domain.RunsAsExempt(p) }

// RunsIn reports whether p is the identity that runs in a VM whose runs_as is
// runsAs; see domain.RunsIn.
func RunsIn(p Principal, runsAs string) bool { return domain.RunsIn(p, runsAs) }
