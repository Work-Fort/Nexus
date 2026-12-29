// SPDX-License-Identifier: Apache-2.0
package authz

import (
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The service checks the job capabilities by the names the policy engine defines.
func TestJobCapabilityNamesMatchThePolicy(t *testing.T) {
	for _, c := range [][2]string{
		{domain.CapJobDelegatedRead, auth.CapJobDelegatedRead},
		{domain.CapJobAssertProject, auth.CapJobAssertProject},
		{domain.CapJobSubmitProjectPrefix, auth.CapJobSubmitProjectPrefix},
		{domain.CapJobReadProjectPrefix, auth.CapJobReadProjectPrefix},
		{domain.CapJobReadTeamPrefix, auth.CapJobReadTeamPrefix},
	} {
		if c[0] != c[1] {
			t.Errorf("service %q, policy %q", c[0], c[1])
		}
	}
}
