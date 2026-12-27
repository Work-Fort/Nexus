// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tailscale/hujson"
)

// AssertionTest is one entry of a policy document's top-level "tests" array, the shared
// workfort.policy.v1 AssertionTest: a concrete principal, an optional VM resource, and the
// capabilities it must and must not hold. resource takes "owner" and "tags" (comma-separated);
// when set, each capability must also cover that VM under the principal's vm_scope.
type AssertionTest struct {
	Name      string            `json:"name"`
	Principal string            `json:"principal"`
	Resource  map[string]string `json:"resource"`
	Allow     []string          `json:"allow"`
	Deny      []string          `json:"deny"`
}

// ErrAssertionFailed marks a policy whose embedded assertion tests do not hold.
var ErrAssertionFailed = errors.New("policy assertion test failed")

// RunAssertionTests runs the "tests" array of raw against e (raw parsed). It returns nil when
// there are none or all pass, and an error naming the first failures otherwise.
func RunAssertionTests(raw []byte, e *PolicyEngine) error {
	std, err := hujson.Standardize(append([]byte(nil), raw...))
	if err != nil {
		return fmt.Errorf("parse hujson policy: %w", err)
	}
	var top struct {
		Tests []AssertionTest `json:"tests"`
	}
	if err := json.Unmarshal(std, &top); err != nil {
		return fmt.Errorf("decode policy tests: %w", err)
	}
	var failures []string
	for i, tc := range top.Tests {
		label := fmt.Sprintf("tests[%d]", i)
		if tc.Name != "" {
			label += " " + strconvQuote(tc.Name)
		}
		who := strings.TrimSpace(tc.Principal)
		if who == "" {
			return fmt.Errorf("%s: principal is empty", label)
		}
		owner, tags, err := assertionResource(tc.Resource)
		if err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		p := assertionPrincipal(who)
		holds := func(perm string) bool {
			if ok, _ := e.CheckCapability(p, perm); !ok {
				return false
			}
			if tc.Resource == nil {
				return true
			}
			return e.VMActionAccess(p, perm).Allows(owner, tags)
		}
		for _, perm := range tc.Allow {
			if !holds(perm) {
				failures = append(failures, fmt.Sprintf("%s: %s should be allowed %s", label, who, perm))
			}
		}
		for _, perm := range tc.Deny {
			if holds(perm) {
				failures = append(failures, fmt.Sprintf("%s: %s should be denied %s", label, who, perm))
			}
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("%w: %s", ErrAssertionFailed, strings.Join(failures, "; "))
	}
	return nil
}

// assertionPrincipal builds the principal a test names. "oidc:<sub>" is a person
// authenticated by OIDC with the provider-assigned subject, so the policy's oidc:
// rules match it and "owner: self" compares against the bare sub, as for a real
// token. Any other name is an agent or peer by name.
func assertionPrincipal(who string) Principal {
	if strings.HasPrefix(who, OIDCIdentityPrefix) {
		return Principal{Subject: strings.TrimPrefix(who, OIDCIdentityPrefix), AuthMethod: "oidc", SubjectClaim: "sub"}
	}
	p := Principal{Subject: who, AuthMethod: "apikey"}
	if strings.Contains(who, "@") {
		p.Email = who
	}
	return p
}

func assertionResource(res map[string]string) (string, []string, error) {
	var tags []string
	for k, v := range res {
		switch k {
		case "owner":
		case "tags":
			for _, t := range strings.Split(v, ",") {
				if t = strings.TrimSpace(t); t != "" {
					tags = append(tags, t)
				}
			}
		default:
			return "", nil, fmt.Errorf("unknown resource key %q (want owner or tags)", k)
		}
	}
	slices.Sort(tags)
	return strings.TrimSpace(res["owner"]), tags, nil
}

func strconvQuote(s string) string { b, _ := json.Marshal(s); return string(b) }
