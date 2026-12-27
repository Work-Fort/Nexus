// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"errors"
	"strings"
	"testing"
)

func TestRunAssertionTests(t *testing.T) {
	const pol = `{
		"groups": {"crew": ["worker"]},
		"nexus": [
			{"principals": ["group:crew"], "vm_scope": {"owner": "self", "tags": ["ci"]}, "capabilities": ["vm:launch"]},
		],
		"tests": [TESTS],
	}`
	cases := map[string]struct {
		tests   string
		wantErr string
	}{
		"none":              {``, ""},
		"plain allow/deny":  {`{"principal": "worker", "allow": ["vm:launch"], "deny": ["node:admin"]}`, ""},
		"own VM":            {`{"principal": "worker", "resource": {"owner": "worker"}, "allow": ["vm:launch"]}`, ""},
		"tagged VM":         {`{"principal": "worker", "resource": {"owner": "x", "tags": "ci, other"}, "allow": ["vm:launch"]}`, ""},
		"other VM denied":   {`{"principal": "worker", "resource": {"owner": "x"}, "deny": ["vm:launch"]}`, ""},
		"failing allow":     {`{"name": "n", "principal": "worker", "allow": ["node:admin"]}`, "should be allowed node:admin"},
		"failing scoped":    {`{"principal": "worker", "resource": {"owner": "x"}, "allow": ["vm:launch"]}`, "should be allowed vm:launch"},
		"failing deny":      {`{"principal": "worker", "deny": ["vm:launch"]}`, "should be denied vm:launch"},
		"no principal":      {`{"allow": ["vm:launch"]}`, "principal is empty"},
		"unknown scope key": {`{"principal": "worker", "resource": {"repo": "x"}, "allow": ["vm:launch"]}`, "unknown resource key"},
	}
	for name, tc := range cases {
		raw := []byte(strings.Replace(pol, "TESTS", tc.tests, 1))
		e, err := ParsePolicy(raw)
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		err = RunAssertionTests(raw, e)
		if tc.wantErr == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.wantErr)
		}
		if strings.HasPrefix(name, "failing") != errors.Is(err, ErrAssertionFailed) {
			t.Errorf("%s: ErrAssertionFailed = %v", name, errors.Is(err, ErrAssertionFailed))
		}
	}
}
