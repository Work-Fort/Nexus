// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"net/http"
	"slices"
	"testing"
)

// Operator configuration reads are node:admin only: the any-capability read rule must not let a
// job-only (build:submit) or other unrelated client read them.
func TestConfigRoutesNeedNodeAdmin(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPut, http.MethodPost, http.MethodDelete} {
		for _, path := range []string{"/v1/config", "/v1/config/", "/v1/config/tools", "/v1/config/engines/x",
			"/v1/config/peers", "/v1/config/builds", "/v1/config/cloud_pools", "/v1/config/import"} {
			caps, anyRead := capabilitiesForHTTP(method, path)
			if anyRead || !slices.Equal(caps, []string{CapNodeAdmin}) {
				t.Errorf("%s %s = %v (any read %v), want node:admin only", method, path, caps, anyRead)
			}
		}
	}

	pe, err := ParsePolicy([]byte(`{"nexus": [
		{"principals": ["jobonly"], "capabilities": ["build:submit"]},
		{"principals": ["delegate"], "capabilities": ["build:profile"]},
		{"principals": ["admin"], "capabilities": ["node:admin"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	key := func(s string) Principal { return Principal{Subject: s, AuthMethod: "apikey"} }
	for _, c := range []struct {
		who                   Principal
		config, profile, jobs bool
	}{
		{key("jobonly"), false, false, true},
		{key("unrelated"), false, false, false},
		{key("delegate"), false, true, true},
		{key("admin"), true, true, true},
		{Principal{Subject: "loopback", AuthMethod: "loopback"}, true, true, true},
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			if ok, why := pe.Evaluate(c.who, method, "/v1/config"); ok != c.config {
				t.Errorf("%s /v1/config as %s = %v (%s), want %v", method, c.who.Subject, ok, why, c.config)
			}
			if ok, why := pe.Evaluate(c.who, method, "/v1/config/peers"); ok != c.config {
				t.Errorf("%s /v1/config/peers as %s = %v (%s), want %v", method, c.who.Subject, ok, why, c.config)
			}
			if ok, why := pe.Evaluate(c.who, method, "/v1/config/builds/profiles"); ok != c.profile {
				t.Errorf("%s profiles as %s = %v (%s), want %v", method, c.who.Subject, ok, why, c.profile)
			}
			if ok, why := pe.Evaluate(c.who, method, "/v1/jobs/job_1"); ok != c.jobs {
				t.Errorf("%s own job as %s = %v (%s), want %v", method, c.who.Subject, ok, why, c.jobs)
			}
		}
		if got := pe.GrantsAnyCapability(c.who, CapNodeAdmin); got != c.config {
			t.Errorf("GrantsAnyCapability(%s, node:admin) = %v, want %v", c.who.Subject, got, c.config)
		}
	}
	var none *PolicyEngine
	if !none.GrantsAnyCapability(key("anyone"), CapNodeAdmin) {
		t.Error("no policy: want every capability granted")
	}
}
