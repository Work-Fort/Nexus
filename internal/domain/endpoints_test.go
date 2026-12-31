// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateEndpoints(t *testing.T) {
	ok := []VMEndpoint{
		{Name: "metrics", Port: 9100, Protocol: "http", Roles: []string{"metrics"}},
		{Name: "ui", Port: 443, Protocol: "https", Roles: []string{"ui", "x.y_z"}, Path: "/"},
		{Name: "app", Port: 5173, Protocol: "http", Roles: []string{"preview"}},
		{Name: "db", Port: 65535, Protocol: "tcp"},
		{Name: "dns", Port: 53, Protocol: "udp"},
	}
	if err := ValidateEndpoints(ok); err != nil {
		t.Fatalf("valid endpoints: %v", err)
	}
	if err := ValidateEndpoints(nil); err != nil {
		t.Fatal(err)
	}
	bad := map[string][]VMEndpoint{
		"port 0":         {{Name: "a", Port: 0, Protocol: "http"}},
		"port too large": {{Name: "a", Port: 65536, Protocol: "http"}},
		"protocol":       {{Name: "a", Port: 1, Protocol: "sctp"}},
		"name":           {{Name: "A_b", Port: 1, Protocol: "http"}},
		"empty name":     {{Name: "", Port: 1, Protocol: "http"}},
		"duplicate":      {{Name: "a", Port: 1, Protocol: "http"}, {Name: "a", Port: 2, Protocol: "http"}},
		"role":           {{Name: "a", Port: 1, Protocol: "http", Roles: []string{"Metrics"}}},
		"duplicate role": {{Name: "a", Port: 1, Protocol: "http", Roles: []string{"ui", "ui"}}},
		"path":           {{Name: "a", Port: 1, Protocol: "http", Path: "metrics"}},
		"path on tcp":    {{Name: "a", Port: 1, Protocol: "tcp", Path: "/m"}},
		"metrics on tcp": {{Name: "a", Port: 1, Protocol: "tcp", Roles: []string{"metrics"}}},
		"preview on tcp": {{Name: "a", Port: 1, Protocol: "tcp", Roles: []string{"preview"}}},
		"preview on tls": {{Name: "a", Port: 1, Protocol: "tls", Roles: []string{"ui", "preview"}}},
	}
	for name, eps := range bad {
		if err := ValidateEndpoints(eps); !errors.Is(err, ErrValidation) {
			t.Errorf("%s: err %v, want ErrValidation", name, err)
		}
	}
	many := make([]VMEndpoint, 33)
	for i := range many {
		many[i] = VMEndpoint{Name: "e" + strings.Repeat("x", i), Port: 1, Protocol: "tcp"}
	}
	if err := ValidateEndpoints(many); !errors.Is(err, ErrValidation) {
		t.Errorf("33 endpoints: %v", err)
	}
	if got := (VMEndpoint{}).MetricsPath(); got != DefaultMetricsPath {
		t.Errorf("default path %q", got)
	}
}

func TestValidateProjectID(t *testing.T) {
	for _, id := range []string{"", "prj_1", "a:b.c-d"} {
		if err := ValidateProjectID(id); err != nil {
			t.Errorf("%q: %v", id, err)
		}
	}
	for _, id := range []string{"-a", "a b", "a/b", strings.Repeat("a", 129)} {
		if err := ValidateProjectID(id); !errors.Is(err, ErrValidation) {
			t.Errorf("%q: %v", id, err)
		}
	}
}
