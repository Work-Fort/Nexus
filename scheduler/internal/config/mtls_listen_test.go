// SPDX-License-Identifier: Apache-2.0
package config

import (
	"slices"
	"strings"
	"testing"
)

const mtlsAuth = "auth:\n  mtls:\n    enabled: true\n    ca_file: /x/ca.crt\n    cert_file: /x/srv.crt\n    key_file: /x/srv.key\n"

func TestMTLSListen(t *testing.T) {
	cases := []struct {
		name, doc string
		want      []string
		err       string
	}{
		{"absent", "", nil, ""},
		{"with mtls", "mtls_listen: 192.0.2.10:8378\n" + mtlsAuth, []string{"192.0.2.10:8378"}, ""},
		{"list", "mtls_listen: [192.0.2.10:8378, \"[::1]:8378\"]\n" + mtlsAuth, []string{"192.0.2.10:8378", "[::1]:8378"}, ""},
		{"needs auth.mtls", "mtls_listen: 192.0.2.10:8378\n", nil, "mtls_listen needs auth.mtls enabled"},
		{"bad entry", "mtls_listen: [\"8378\"]\n" + mtlsAuth, nil, `mtls_listen "8378" must be host:port`},
		{"clashes with listen", "listen: 127.0.0.1:8377\nmtls_listen: 127.0.0.1:8377\n" + mtlsAuth, nil, "listen and mtls_listen name 127.0.0.1:8377 twice"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := loadListen(t, tc.doc)
			err := c.ValidateListen()
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("mtls_listen %v: want %q, got %v", c.MTLSListen, tc.err, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(c.MTLSListen, tc.want) {
				t.Errorf("mtls_listen = %v, want %v", c.MTLSListen, tc.want)
			}
		})
	}
}

func TestMTLSSANSuffixLoads(t *testing.T) {
	c := loadListen(t, mtlsAuth+"    san_suffix: agents.example.net\n")
	if c.Auth == nil || c.Auth.MTLS == nil || c.Auth.MTLS.SANSuffix != "agents.example.net" {
		t.Fatalf("auth.mtls.san_suffix not loaded: %+v", c.Auth)
	}
}
