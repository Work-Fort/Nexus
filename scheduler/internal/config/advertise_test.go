// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func TestAdvertisedTarget(t *testing.T) {
	for _, tc := range []struct {
		name, addr string
		listen     []string
		mtls       []string
		want       string
	}{
		{name: "unset", listen: []string{"0.0.0.0:8377"}, mtls: []string{"0.0.0.0:8443"}, want: ""},
		{name: "mtls port", addr: "node-a.example.net", listen: []string{"0.0.0.0:8377"}, mtls: []string{"0.0.0.0:8443", "[::]:9443"}, want: "node-a.example.net:8443"},
		{name: "listen port without mtls", addr: "10.0.0.5", listen: []string{"127.0.0.1:8377"}, want: "10.0.0.5:8377"},
		{name: "ipv6", addr: "fd00::5", listen: []string{"[::]:8377"}, mtls: []string{"[::]:8443"}, want: "[fd00::5]:8443"},
		{name: "bracketed ipv6", addr: "[fd00::5]", mtls: []string{"[::]:8443"}, want: "[fd00::5]:8443"},
	} {
		c := &Config{AdvertiseAddress: tc.addr, Listen: tc.listen, MTLSListen: tc.mtls}
		if got := c.AdvertisedTarget(); got != tc.want {
			t.Errorf("%s: AdvertisedTarget() = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestValidateAdvertiseAddress(t *testing.T) {
	for _, ok := range []string{"", "node-a.example.net", "10.0.0.5", "fd00::5", "[fd00::5]"} {
		c := &Config{Listen: []string{"127.0.0.1:8377"}, AdvertiseAddress: ok}
		if err := c.ValidateListen(); err != nil {
			t.Errorf("advertise_address %q: %v", ok, err)
		}
	}
	for _, bad := range []string{"node-a.example.net:8443", "10.0.0.5:8443", "http://node-a", "a b"} {
		c := &Config{Listen: []string{"127.0.0.1:8377"}, AdvertiseAddress: bad}
		if err := c.ValidateListen(); err == nil || !strings.Contains(err.Error(), "advertise_address") {
			t.Errorf("advertise_address %q: err %v, want refusal", bad, err)
		}
	}
}
