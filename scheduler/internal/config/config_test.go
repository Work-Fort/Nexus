package config

import "testing"

func TestListenAddress(t *testing.T) {
	for addr, want := range map[string]struct{ ok, loopback bool }{
		"127.0.0.1:8377":  {true, true},
		"localhost:8377":  {true, true},
		"[::1]:8377":      {true, true},
		"192.0.2.10:8377": {true, false}, // one routable address: allowed, and flagged as open
		"0.0.0.0:8377":    {false, false},
		"[::]:8377":       {false, false},
		":8377":           {false, false},
		"8377":            {false, false},
	} {
		c := &Config{Listen: addr}
		if err := c.ValidateListen(); (err == nil) != want.ok {
			t.Errorf("%s: %v", addr, err)
		}
		if want.ok && c.Loopback() != want.loopback {
			t.Errorf("%s: loopback = %t", addr, c.Loopback())
		}
	}
}
