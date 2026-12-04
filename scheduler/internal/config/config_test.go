package config

import "testing"

func TestListenAddress(t *testing.T) {
	for addr, ok := range map[string]bool{
		"127.0.0.1:8377":  true,
		"localhost:8377":  true,
		"[::1]:8377":      true,
		"192.0.2.10:8377": true,
		"0.0.0.0:8377":    true,
		"[::]:8377":       true,
		":8377":           true,
		"8377":            false,
	} {
		c := &Config{Listen: []string{addr}}
		if err := c.ValidateListen(); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
}
