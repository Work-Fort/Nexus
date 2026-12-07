package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func loadListen(t *testing.T, doc string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, nest(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// listen is one host:port or a list of them; the first is the primary and url defaults from it.
func TestListenStringOrList(t *testing.T) {
	cases := []struct {
		name, doc string
		want      []string
		url       string
		err       string
	}{
		{"absent", "", []string{"127.0.0.1:8377"}, "http://127.0.0.1:8377", ""},
		{"empty string", "listen: \"\"\n", []string{"127.0.0.1:8377"}, "http://127.0.0.1:8377", ""},
		{"string", "listen: 192.0.2.10:8377\n", []string{"192.0.2.10:8377"}, "http://192.0.2.10:8377", ""},
		{"list", "listen:\n  - 192.0.2.10:8377\n  - 127.0.0.1:8377\n", []string{"192.0.2.10:8377", "127.0.0.1:8377"}, "http://192.0.2.10:8377", ""},
		{"flow list", "listen: [\"[::1]:8377\", 127.0.0.1:8377]\n", []string{"[::1]:8377", "127.0.0.1:8377"}, "http://[::1]:8377", ""},
		{"url set", "listen: [192.0.2.10:8377, 127.0.0.1:8377]\nurl: http://127.0.0.1:8377\n", []string{"192.0.2.10:8377", "127.0.0.1:8377"}, "http://127.0.0.1:8377", ""},
		{"duplicate", "listen: [127.0.0.1:8377, 192.0.2.10:8377, 127.0.0.1:8377]\n", nil, "", "listen names 127.0.0.1:8377 twice"},
		{"invalid entry", "listen: [127.0.0.1:8377, \"8378\"]\n", nil, "", `listen "8378" must be host:port`},
		{"invalid string", "listen: \"8377\"\n", nil, "", `listen "8377" must be host:port`},
		{"empty list", "listen: []\n", nil, "", "listen is an empty list"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := loadListen(t, tc.doc)
			err := c.ValidateListen()
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("listen %v: want %q, got %v", c.Listen, tc.err, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(c.Listen, tc.want) || c.PrimaryListen() != tc.want[0] || c.URL != tc.url {
				t.Errorf("listen %v, primary %q, url %q", c.Listen, c.PrimaryListen(), c.URL)
			}
		})
	}
}

// The environment still sets the one address, as before.
func TestListenFromEnvironment(t *testing.T) {
	t.Setenv("NEXUS_SCHEDULER__LISTEN", "192.0.2.20:8377")
	c := loadListen(t, "listen: [127.0.0.1:8377, 192.0.2.10:8377]\n")
	if !slices.Equal(c.Listen, []string{"192.0.2.20:8377"}) || c.URL != "http://192.0.2.20:8377" {
		t.Errorf("listen %v, url %q", c.Listen, c.URL)
	}
}
