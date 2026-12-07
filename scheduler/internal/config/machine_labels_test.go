package config

import (
	"os"
	"strings"
	"testing"
)

// machine.labels is validated with the Kubernetes rules for keys and values.
func TestMachineLabels(t *testing.T) {
	c := load(t, "listen: 127.0.0.1:8377\nmachine:\n  labels:\n    role: head\n    link: usb4\n    rack: \"\"\n")
	if len(c.Machine.Labels) != 3 || c.Machine.Labels["role"] != "head" || c.Machine.Labels["link"] != "usb4" {
		t.Fatalf("labels %v", c.Machine.Labels)
	}
	if err := validCfg(c).Validate("x.yaml"); err != nil && strings.Contains(err.Error(), "labels") {
		t.Errorf("good labels refused: %v", err)
	}
	for _, bad := range []struct{ key, val, want string }{
		{"role", "has space", `label "role"`},
		{"-role", "x", "label key"},
		{"role", strings.Repeat("a", 64), "longer than 63"},
		{strings.Repeat("k", 64), "x", "longer than 63"},
		{"a b", "x", "label key"},
	} {
		c := validCfg(load(t, "listen: 127.0.0.1:8377\n"))
		c.Machine.Labels = map[string]string{bad.key: bad.val}
		err := c.Validate("x.yaml")
		if err == nil || !strings.Contains(err.Error(), "machine.labels") || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%q=%q: %v", bad.key, bad.val, err)
		}
	}
}

// A key with a DNS prefix is read as one key.
func TestMachineLabelsPrefixedKey(t *testing.T) {
	path := t.TempDir() + "/config.yaml"
	if err := osWrite(path, "listen: 127.0.0.1:8377\nmachine:\n  labels:\n    example.com/team: x\n"); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil || c.Machine.Labels["example.com/team"] != "x" {
		t.Fatalf("%v %v", c.Machine.Labels, err)
	}
}

func osWrite(p, s string) error { return os.WriteFile(p, []byte(s), 0o600) }
