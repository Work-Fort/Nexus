package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeMachines(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "machines.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadMachines(t *testing.T) {
	m, err := LoadMachines(writeMachines(t, "default: b\nmachines:\n  - {name: a, url: \"http://a:1/\"}\n  - {name: b, url: \"http://b:2\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Machines) != 2 || m.Machines[0].URL != "http://a:1" {
		t.Fatalf("got %+v", m)
	}
	if d, _ := m.DefaultMachine(); d.Name != "b" {
		t.Fatalf("default %v", d)
	}
	if m, err := LoadMachines(filepath.Join(t.TempDir(), "none.yaml")); err != nil || len(m.Machines) != 0 {
		t.Fatalf("a missing file is an empty list: %v %v", m, err)
	}
	for _, bad := range []string{
		"machines: [{name: Bad, url: http://x}]",
		"machines: [{name: all, url: http://x}]",
		"machines: [{name: a, url: ftp://x}]",
		"machines: [{name: a, url: http://x}, {name: a, url: http://y}]",
		"default: z\nmachines: [{name: a, url: http://x}]",
		"machines: [{name: a, url: http://x, extra: 1}]",
	} {
		if _, err := LoadMachines(writeMachines(t, bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestResolveOrder(t *testing.T) {
	m := &Machines{Default: "b", Machines: []Machine{{Name: "a", URL: "http://a"}, {Name: "b", URL: "http://b"}}}
	cases := []struct {
		s    Selection
		want string
		fail string
	}{
		{Selection{URLFlag: "http://flag/"}, "http://flag", ""},
		{Selection{URLFlag: "http://flag", MachineArg: "a"}, "", "not both"},
		{Selection{MachineArg: "a", EnvURL: "http://env"}, "http://a", ""},
		{Selection{EnvURL: "http://env/"}, "http://env", ""},
		{Selection{ConfigURL: "http://cfg"}, "http://b", ""},
		{Selection{MachineArg: "zz"}, "", "known: a, b"},
		{Selection{MachineArg: "all"}, "", "list, status"},
	}
	for _, c := range cases {
		got, err := m.Resolve(c.s)
		if c.fail != "" {
			if err == nil || !strings.Contains(err.Error(), c.fail) {
				t.Errorf("%+v: err %v, want %q", c.s, err, c.fail)
			}
			continue
		}
		if err != nil || got.URL != c.want {
			t.Errorf("%+v: %v %v, want %s", c.s, got, err, c.want)
		}
	}
	empty := &Machines{}
	if got, _ := empty.Resolve(Selection{ConfigURL: "http://cfg/"}); got.URL != "http://cfg" {
		t.Errorf("single-machine fallback: %v", got)
	}
}

func TestFanOutKeepsDownMachineAsResult(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"ok":1}`)) }))
	defer up.Close()
	dead := httptest.NewServer(nil)
	deadURL := dead.URL
	dead.Close()
	res := FanOut(context.Background(), []Machine{{Name: "up", URL: up.URL}, {Name: "dead", URL: deadURL}}, "/v1/queue", 3*time.Second)
	if len(res) != 2 || res[0].Err != nil || string(res[0].Body) != `{"ok":1}` || res[1].Err == nil || res[1].Machine.Name != "dead" {
		t.Fatalf("got %+v", res)
	}
}
