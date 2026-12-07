package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func queueServer(t *testing.T, name string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"machine":"` + name + `","installed":"baseline","counts":{}}`))
	}))
	t.Cleanup(s.Close)
	return s
}

func runRoot(t *testing.T, env map[string]string, args ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("XDG_DATA_HOME", dir)
	t.Setenv("NEXUS_SCHEDULER__URL", env["NEXUS_SCHEDULER__URL"])
	if y := env["machines"]; y != "" {
		if err := os.MkdirAll(filepath.Join(dir, "nexus"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "nexus", "machines.yaml"), []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root := newRoot(t)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), err
}

func TestMachineSelection(t *testing.T) {
	head, periph, env := queueServer(t, "head-box"), queueServer(t, "periph-box"), queueServer(t, "env-box")
	yaml := "default: head\nmachines:\n  - {name: head, url: " + head.URL + "}\n  - {name: periph, url: " + periph.URL + "}\n"
	for _, c := range []struct {
		args []string
		env  string
		want string
	}{
		{[]string{"status"}, "", "head-box"},
		{[]string{"--machine", "periph", "status"}, "", "periph-box"},
		{[]string{"status", "--machine", "periph"}, "", "periph-box"},
		{[]string{"--url", periph.URL, "status"}, "", "periph-box"},
		{[]string{"status"}, env.URL, "env-box"},
		{[]string{"--machine", "periph", "status"}, env.URL, "periph-box"},
		{[]string{"--machine", "all", "status"}, "", "periph  "},
	} {
		out, err := runRoot(t, map[string]string{"machines": yaml, "NEXUS_SCHEDULER__URL": c.env}, c.args...)
		if err != nil || !strings.Contains(out, c.want) {
			t.Errorf("%v env=%q: %v\n%s", c.args, c.env, err, out)
		}
	}
}

func TestMachineSelectionRefusals(t *testing.T) {
	head := queueServer(t, "head-box")
	yaml := "machines:\n  - {name: head, url: " + head.URL + "}\n"
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--machine", "nope", "status"}, "no machine"},
		{[]string{"--machine", "all", "cancel", "x"}, "list, status, usage and resources only"},
		{[]string{"--machine", "all", "state", "list"}, "list, status, usage and resources only"},
		{[]string{"--machine", "all", "usage", "intervals"}, "list, status, usage and resources only"},
		{[]string{"--machine", "head", "--url", head.URL, "status"}, "not both"},
	} {
		_, err := runRoot(t, map[string]string{"machines": yaml}, c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
	// no machines.yaml: --machine all has nothing to list; a name is unknown
	if _, err := runRoot(t, map[string]string{}, "--machine", "all", "list"); err == nil || !strings.Contains(err.Error(), "machines.yaml") {
		t.Errorf("all without a list: %v", err)
	}
}
