package cmd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func labeledServer(t *testing.T, name, labels string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"machine":"` + name + `","installed":"baseline","counts":{},"labels":` + labels + `}`))
	}))
	t.Cleanup(s.Close)
	return s
}

func TestSelectorSelection(t *testing.T) {
	head := labeledServer(t, "head-box", `{"role":"head"}`)
	p1 := labeledServer(t, "periph-box", `{"role":"peripheral"}`)
	p2 := labeledServer(t, "spare-box", `{"role":"peripheral","link":"eth"}`)
	yaml := "default: head\nmachines:\n  - {name: head, url: " + head.URL + "}\n  - {name: periph, url: " + p1.URL + "}\n  - {name: spare, url: " + p2.URL + "}\n"
	env := map[string]string{"machines": yaml}
	for _, c := range []struct {
		args []string
		want []string
		not  []string
	}{
		{[]string{"-l", "role=head", "status"}, []string{"head  "}, []string{"periph", "spare"}},
		{[]string{"--selector", "role=peripheral", "status"}, []string{"periph", "spare"}, []string{"head"}},
		{[]string{"-l", "role!=head,link", "status"}, []string{"spare"}, []string{"periph", "head"}},
		{[]string{"status", "-l", "role=peripheral,!link"}, []string{"periph"}, []string{"spare", "head"}},
		{[]string{"-l", "role in (head,peripheral)", "machines"}, []string{"head", "periph", "spare"}, nil},
		{[]string{"-l", "link=eth", "machines"}, []string{"spare", "link=eth,role=peripheral"}, []string{"periph "}},
	} {
		out, err := runRoot(t, env, c.args...)
		if err != nil {
			t.Errorf("%v: %v\n%s", c.args, err, out)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%v: missing %q:\n%s", c.args, w, out)
			}
		}
		for _, w := range c.not {
			if strings.Contains(out, w) {
				t.Errorf("%v: unexpected %q:\n%s", c.args, w, out)
			}
		}
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-l", "role=nothing", "status"}, `no machine matches selector "role=nothing" (machines: head [role=head], periph [role=peripheral], spare [link=eth,role=peripheral])`},
		{[]string{"-l", "role=peripheral", "cancel", "x"}, "matches 2 machines (periph, spare)"},
		{[]string{"-l", "role=peripheral", "status", "some-job"}, "matches 2 machines (periph, spare)"},
		{[]string{"-l", "role=head", "--machine", "head", "status"}, "not both"},
		{[]string{"-l", "role=head", "--url", head.URL, "status"}, "not both"},
		{[]string{"-l", "role in (", "status"}, "position"},
		{[]string{"-l", "role=head", "mcp"}, "does not apply to the mcp bridge"},
	} {
		_, err := runRoot(t, env, c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: err %v, want %q", c.args, err, c.want)
		}
	}
	if _, err := runRoot(t, map[string]string{}, "-l", "role=head", "status"); err == nil || !strings.Contains(err.Error(), "needs machines.yaml") {
		t.Errorf("no machines.yaml: %v", err)
	}
}
