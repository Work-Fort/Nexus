package client

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
)

func fakeDaemon(t *testing.T, machine string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/jobs", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"total":1,"jobs":[{"id":"job-` + machine + `","owner":"o","state":"done","priority":0,"steps":1,"steps_done":1,"submitted_at":"2026-01-01T00:00:00Z"}]}`))
	})
	mux.HandleFunc("/v1/queue", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"machine":"` + machine + `","installed":"baseline","version":"v1","current_job":"job-` + machine + `","counts":{"pending":2}}`))
	})
	mux.HandleFunc("/v1/resources", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`[]`)) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func deadURL() string {
	s := httptest.NewServer(nil)
	u := s.URL
	s.Close()
	return u
}

func runFleet(t *testing.T, ms []api.Machine, args ...string) (string, error) {
	t.Helper()
	root := &cobra.Command{Use: "nexus", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(Commands(func() string { return "http://unused" }, func() ([]api.Machine, bool) { return ms, true },
		func() *api.Machines { return &api.Machines{Machines: ms} })...)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), err
}

func TestFleetVerbsShowADownMachineAsARow(t *testing.T) {
	a, b := fakeDaemon(t, "head"), fakeDaemon(t, "periph")
	ms := []api.Machine{{Name: "head", URL: a.URL}, {Name: "gone", URL: deadURL()}, {Name: "periph", URL: b.URL}}
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"list"}, []string{"MACHINE", "head", "job-head", "job-periph"}},
		{[]string{"status"}, []string{"MACHINE", "running", "job-periph", "RESERVED FOR"}},
		{[]string{"resources"}, []string{"MACHINE", "(none configured)"}},
	} {
		out, err := runFleet(t, ms, c.args...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", c.args, err, out)
		}
		if !regexp.MustCompile(`gone\s+DOWN\s`).MatchString(out) {
			t.Errorf("%v: no DOWN row for the dead machine:\n%s", c.args, out)
		}
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%v: missing %q:\n%s", c.args, w, out)
			}
		}
	}
}

func TestFleetFailsOnlyWhenEveryMachineIsDown(t *testing.T) {
	ms := []api.Machine{{Name: "x", URL: deadURL()}, {Name: "y", URL: deadURL()}}
	out, err := runFleet(t, ms, "list")
	if err == nil || !regexp.MustCompile(`x\s+DOWN`).MatchString(out) || !regexp.MustCompile(`y\s+DOWN`).MatchString(out) {
		t.Fatalf("err %v\n%s", err, out)
	}
}

func TestFleetJSONAndJobIDRefusal(t *testing.T) {
	a := fakeDaemon(t, "head")
	ms := []api.Machine{{Name: "head", URL: a.URL}, {Name: "gone", URL: deadURL()}}
	out, err := runFleet(t, ms, "list", "--json")
	if err != nil || !strings.Contains(out, `"machine": "head"`) || !strings.Contains(out, `"error"`) || !strings.Contains(out, `"jobs"`) {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := runFleet(t, ms, "status", "some-job"); err == nil || !strings.Contains(err.Error(), "--machine NAME") {
		t.Fatalf("status ID with all: %v", err)
	}
}

func TestMachinesVerbListsHealth(t *testing.T) {
	a := fakeDaemon(t, "head")
	ms := []api.Machine{{Name: "head", URL: a.URL}, {Name: "gone", URL: deadURL()}}
	out, err := runFleet(t, ms, "machines")
	if err != nil || !strings.Contains(out, "up") || !strings.Contains(out, "down: ") || !strings.Contains(out, "running") {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestMachinesVerbShowsLabels(t *testing.T) {
	a := fakeDaemon(t, "head")
	ms := []api.Machine{{Name: "head", URL: a.URL, Labels: map[string]string{"role": "head", "link": "usb4"}}, {Name: "gone", URL: deadURL(), Labels: map[string]string{"role": "periph"}}}
	out, err := runFleet(t, ms, "machines")
	if err != nil || !strings.Contains(out, "LABELS") || !strings.Contains(out, "link=usb4,role=head") || !strings.Contains(out, "role=periph") {
		t.Fatalf("%v\n%s", err, out)
	}
}
