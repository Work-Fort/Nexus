package domain_test

import (
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

func TestContainerName(t *testing.T) {
	e := testkit.Engine()
	for id, want := range map[string]string{
		"job1":         "nexus-engine-job1",
		"My Job/2":     "nexus-engine-My-Job-2",
		"--":           "nexus-engine-job",
		"a.b_c-d":      "nexus-engine-a.b_c-d",
		"ünï":          "nexus-engine-n",
		"job; rm -rf ": "nexus-engine-job-rm--rf",
	} {
		got := e.ContainerName(id)
		if got != want {
			t.Errorf("ContainerName(%q) = %q, want %q", id, got, want)
		}
		if !domain.ValidContainerName(got) {
			t.Errorf("%q is not a valid container name", got)
		}
	}
	long := e.ContainerName(strings.Repeat("x", 200))
	if len(long) > 63 || !domain.ValidContainerName(long) {
		t.Errorf("a long id gives %q (%d)", long, len(long))
	}
	e.ContainerPrefix = "bench"
	if got := e.ContainerName("j"); got != "bench-j" {
		t.Errorf("prefix: %q", got)
	}
	if testkit.Engine().StopSeconds() != 30 || (&domain.EngineSettings{StopTimeoutS: 7}).StopSeconds() != 7 {
		t.Error("the stop timeout defaults to 30 and takes the setting")
	}
}

func TestSplitContainers(t *testing.T) {
	p := testkit.Policy(8080)
	owned, look := p.SplitContainers([]domain.EngineContainer{
		{Name: "nexus-engine-a", Image: "localhost/llamacpp-test:t1", Engine: "llama-server", Job: "a", Running: true},
		{Name: "nexus-engine-old", Image: "localhost/llamacpp-test:t0"}, // no label, our prefix
		{Name: "hand-made", Image: "localhost/llamacpp-test:t2", Running: true},
		{Name: "tagged-elsewhere", Image: "registry.example:5000/other/image:1"},
		{Name: "labelled-by-hand", Image: "alpine", Engine: "llama-server"},
		{Name: "unrelated", Image: "alpine"},
	})
	names := func(l []domain.EngineContainer) string {
		var n []string
		for _, c := range l {
			n = append(n, c.Name)
		}
		return strings.Join(n, ",")
	}
	if got := names(owned); got != "nexus-engine-a,nexus-engine-old,labelled-by-hand" {
		t.Errorf("owned: %s", got)
	}
	if got := names(look); got != "hand-made" {
		t.Errorf("lookalikes (reported, never removed): %s", got)
	}
}

func TestContainerSettingsValidate(t *testing.T) {
	for name, tc := range map[string]struct {
		prefix string
		stop   int
		bad    string
	}{
		"defaults":      {"", 0, ""},
		"ok":            {"bench", 600, ""},
		"stop too big":  {"", 601, "stop_timeout_s"},
		"stop negative": {"", -1, "stop_timeout_s"},
		"bad prefix":    {"Bad Prefix", 0, "container_prefix"},
		"one letter":    {"x", 0, "container_prefix"},
	} {
		e := testkit.Engine()
		e.ContainerPrefix, e.StopTimeoutS = tc.prefix, tc.stop
		err := e.Validate()
		switch {
		case tc.bad == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.bad != "" && (err == nil || !strings.Contains(err.Error(), tc.bad)):
			t.Errorf("%s: want an error naming %s, got %v", name, tc.bad, err)
		}
	}
}

// The daemon's name goes into the container's labels right after the job's, and an empty name
// changes nothing.
func TestWithInstanceLabel(t *testing.T) {
	argv := []string{"podman", "run", "--rm", "--name", "n", "--label", "nexus.engine=e", "--label", "nexus.job=j", "img"}
	got := strings.Join(domain.WithInstanceLabel(argv, "box-1"), " ")
	if want := "podman run --rm --name n --label nexus.engine=e --label nexus.job=j --label nexus.instance=box-1 img"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got := strings.Join(domain.WithInstanceLabel(argv, ""), " "); got != strings.Join(argv, " ") {
		t.Errorf("an empty instance changed the line: %q", got)
	}
}
