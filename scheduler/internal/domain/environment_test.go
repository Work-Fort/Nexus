package domain_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// container is the text of the [Container] section of a unit.
func container(unit string) string {
	from := strings.Index(unit, "\n[Container]\n")
	if from < 0 {
		return ""
	}
	rest := unit[from+1:]
	if next := strings.Index(rest[len("[Container]\n"):], "\n["); next >= 0 {
		return rest[:len("[Container]\n")+next]
	}
	return rest
}

func TestEnvironmentValidation(t *testing.T) {
	p := testkit.Policy(8080)
	for _, ok := range []string{
		`{"environment":{"GUFO_LOG":"debug","OMP_NUM_THREADS":"8"}}`,
		`{"environment":{"GUFO_EMPTY":""}}`,
		`{"environment":{"GUFO_PATH":"/models/a.gguf:/models/b.gguf,x=1+2"}}`,
		`{"environment":{"OMP_NUM_THREADS":null}}`,
	} {
		if _, err := serverOf(t, p, ok); err != nil {
			t.Errorf("%s was refused: %v", ok, err)
		}
	}
	for what, server := range map[string]string{
		"a name the configuration does not allow": `{"environment":{"PATH":"/usr/bin"}}`,
		"a name that is not a variable name":      `{"environment":{"GUFO-LOG":"debug"}}`,
		"a name with a line break":                `{"environment":{"GUFO_LOG\nExecStart":"x"}}`,
		"a value with a space":                    `{"environment":{"GUFO_LOG":"a b"}}`,
		"a value with quotes":                     `{"environment":{"GUFO_LOG":"\"x\""}}`,
		"a value with a dollar sign":              `{"environment":{"GUFO_LOG":"$HOME"}}`,
		"a value with a backslash":                `{"environment":{"GUFO_LOG":"a\\b"}}`,
		"a value with a line break":               `{"environment":{"GUFO_LOG":"a\nb"}}`,
		"a value of 257 characters":               `{"environment":{"GUFO_LOG":"` + strings.Repeat("a", 257) + `"}}`,
		"an integer value":                        `{"environment":{"GUFO_LOG":1}}`,
		"a list value":                            `{"environment":{"GUFO_LOG":["x"]}}`,
		"a list instead of a map":                 `{"environment":["GUFO_LOG=x"]}`,
	} {
		if _, err := serverOf(t, p, server); !errors.Is(err, domain.ErrInvalidJob) {
			t.Errorf("%s was accepted (%v)", what, err)
		}
	}
	// the names are the configuration's, anchored as a whole
	narrow := testkit.Policy(8080)
	narrow.EnvironmentNames = []string{`GUFO_LOG`}
	if _, err := serverOf(t, narrow, `{"environment":{"GUFO_LOG_X":"1"}}`); !errors.Is(err, domain.ErrInvalidJob) {
		t.Error("a name that only starts with an allowed pattern was accepted")
	}
	// the feature is off by default: no environment at all is refused, null included
	off := testkit.Policy(8080)
	off.EnvironmentNames = nil
	for _, server := range []string{`{"environment":{"GUFO_LOG":"debug"}}`, `{"environment":{"GUFO_LOG":null}}`} {
		if _, err := serverOf(t, off, server); !errors.Is(err, domain.ErrInvalidJob) || !strings.Contains(err.Error(), "limits.environment_names is empty") {
			t.Errorf("%s with the feature disabled: %v", server, err)
		}
	}
}

func TestEnvironmentRendersSortedInContainer(t *testing.T) {
	p := testkit.Policy(8080)
	base, _ := testkit.Baseline(t)
	spec, err := serverOf(t, p, `{"environment":{"OMP_NUM_THREADS":"8","GUFO_LOG":"debug"}}`)
	if err != nil {
		t.Fatal(err)
	}
	unit, err := domain.RenderUnit(base, spec)
	if err != nil {
		t.Fatal(err)
	}
	c := container(unit)
	i, j := strings.Index(c, "Environment=GUFO_LOG=debug\n"), strings.Index(c, "Environment=OMP_NUM_THREADS=8\n")
	if i < 0 || j < 0 || i > j {
		t.Fatalf("the variables are not in [Container], sorted by name:\n%s", c)
	}
	if strings.Count(unit, "Environment=") != 2 {
		t.Errorf("unexpected Environment lines:\n%s", unit)
	}
	if !strings.Contains(domain.UnifiedDiff(base, unit), "+") {
		t.Error("the diff does not show the new lines")
	}
	if sum, err := domain.SummarizeUnit(unit); err != nil || sum.Sessions != 4 {
		t.Errorf("the rendered unit no longer summarizes: %+v %v", sum, err)
	}

	// a variable the baseline sets is replaced in place, and null removes it
	withOld := strings.Replace(base, "ContainerName=gufo-inference-server\n", "ContainerName=gufo-inference-server\nEnvironment=GUFO_LOG=info\nEnvironment=GUFO_GONE=1\n", 1)
	spec, err = serverOf(t, p, `{"environment":{"GUFO_LOG":"debug","GUFO_GONE":null,"OMP_NUM_THREADS":"4"}}`)
	if err != nil {
		t.Fatal(err)
	}
	unit, err = domain.RenderUnit(withOld, spec)
	if err != nil {
		t.Fatal(err)
	}
	c = container(unit)
	if strings.Contains(c, "GUFO_GONE") || strings.Contains(c, "GUFO_LOG=info") || !strings.Contains(c, "\nEnvironment=GUFO_LOG=debug\n") || !strings.Contains(c, "\nEnvironment=OMP_NUM_THREADS=4\n") {
		t.Errorf("replace and remove:\n%s", c)
	}
	if strings.Index(c, "Environment=GUFO_LOG=debug") > strings.Index(c, "Environment=OMP_NUM_THREADS=4") {
		t.Errorf("a new variable is not after the baseline's:\n%s", c)
	}
	// a null edit for a variable the baseline lacks changes nothing
	spec, _ = serverOf(t, p, `{"environment":{"GUFO_GONE":null}}`)
	if unit, err = domain.RenderUnit(base, spec); err != nil || unit != base {
		t.Errorf("removing a variable the unit lacks changed the unit: %v", err)
	}

	// a unit without the section cannot take a variable
	noContainer := strings.Replace(base, "\n[Container]\n", "\n[Other]\n", 1)
	spec, _ = serverOf(t, p, `{"environment":{"GUFO_LOG":"debug"}}`)
	if _, err := domain.RenderUnit(noContainer, spec); err == nil || !strings.Contains(err.Error(), "no [Container] section") {
		t.Errorf("a unit without [Container]: %v", err)
	}
}

func TestEnvironmentIsPartOfIdentity(t *testing.T) {
	p := testkit.Policy(8080)
	key := func(server string) string {
		s, err := serverOf(t, p, server)
		if err != nil {
			t.Fatalf("%s: %v", server, err)
		}
		return s.Key()
	}
	plain := key(`{"flags":{"--sessions":"6"}}`)
	a := key(`{"flags":{"--sessions":"6"},"environment":{"GUFO_LOG":"debug"}}`)
	if a == plain {
		t.Error("an environment variable does not change the configuration's identity")
	}
	if key(`{"flags":{"--sessions":"6"},"environment":{"GUFO_LOG":"info"}}`) == a {
		t.Error("a different value does not change the identity")
	}
	if key(`{"environment":{"GUFO_LOG":"debug","OMP_NUM_THREADS":"8"}}`) != key(`{"environment":{"OMP_NUM_THREADS":"8","GUFO_LOG":"debug"}}`) {
		t.Error("the same environment, written in another order, changes the identity")
	}
	if key(`{"environment":{"GUFO_LOG":"debug"}}`) != key(`{"environment":{"GUFO_LOG":"debug"}}`) {
		t.Error("the same environment gets a restart")
	}
	// it survives being stored, null edits included
	spec, err := serverOf(t, p, `{"environment":{"GUFO_LOG":"debug","OMP_NUM_THREADS":null}}`)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(spec)
	var back domain.ServerSpec
	if err := json.Unmarshal(b, &back); err != nil || back.Key() != spec.Key() || back.Environment["OMP_NUM_THREADS"] != (domain.FlagEdit{Remove: true}) {
		t.Errorf("round trip: %s %v", b, err)
	}
}
