package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

func TestParseStateDoc(t *testing.T) {
	p := testkit.Policy(8080)
	desc, server, err := domain.ParseStateDoc([]byte(`{"description":"  serving, eight slots ","server":{"flags":{"--sessions":8},"image_tag":"0.35.0"}}`), p)
	if err != nil || desc != "serving, eight slots" || server.ImageTag != "0.35.0" || server.Flags["--sessions"].Value != "8" || server.Baseline {
		t.Fatalf("%q %+v %v", desc, server, err)
	}
	if _, server, err := domain.ParseStateDoc([]byte(`{"server":"baseline"}`), p); err != nil || !server.Baseline {
		t.Errorf("a state without edits: %+v %v", server, err)
	}
	// the rules are those of a job's server block, with the same policy
	for what, doc := range map[string]string{
		"a protected flag":     `{"server":{"flags":{"--host":"0.0.0.0"}}}`,
		"a flag name":          `{"server":{"flags":{"sessions":"8"}}}`,
		"a value with a space": `{"server":{"flags":{"--sessions":"8 9"}}}`,
		"a volume outside":     `{"server":{"volumes":{"../x":"/x"}}}`,
		"an image tag":         `{"server":{"image_tag":"0.35"}}`,
		"another key":          `{"server":{"exec":"x"}}`,
		"no server":            `{"description":"x"}`,
		"a long description":   `{"description":"` + strings.Repeat("x", 201) + `","server":"baseline"}`,
		"a tab in it":          `{"description":"a\tb","server":"baseline"}`,
		"not an object":        `[1]`,
		"an unknown field":     `{"server":"baseline","priority":3}`,
	} {
		if _, _, err := domain.ParseStateDoc([]byte(doc), p); !errors.Is(err, domain.ErrInvalidJob) {
			t.Errorf("%s was accepted (%v)", what, err)
		}
	}
	for _, name := range []string{"", "a b", "a/b", strings.Repeat("n", 49), "x.status"} {
		if domain.ValidStateName(name) {
			t.Errorf("name %q was accepted", name)
		}
	}
	if !domain.ValidStateName("serving-8.v2_a") {
		t.Error("a plain name was refused")
	}
}

func TestParseSeed(t *testing.T) {
	p := testkit.Policy(8080)
	states, def, err := domain.ParseSeed([]byte(`{"states":[{"name":"a","description":"one","server":{"flags":{"--sessions":"8"}}},{"name":"b","server":"baseline"}],"default":"a"}`), p)
	if err != nil || len(states) != 2 || def == nil || *def != "a" || states[0].Description != "one" {
		t.Fatalf("%+v %v %v", states, def, err)
	}
	// the hash is the content: the same content gives the same hash, any change another
	again, _, _ := domain.ParseSeed([]byte(`{"states":[{"server":{"flags":{"--sessions":"8"}},"description":"one","name":"a"}]}`), p)
	other, _, _ := domain.ParseSeed([]byte(`{"states":[{"name":"a","description":"one","server":{"flags":{"--sessions":"9"}}}]}`), p)
	if states[0].Hash() != again[0].Hash() || states[0].Hash() == other[0].Hash() || len(states[0].Hash()) != 64 {
		t.Error("the seed hash does not follow the content")
	}
	if _, def, err := domain.ParseSeed([]byte(`{"states":[]}`), p); err != nil || def != nil {
		t.Errorf("an empty seed: %v %v", def, err)
	}
	var v *domain.ValidationError
	_, _, err = domain.ParseSeed([]byte(`{"states":[{"name":"a","server":{"flags":{"--port":"1"}}},{"name":"a","server":"baseline"},{"name":"no good","server":"baseline"}],"default":"not here!"}`), p)
	if !errors.As(err, &v) || len(v.Problems) != 4 {
		t.Errorf("problems: %v", err)
	}
	for _, problem := range v.Problems {
		if strings.Contains(problem, "no good") || strings.Contains(problem, "not here") {
			t.Errorf("a problem repeats text that is not an id: %s", problem)
		}
	}
}

// A state's refusal speaks of a state, not of a job.
func TestStateErrorsSpeakOfAState(t *testing.T) {
	p := &domain.Policy{ProtectedFlags: []string{"--port"}}
	_, _, err := domain.ParseStateDoc([]byte(`{"server":{"flags":{"--port":"1"}}}`), p)
	var v *domain.ValidationError
	if !errors.As(err, &v) || v.Title() != "invalid state" || !strings.HasPrefix(err.Error(), "invalid state: ") ||
		!strings.Contains(err.Error(), "--port may not be changed by a state") || strings.Contains(err.Error(), "job") {
		t.Errorf("%v", err)
	}
	_, _, err = domain.ParseStateDoc([]byte(`{"server":{"unit":"x"}}`), p)
	if err == nil || !strings.Contains(err.Error(), "a state never supplies a whole unit") {
		t.Errorf("%v", err)
	}
	if _, err := domain.ParseJob([]byte(`{"owner":"o","server":{"flags":{"--port":"1"}},"steps":[]}`), p); err == nil || !strings.HasPrefix(err.Error(), "invalid job: ") || !strings.Contains(err.Error(), "by a job") {
		t.Errorf("a job's refusal: %v", err)
	}
}
