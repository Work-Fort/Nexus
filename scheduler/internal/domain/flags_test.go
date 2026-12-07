package domain_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func flagPolicy(tool domain.Tool) *domain.Policy {
	tool.Argv = []string{"replay"}
	return &domain.Policy{Tools: map[string]domain.Tool{"replay": tool}, ServerBaseURL: "http://localhost:8080",
		DefaultTopic: "t", DefaultGuards: domain.Guards{MinMemAvailableGiB: 6, StepTimeoutMin: 60, JobTimeoutMin: 120}}
}

// check parses a job with one step of the tool and returns the problems, joined.
func check(t *testing.T, p *domain.Policy, args ...string) string {
	t.Helper()
	a, _ := json.Marshal(args)
	_, err := domain.ParseJob([]byte(`{"owner":"o","steps":[{"tool":"replay","args":`+string(a)+`}]}`), p)
	if err == nil {
		return ""
	}
	var v *domain.ValidationError
	if !errors.As(err, &v) {
		t.Fatalf("not a validation error: %v", err)
	}
	return strings.Join(v.Problems, "; ")
}

func kept(t *testing.T, p *domain.Policy, args ...string) string {
	t.Helper()
	a, _ := json.Marshal(args)
	job, err := domain.ParseJob([]byte(`{"owner":"o","steps":[{"tool":"replay","args":`+string(a)+`}]}`), p)
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return strings.Join(job.Steps[0].Args, " ")
}

// With the tool's flags listed, a job's flag is resolved as the tool's parser would.
func TestFlagsResolvedAgainstTheToolsList(t *testing.T) {
	p := flagPolicy(domain.Tool{
		Flags:  []string{"--model", "--models", "--model-label", "--reps", "--out", "--base-url", "--verbose"},
		Forbid: []string{"--models"}, Inject: map[string]string{"--out": domain.InjectOut, "--base-url": domain.InjectBaseURL},
		Restrict: map[string][]string{"--model-label": {"qwen", "deepseek"}},
	})
	// --model is a flag of its own beside the forbidden --models and the restricted --model-label
	if got := kept(t, p, "--model", "qwen3.8-27b", "--model-label", "qwen", "--reps=2"); got != "--model qwen3.8-27b --model-label qwen --reps=2" {
		t.Errorf("kept %q", got)
	}
	if got := kept(t, p, "--model=x", "--model-l", "deepseek", "--verb"); got != "--model=x --model-l deepseek --verb" {
		t.Errorf("unique abbreviations: kept %q", got)
	}
	for _, c := range []struct {
		want string
		args []string
	}{
		{"--mod is ambiguous: it abbreviates --model and --model-label and --models", []string{"--mod", "x", "--model-label", "qwen"}},
		{"--models is forbidden", []string{"--models", "/x.json", "--model-label", "qwen"}},
		{"--models is forbidden", []string{"--models=/x.json", "--model-label", "qwen"}},
		{"--model-label must be one of qwen, deepseek", []string{"--model-l", "other"}},
		{"--model-label must be one of qwen, deepseek", []string{"--model-label=other"}},
		{"--model-label must be given", []string{"--model", "x"}},
		{"--ou abbreviates --out, which is set by the queue", []string{"--ou", "/tmp/x", "--model-label", "qwen"}},
		{"--out is set by the queue", []string{"--out=/tmp/x", "--model-label", "qwen"}},
		{"--base-url may only name the configured server", []string{"--base", "http://elsewhere:1", "--model-label", "qwen"}},
		{"--nonsense is not a flag of this tool", []string{"--nonsense", "--model-label", "qwen"}},
		{"a flag is not a flag of this tool", []string{"--bad flag text", "--model-label", "qwen"}},
	} {
		if got := check(t, p, c.args...); !strings.Contains(got, c.want) {
			t.Errorf("%v: got %q, want %q", c.args, got, c.want)
		}
	}
	// the server's own address may be named, also abbreviated; the queue adds the flag itself
	if got := kept(t, p, "--base", "http://localhost:8080", "--model-label", "qwen"); got != "--model-label qwen" {
		t.Errorf("kept %q", got)
	}
}

// Without the list the rule stays cautious: an abbreviation of a reserved flag is refused,
// unless it is an exact name in the allow list.
func TestFlagsWithoutAListStayCautious(t *testing.T) {
	tool := domain.Tool{Forbid: []string{"--models", "--model-label"}, Inject: map[string]string{"--out": domain.InjectOut}}
	p := flagPolicy(tool)
	got := check(t, p, "--model", "qwen3.8-27b")
	if !strings.Contains(got, "--model is a prefix of --model-label, which is forbidden") || !strings.Contains(got, "list the tool's flags (flags) or this one (allow)") {
		t.Errorf("the refusal does not say which rule fired: %q", got)
	}
	if got := check(t, p, "--o", "/x"); !strings.Contains(got, "--o is a prefix of --out, which is set by the queue") {
		t.Errorf("an injected flag abbreviated: %q", got)
	}
	if got := kept(t, p, "--anything", "1"); got != "--anything 1" {
		t.Errorf("an unrelated flag: %q", got)
	}

	tool.Allow = []string{"--model"}
	p = flagPolicy(tool)
	if got := kept(t, p, "--model", "qwen3.8-27b", "--model=x"); got != "--model qwen3.8-27b --model=x" {
		t.Errorf("the allowed flag: %q", got)
	}
	for _, args := range [][]string{{"--mod", "x"}, {"--models", "x"}, {"--model-l", "x"}, {"--model-label=x"}, {"--out", "x"}, {"--ou=x"}} {
		if got := check(t, p, args...); got == "" {
			t.Errorf("%v was accepted", args)
		}
	}
	// allow cannot open a reserved flag
	tool.Allow = []string{"--models", "--out"}
	p = flagPolicy(tool)
	for _, args := range [][]string{{"--models", "x"}, {"--out", "x"}} {
		if got := check(t, p, args...); got == "" {
			t.Errorf("%v was accepted through the allow list", args)
		}
	}
}
