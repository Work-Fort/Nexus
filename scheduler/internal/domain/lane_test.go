package domain_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// laneJob is a job document with the given lane and server (raw JSON, "" leaves it out) and
// one step of the named tool.
func laneJob(lane, server, tool string) []byte {
	doc := map[string]any{"owner": "o", "steps": []any{map[string]any{"tool": tool, "args": []string{"exp1"}}}}
	if lane != "" {
		doc["lane"] = lane
	}
	b, _ := json.Marshal(doc)
	if server == "" {
		return b
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m)
	m["server"] = json.RawMessage(server)
	b, _ = json.Marshal(m)
	return b
}

// problems parses raw and returns the problems it reports ("" when it parses).
func problems(t *testing.T, raw []byte) string {
	t.Helper()
	_, err := domain.ParseJob(raw, testkit.Policy(8080))
	if err == nil {
		return ""
	}
	var ve *domain.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("not a validation error: %v", err)
	}
	return strings.Join(ve.Problems, "\n")
}

func TestLaneValuesAndDefault(t *testing.T) {
	for _, c := range []struct {
		lane, tool, want string
	}{{"", "fake", domain.LaneMain}, {"main", "fake", domain.LaneMain}, {"background", "fetch", domain.LaneBackground}} {
		spec, err := domain.ParseJob(laneJob(c.lane, "", c.tool), testkit.Policy(8080))
		if err != nil {
			t.Fatalf("lane %q: %v", c.lane, err)
		}
		if got := spec.LaneName(); got != c.want {
			t.Errorf("lane %q: got %q, want %q", c.lane, got, c.want)
		}
	}
	if got := problems(t, laneJob("fast", "", "fake")); !strings.Contains(got, `lane: "main" (the default), "background" or "build"`) {
		t.Errorf("unknown lane: %q", got)
	}
}

func TestBackgroundServerRule(t *testing.T) {
	spec, err := domain.ParseJob(laneJob("background", "", "fetch"), testkit.Policy(8080))
	if err != nil {
		t.Fatal(err)
	}
	if !spec.Server.Any || spec.Server.Key() != (domain.ServerSpec{Any: true}).Key() {
		t.Errorf("a background job left without a server has the server any: %+v", spec.Server)
	}
	if _, err := domain.ParseJob(laneJob("background", `"any"`, "fetch"), testkit.Policy(8080)); err != nil {
		t.Errorf(`"any" for a background job: %v`, err)
	}
	for server, want := range map[string]string{
		`"baseline"`: "never touches the model server",
		`"stopped"`:  "never touches the model server",
		`{"flags":{"--cache-ram-bytes":"8589934592"}}`: "never touches the model server",
	} {
		if got := problems(t, laneJob("background", server, "fetch")); !strings.Contains(got, want) {
			t.Errorf("background with %s: %q", server, got)
		}
	}
	if got := problems(t, laneJob("main", `"any"`, "fake")); !strings.Contains(got, `"any" is for background jobs only`) {
		t.Errorf(`"any" for a main job: %q`, got)
	}
	if got := problems(t, laneJob("", `"any"`, "fake")); !strings.Contains(got, `"any" is for background jobs only`) {
		t.Errorf(`"any" without a lane: %q`, got)
	}
}

func TestBackgroundToolAllowlist(t *testing.T) {
	// fake is an allowed tool, but not in background_tools: a background job may not run it
	if got := problems(t, laneJob("background", "", "fake")); !strings.Contains(got, "not in limits.background_tools") {
		t.Errorf("tool outside background_tools: %q", got)
	}
	if got := problems(t, laneJob("background", "", "fetch")); got != "" {
		t.Errorf("tool in background_tools: %q", got)
	}
}

func TestAnyIsItsOwnServerAndRendersTheBaseline(t *testing.T) {
	b, err := json.Marshal(domain.ServerSpec{Any: true})
	if err != nil || string(b) != `"any"` {
		t.Errorf("marshal any: %s %v", b, err)
	}
	baseline, _ := testkit.Baseline(t)
	unit, err := domain.RenderUnit(baseline, domain.ServerSpec{Any: true})
	if err != nil || unit != baseline {
		t.Errorf("any renders the baseline unit unchanged: %v", err)
	}
}

func TestFormatDescribesTheBackgroundLane(t *testing.T) {
	f := domain.DescribeFormat(testkit.Policy(8080))
	if len(f.BackgroundTools) != 1 || f.BackgroundTools[0] != "fetch" || f.BackgroundSlots != 1 {
		t.Errorf("format: background tools %v, slots %d", f.BackgroundTools, f.BackgroundSlots)
	}
	if !strings.Contains(f.Fields["lane"], "background") || !strings.Contains(f.Fields["server"], `"any"`) {
		t.Errorf("format fields do not describe the lane: %q", f.Fields["lane"])
	}
}
