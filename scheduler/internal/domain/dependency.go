package domain

import (
	"encoding/json"
	"fmt"
	"strings"
)

// start_after: a job may name jobs that must be done before it runs. The queue passes it over
// while any of them is not finished, and cancels it (CodeDependencyFailed) when one ends failed
// or cancelled; that cascades to the jobs that wait for it.

// MaxStartAfter is the most jobs one job may wait for.
const MaxStartAfter = 50

// Dependency is one job of a start_after list with where it stands now. When the job named
// was requeued, ID is still the one that was named and Latest is the newest attempt, whose
// state is the one shown.
type Dependency struct {
	ID     string   `json:"id"`
	State  JobState `json:"state"`
	Latest string   `json:"latest,omitempty"`
}

// parseStartAfter checks the start_after list: ids of valid form, no repeats, not the job's
// own id (when it names one).
func parseStartAfter(raw json.RawMessage, self string) ([]string, []string) {
	var ids []string
	if json.Unmarshal(raw, &ids) != nil || len(ids) == 0 || len(ids) > MaxStartAfter {
		return nil, []string{fmt.Sprintf("start_after: a list of 1 to %d job ids", MaxStartAfter)}
	}
	var errs []string
	seen := map[string]bool{}
	for _, id := range ids {
		switch {
		case !ValidID(id):
			errs = append(errs, "start_after: "+ctrlRE.ReplaceAllString(id, "?")+" is not a job id")
		case seen[id]:
			errs = append(errs, "start_after: "+id+" is listed twice")
		case id == self:
			errs = append(errs, "start_after: a job cannot wait for itself ("+id+")")
		}
		seen[id] = true
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return ids, nil
}

// StartAfterCycle looks for a cycle that a job id waiting for deps would close: it follows
// each dependency's own start_after (afterOf) and returns the ids on the path, from id back to
// id, or nil when there is none.
func StartAfterCycle(id string, deps []string, afterOf func(string) []string) []string {
	visited := map[string]bool{}
	var walk func(cur string, path []string) []string
	walk = func(cur string, path []string) []string {
		path = append(path, cur)
		if cur == id {
			return path
		}
		if visited[cur] {
			return nil
		}
		visited[cur] = true
		for _, next := range afterOf(cur) {
			if p := walk(next, path); p != nil {
				return p
			}
		}
		return nil
	}
	for _, d := range deps {
		if p := walk(d, []string{id}); p != nil {
			return p
		}
	}
	return nil
}

// CycleText writes a cycle path as "a -> b -> a".
func CycleText(path []string) string { return strings.Join(path, " -> ") }
