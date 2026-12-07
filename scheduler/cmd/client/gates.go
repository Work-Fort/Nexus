package client

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// GateLines says what a job's CEL gates are and what they gave: one line for its start_when
// (and why it waits, while it does), and one for each skip_when and pass_when of a step with
// the result it recorded. job is the answer of GET /v1/jobs/ID. It returns nothing for a job
// without gates.
func GateLines(job []byte) []string { return gateLinesAt(job, time.Local) }

func gateLinesAt(job []byte, loc *time.Location) []string {
	var j struct {
		Spec struct {
			StartWhen string `json:"start_when"`
			Steps     []struct {
				SkipWhen string `json:"skip_when"`
				PassWhen string `json:"pass_when"`
			} `json:"steps"`
		} `json:"spec"`
		Run struct {
			Steps []struct {
				Name       string `json:"name"`
				SkipResult string `json:"skip_result"`
				PassResult string `json:"pass_result"`
			} `json:"steps"`
		} `json:"run"`
		Dependencies []struct {
			ID     string `json:"id"`
			State  string `json:"state"`
			Latest string `json:"latest"`
		} `json:"dependencies"`
		DependencyWait string `json:"dependency_wait"`
		StartWait      *struct {
			Since time.Time `json:"since"`
			Error string    `json:"error"`
		} `json:"start_wait"`
	}
	if json.Unmarshal(job, &j) != nil {
		return nil
	}
	var out []string
	if len(j.Dependencies) > 0 {
		parts := make([]string, len(j.Dependencies))
		for i, d := range j.Dependencies {
			parts[i] = d.ID + " " + d.State
			if d.Latest != "" {
				parts[i] = d.ID + " requeued as " + d.Latest + " " + d.State
			}
		}
		line := "start_after: " + strings.Join(parts, ", ")
		if j.DependencyWait != "" {
			line += " · " + j.DependencyWait
		}
		out = append(out, line)
	}
	if j.Spec.StartWhen != "" {
		line := "start_when: " + j.Spec.StartWhen
		if w := j.StartWait; w != nil {
			line += " · waiting since " + w.Since.In(loc).Format("15:04")
			if w.Error != "" {
				line += " (it could not be evaluated: " + w.Error + ")"
			} else {
				line += " (it is false)"
			}
		}
		out = append(out, line)
	}
	gate := func(name, kind, expr, result string) {
		if expr == "" {
			return
		}
		if result == "" {
			result = "not evaluated"
		}
		out = append(out, fmt.Sprintf("step %s %s: %s → %s", name, kind, expr, result))
	}
	for i, s := range j.Spec.Steps {
		name := fmt.Sprintf("%d", i+1)
		var skip, pass string
		if i < len(j.Run.Steps) {
			name, skip, pass = j.Run.Steps[i].Name, j.Run.Steps[i].SkipResult, j.Run.Steps[i].PassResult
		}
		gate(strings.TrimSpace(name), "skip_when", s.SkipWhen, skip)
		gate(strings.TrimSpace(name), "pass_when", s.PassWhen, pass)
	}
	return out
}
