package client

import (
	"encoding/json"
	"fmt"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// MoveLine says in one line what a model move was.
func MoveLine(m domain.ModelMove) string {
	verb := domain.MoveVerb(m)
	if m.Skipped != "" {
		return fmt.Sprintf("%s not %s: %s", m.Unit, verb, m.Skipped)
	}
	s := fmt.Sprintf("%s %s, %s in %.0f s", m.Unit, verb, humanBytes(m.Bytes), m.Seconds)
	if c := m.CopiedBytes; c != nil && *c < m.Bytes {
		if *c == 0 {
			s += ", nothing copied: cold storage held it already"
		} else {
			s += fmt.Sprintf(", %s copied: cold storage held the rest", humanBytes(*c))
		}
	}
	if m.Why != "" {
		s += " (" + m.Why + ")"
	}
	return s
}

// TierLines says in words what a job's models went through: what it prepares now, and each
// model that was retired or staged for it. It returns nothing for a job that moved none.
func TierLines(job []byte) []string {
	var j struct {
		Run struct {
			Staging *domain.Staging    `json:"staging"`
			Moves   []domain.ModelMove `json:"moves"`
		} `json:"run"`
	}
	if json.Unmarshal(job, &j) != nil {
		return nil
	}
	var out []string
	if s := j.Run.Staging; s != nil {
		line := "preparing the models: " + s.Text
		if s.Step != "" {
			line += ", " + s.Step
		}
		if s.Total > 0 {
			line += fmt.Sprintf(" (%s of %s)", humanBytes(s.Done), humanBytes(s.Total))
		}
		out = append(out, line)
	}
	for _, m := range j.Run.Moves {
		out = append(out, "model "+MoveLine(m))
	}
	return out
}
