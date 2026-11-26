package client

import (
	"context"
	"encoding/json"
	"time"

	"nexus/internal/domain"
)

// HealthRow is one machine's line in "nexus machines" and the MCP machines tool.
type HealthRow struct {
	Name    string `json:"name"`
	URL     string `json:"url,omitempty"`
	Default bool   `json:"default"`
	Health  string `json:"health"`            // "up" or "down: reason"
	Machine string `json:"machine,omitempty"` // machine.name as the daemon reports it
	Queue   string `json:"queue,omitempty"`   // idle, running, paused or halted
	Version string `json:"version,omitempty"`
}

// QueueSummary says what a queue is doing: a state word and, when a job runs, its id and step.
func QueueSummary(q domain.QueueState) (state, now string) {
	switch {
	case q.Halted != "":
		state = "halted"
	case q.Paused:
		state = "paused"
	case q.CurrentJob != "":
		state = "running"
	default:
		state = "idle"
	}
	if q.CurrentJob != "" {
		now = q.CurrentJob
		if q.CurrentStep != "" {
			now += " / " + q.CurrentStep
		}
	}
	return state, now
}

// Health asks every machine for its queue, in parallel. A machine that does not answer is a
// row that says down, never an error.
func Health(ctx context.Context, ms []Machine, def string) []HealthRow {
	res := FanOut(ctx, ms, "/v1/queue", 5*time.Second)
	rows := make([]HealthRow, len(res))
	for i, r := range res {
		row := HealthRow{Name: r.Machine.Name, URL: r.Machine.URL, Default: r.Machine.Name == def}
		if r.Err != nil {
			row.Health = "down: " + Down(r.Err)
		} else {
			var q domain.QueueState
			if err := json.Unmarshal(r.Body, &q); err != nil {
				row.Health = "down: the answer is not understood"
			} else {
				row.Health = "up"
				row.Machine = q.Machine
				row.Queue, _ = QueueSummary(q)
				row.Version = q.Version
			}
		}
		rows[i] = row
	}
	return rows
}
