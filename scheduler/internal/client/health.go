package client

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/labels"
)

// HealthRow is one machine's line in "nexus machines" and the MCP machines tool.
type HealthRow struct {
	Name    string `json:"name"`
	URL     string `json:"url,omitempty"`
	Default bool   `json:"default"`
	// Head: machines.yaml marks it the cluster head (add and build go to it by default).
	Head bool `json:"head,omitempty"`
	// Labels: the daemon's own machine.labels laid over the ones machines.yaml gives.
	Labels  map[string]string `json:"labels,omitempty"`
	Health  string            `json:"health"`            // "up" or "down: reason"
	Machine string            `json:"machine,omitempty"` // machine.name as the daemon reports it
	Queue   string            `json:"queue,omitempty"`   // idle, running, paused or halted
	Version string            `json:"version,omitempty"`
	// Job is the job running now, with its step; Pending counts the jobs waiting in the
	// main lane; ReservedFor is the owner a reservation holds the main lane for.
	Job         string `json:"job,omitempty"`
	Pending     int    `json:"pending"`
	ReservedFor string `json:"reserved_for,omitempty"`
	// Builds counts the builds that run (with builds); Memory is what is claimed of the
	// machine's memory (with a memory block).
	Builds int                  `json:"builds,omitempty"`
	Memory *domain.MemoryClaims `json:"memory,omitempty"`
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
	return HealthWithTransport(ctx, ms, def, nil)
}

// HealthWithTransport runs Health using rt (or the default Transport when rt is nil).
func HealthWithTransport(ctx context.Context, ms []Machine, def string, rt http.RoundTripper) []HealthRow {
	res := FanOutWithTransport(ctx, ms, "/v1/queue", 5*time.Second, rt)
	rows := make([]HealthRow, len(res))
	for i, r := range res {
		row := HealthRow{Name: r.Machine.Name, URL: r.Machine.URL, Default: r.Machine.Name == def, Head: r.Machine.Head, Labels: r.Machine.Labels}
		if r.Err != nil {
			row.Health = "down: " + Down(r.Err)
		} else {
			var q struct {
				domain.QueueState
				Reservation *domain.Reservation `json:"reservation"`
			}
			if err := json.Unmarshal(r.Body, &q); err != nil {
				row.Health = "down: the answer is not understood"
			} else {
				row.Health = "up"
				row.Machine = q.Machine
				row.Labels = labels.Merge(r.Machine.Labels, q.Labels)
				row.Queue, row.Job = QueueSummary(q.QueueState)
				row.Version = q.Version
				row.Pending = q.Counts["pending"]
				row.Builds, row.Memory = len(q.Builds), q.Memory
				if q.Reservation != nil {
					row.ReservedFor = q.Reservation.Owner
				}
			}
		}
		rows[i] = row
	}
	return rows
}
