package client

import (
	"encoding/json"
	"strings"
)

// workerBrief is the part of a job summary that says where its lease on a peer's lane stands.
type workerBrief struct {
	Peer     string `json:"peer"`
	State    string `json:"state"`
	Position string `json:"position"`
}

// waitingColumn is the WAITING FOR cell of a job: the resource it waits for; for a job that
// waits for its worker's lane on a peer, whose lane and where it stands; for a peer's lease on
// this machine, whose job it is for.
func waitingColumn(resource, lease string, w *workerBrief) string {
	switch {
	case resource != "":
		return resource
	case lease != "":
		return "lease for " + lease
	case w != nil && w.State == "waiting":
		if w.Position != "" {
			return w.Peer + "'s lane (" + w.Position + ")"
		}
		return w.Peer + "'s lane"
	}
	return ""
}

// WorkerLine is the Worker line of a job on an engine with a worker on another machine, as the job's
// page gives it: the peer, where the lease stands, the lease job on the peer, where it waits, and the
// address the engine reached the worker at. It returns "" for a job without a worker.
func WorkerLine(job []byte) string {
	var j struct {
		Run struct {
			Worker *struct {
				Peer     string `json:"peer"`
				Lease    string `json:"lease"`
				State    string `json:"state"`
				Address  string `json:"address"`
				Position string `json:"position"`
				Error    string `json:"error"`
			} `json:"worker"`
		} `json:"run"`
	}
	if json.Unmarshal(job, &j) != nil || j.Run.Worker == nil {
		return ""
	}
	w := j.Run.Worker
	parts := []string{"worker on " + w.Peer + ": " + w.State}
	if w.Lease != "" {
		parts = append(parts, "lease "+w.Lease)
	}
	if w.State == "waiting" && w.Position != "" {
		parts = append(parts, w.Position)
	}
	if w.Address != "" {
		parts = append(parts, "reached at "+w.Address)
	}
	if w.Error != "" {
		parts = append(parts, "error "+w.Error)
	}
	return strings.Join(parts, " · ")
}
