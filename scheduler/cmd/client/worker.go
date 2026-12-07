package client

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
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
	case w != nil && w.State == "granted":
		return "worker on " + w.Peer
	case w != nil && w.State == "waiting":
		if w.Position != "" {
			return w.Peer + "'s lane (" + w.Position + ")"
		}
		return w.Peer + "'s lane"
	}
	return ""
}

// WorkerLine is the Worker line of a job on an engine with a worker on another machine, as the job's
// page gives it: the peer, where the lease stands, the lease job on the peer, who holds it (this machine
// and the job), when it was acquired and last renewed, how long a silence it tolerates, how many leases
// the job held before this one, where it waits, and the address the engine reached the worker at. It
// returns "" for a job without a worker.
func WorkerLine(job []byte) string { return workerLineAt(job, time.Now()) }

func workerLineAt(job []byte, now time.Time) string {
	var j struct {
		Run struct {
			Worker *struct {
				Peer        string     `json:"peer"`
				Lease       string     `json:"lease"`
				Holder      string     `json:"holder"`
				State       string     `json:"state"`
				Address     string     `json:"address"`
				Position    string     `json:"position"`
				Error       string     `json:"error"`
				AcquiredAt  *time.Time `json:"acquired_at"`
				RenewedAt   *time.Time `json:"renewed_at"`
				DurationS   int        `json:"duration_s"`
				Transitions int        `json:"transitions"`
			} `json:"worker"`
		} `json:"run"`
	}
	if json.Unmarshal(job, &j) != nil || j.Run.Worker == nil {
		return ""
	}
	w := j.Run.Worker
	// a job that failed before a peer was chosen (peer_selector matched none or several) has no peer
	on := "worker"
	if w.Peer != "" {
		on += " on " + w.Peer
	}
	parts := []string{on + ": " + w.State}
	if w.Lease != "" {
		parts = append(parts, "lease "+w.Lease)
	}
	if w.Holder != "" {
		parts = append(parts, "holder "+w.Holder)
	}
	if w.AcquiredAt != nil {
		parts = append(parts, "acquired "+w.AcquiredAt.UTC().Format("2006-01-02 15:04:05")+" UTC")
	}
	if w.RenewedAt != nil && w.State == "granted" {
		parts = append(parts, "renewed "+spanWords(now.Sub(*w.RenewedAt))+" ago")
	}
	if w.DurationS > 0 {
		parts = append(parts, fmt.Sprintf("ttl %d s", w.DurationS))
	}
	if w.Transitions > 0 {
		parts = append(parts, fmt.Sprintf("transitions %d", w.Transitions))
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

// LeaseLine is the line of a lease job (a peer's hold on this machine's lane for its worker): whose
// job it is for and where to look at that job. It returns "" for any other job.
func LeaseLine(job []byte) string {
	var j struct {
		Spec struct {
			Lease *struct {
				Holder      string `json:"holder"`
				TTLS        int    `json:"ttl_s"`
				Transitions int    `json:"transitions"`
			} `json:"lease"`
		} `json:"spec"`
		LeaseFor *struct {
			Machine string `json:"machine"`
			Job     string `json:"job"`
		} `json:"lease_for"`
	}
	if json.Unmarshal(job, &j) != nil || j.Spec.Lease == nil {
		return ""
	}
	parts := []string{"lease for " + j.Spec.Lease.Holder}
	if f := j.LeaseFor; f != nil {
		parts = []string{"lease for job " + f.Job + " on " + f.Machine}
	}
	parts = append(parts, "holder "+j.Spec.Lease.Holder)
	if j.Spec.Lease.TTLS > 0 {
		parts = append(parts, fmt.Sprintf("ttl %d s", j.Spec.Lease.TTLS))
	}
	if j.Spec.Lease.Transitions > 0 {
		parts = append(parts, fmt.Sprintf("transitions %d", j.Spec.Lease.Transitions))
	}
	if f := j.LeaseFor; f != nil {
		parts = append(parts, "look at it: nexus --machine "+f.Machine+" status "+f.Job)
	}
	return strings.Join(parts, " · ")
}
