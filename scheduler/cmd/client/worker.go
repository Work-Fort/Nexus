package client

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
