package domain

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/labels"
)

// A cluster (README, "Cluster: a head and members"): one daemon, the head, keeps a cluster
// queue of jobs that are not bound to a machine yet and places each on a member only when the
// member can start it at once (late binding). A member takes a placement through its own
// admission, which checks the job and its room under the lock its scheduler uses, and runs it
// as an ordinary job that says which head placed it.

// ClusterPeers is a head's line to its members' daemons (their peers.list URLs).
type ClusterPeers interface {
	// MemberClaims asks what the job would claim on the member and the room it has (doc nil:
	// the room alone); a *PeerRefusal when the member refuses the job.
	MemberClaims(ctx context.Context, member string, doc []byte) (ClaimsView, error)
	// Admit places the job on the member; an *AdmitRefusal when it cannot start it now.
	Admit(ctx context.Context, member string, req AdmitRequest) (Admitted, error)
	// MemberJob reads a member's job; ErrNotFound when it has none of that id.
	MemberJob(ctx context.Context, member, id string) (*Job, error)
	// MemberExecutions reads the execution attempts of a member's job.
	MemberExecutions(ctx context.Context, member, id string) ([]*ExecutionAttempt, error)
	// Placed lists the jobs the head placed on the member.
	Placed(ctx context.Context, member, head string) ([]PlacedJob, error)
	// CancelPlaced cancels a job the head placed on the member.
	CancelPlaced(ctx context.Context, member, head, id string) error
	// Labels reads the member's own machine.labels.
	Labels(ctx context.Context, member string) (map[string]string, error)
}

// Cluster roles.
const (
	ClusterHead   = "head"
	ClusterMember = "member"
	ClusterAuto   = "auto"
	// LaneCluster is the lane of a head's job that is placed on members: no lane of the head
	// runs it.
	LaneCluster = "cluster"
)

// ClusterSettings is the cluster block (nil: no cluster).
type ClusterSettings struct {
	Role        string
	Members     []string
	Poll        time.Duration
	PlaceBuilds bool
	// AgedAfter: a job that has waited this long to be placed is offered with PlaceAged (0:
	// never).
	AgedAfter time.Duration
	// DrainMax: how long a cluster job's drain may last (cluster.drain_max_min).
	// PreemptBuilds: the drain pauses the members' preemptible builds (cluster.preempt_builds).
	DrainMax        time.Duration
	PreemptBuilds   bool
	EvictContainers bool
	// Self is this machine's name (machine.name); Links is the head's link graph
	// (cluster.links, README "Cluster links"): empty, every member is reached at its
	// peers.list link and a cluster job's members are taken in their order.
	Self  string
	Links []ClusterPair
}

// Head reports whether the settings make this machine a static head.
func (c *ClusterSettings) Head() bool { return c != nil && c.Role == ClusterHead }

// CanLeadHead reports whether this machine may act as cluster head (static "head" or dynamic "auto").
func (c *ClusterSettings) CanLeadHead() bool {
	return c != nil && (c.Role == ClusterHead || c.Role == ClusterAuto)
}

// HoldMembers are the members a cluster job may hold: every member but the head itself, which
// runs the job in its own main lane.
func (c *ClusterSettings) HoldMembers() []string {
	if c == nil {
		return nil
	}
	var out []string
	for _, m := range c.Members {
		if m != c.Self {
			out = append(out, m)
		}
	}
	return out
}

// PlaceSpec is a head's job to place: the selector that limits the members, the lane the job
// runs in on a member, and the job document a member is given (without place; its id is set
// per placement).
type PlaceSpec struct {
	Selector      string                   `json:"selector,omitempty"`
	Lane          string                   `json:"lane"`
	DeviceClasses []rootdomain.DeviceClass `json:"device_classes,omitempty"`
	Capabilities  []string                 `json:"capabilities,omitempty"`
	Tolerations   []Toleration             `json:"tolerations,omitempty"`
	Doc           json.RawMessage          `json:"doc"`
}

// PlacedBy is set on a member's job that a head placed: the head's machine name and its job.
type PlacedBy struct {
	Head string `json:"head"`
	Job  string `json:"job"`
}

// ClusterRun is a head's record of a placed job: where it runs now, the member job's state as
// last read, and the placements before.
type ClusterRun struct {
	Member      string `json:"member,omitempty"`
	MemberJob   string `json:"member_job,omitempty"`
	MemberState string `json:"member_state,omitempty"`
	MemberError string `json:"member_error,omitempty"`
	// MemberStep and Steps: the step the member job is on and how many it has done of how many.
	MemberStep string `json:"member_step,omitempty"`
	StepsDone  int    `json:"steps_done,omitempty"`
	Steps      int    `json:"steps,omitempty"`
	// Reason: why the head chose the member, as the placement said it.
	Reason   string     `json:"reason,omitempty"`
	PlacedAt *time.Time `json:"placed_at,omitempty"`
	// Unknown: the member did not answer the last three polls; Misses counts them.
	Unknown bool `json:"unknown,omitempty"`
	Misses  int  `json:"misses,omitempty"`
	// Waiting: why the job is not placed now, as the head last looked (members and why each
	// cannot start it).
	Waiting string `json:"waiting,omitempty"`
	// Requeued: when the head put the job back in its queue to place it again (its wait for
	// cluster.aged_min counts from then; before the first placement, from the submit).
	Requeued *time.Time `json:"requeued,omitempty"`
	// Uncertain: an admission whose answer was lost (a network error or a timeout, not a
	// 409): the member may have taken the job. The head asks that member before it offers the
	// job to another. Lost counts the admissions given up after memberLostAfter unanswered
	// asks, so that the next placement has a new member job id; Orphans are those admissions,
	// which the head cancels where it finds them once the job is placed elsewhere.
	Uncertain *UncertainAdmit  `json:"uncertain,omitempty"`
	Lost      int              `json:"lost,omitempty"`
	Orphans   []UncertainAdmit `json:"orphans,omitempty"`
	// Placements counts the placements so far; Retries is how many more a build may get after
	// it failed for its machine's sake (the profile's retries, read from the first member).
	Placements int              `json:"placements,omitempty"`
	Retries    int              `json:"retries,omitempty"`
	History    []ClusterAttempt `json:"history,omitempty"`
}

// ClusterAttempt is an earlier placement of a job that ended and was placed again.
type ClusterAttempt struct {
	Member    string `json:"member"`
	MemberJob string `json:"member_job"`
	State     string `json:"state"`
	Error     string `json:"error,omitempty"`
}

// UncertainAdmit is an admission whose answer the head did not get: the member, the member job
// id it asked for, and how many asks since went unanswered.
type UncertainAdmit struct {
	Member    string `json:"member"`
	MemberJob string `json:"member_job"`
	Misses    int    `json:"misses,omitempty"`
}

// AdmitRequest is what a head sends a member to place a job there (POST /v1/cluster/placements).
type AdmitRequest struct {
	Head    string          `json:"head"`
	HeadJob string          `json:"head_job"`
	Job     json.RawMessage `json:"job"`
	// Claim is what the head saw the job claim there when it chose the member; the member
	// checks again.
	Claim *JobClaim `json:"claim,omitempty"`
	// Aged: the job has waited past the head's cluster.aged_min; the member takes it when its
	// claim fits, even behind pending jobs of its lane (domain.PlaceAged).
	Aged bool `json:"aged,omitempty"`
}

// Admitted is a member's answer to an admission it took.
type Admitted struct {
	Machine string `json:"machine"`
	Job     string `json:"job"`
	Reason  string `json:"reason"`
}

// AdmitRefusal: the member cannot start the job now (HTTP 409); the head tries the next one.
type AdmitRefusal struct{ Reason string }

func (e *AdmitRefusal) Error() string { return "the member cannot start the job now: " + e.Reason }

// PlacedJob is one job of a member that a head placed, as GET /v1/cluster/placed lists it.
type PlacedJob struct {
	ID       string   `json:"id"`
	PlacedBy PlacedBy `json:"placed_by"`
	State    string   `json:"state"`
	Error    string   `json:"error,omitempty"`
}

// MemberJobID is the id of a head's job's n-th placement on a member.
func MemberJobID(headJob string, n int) string { return fmt.Sprintf("%s.p%d", headJob, n) }

// RetryableOnMember reports whether a build that ended failed with code failed for its
// machine's sake (a crash, a lost lease, a workspace or disk the machine did not have), so a
// head places it again; a build that failed for its own code (a failed command, the fetch,
// its artifacts, its claim) is not placed again. A cloud build's retryable codes
// (RetryableCloud) are placed again too, as a new member job with a new task: a member
// does not retry a placed job itself, so the head's retries are the only ones.
func RetryableOnMember(code string) bool {
	if RetryableCloud(code) {
		return true
	}
	switch code {
	case CodeNotResumable, CodeTooManyResumes, CodeLeaseExpired, CodeWorkspaceNotRAM, CodeWorkspaceNoMemory,
		CodeDiskLow, CodeDiskUnavailable, CodeBuildProfileGone, CodeMemberLost:
		return true
	}
	return false
}

// CodeMemberLost: a member answers again but no longer has the job the head placed there.
const CodeMemberLost = "member_lost"

// CodeNoMember: a placed job's member is no longer in the head's cluster.members.
const CodeNoMember = "member_not_configured"

// ParsePlaced reads a job document a head takes into its cluster queue: the fields the head
// itself needs (id, owner, priority, notes, notify, place) are checked here; the job as a
// whole is checked by the members, which run it. placeBuilds puts a build without place in
// the cluster queue too. It returns nil when the document is not for the cluster queue.
func ParsePlaced(raw []byte, p *Policy, placeBuilds bool) (*JobSpec, error) {
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return nil, nil // ParseJob says what is wrong
	}
	place, hasPlace := doc["place"]
	if hasPlace && IsClusterPlace(place) {
		return nil, nil // a cluster job: the head runs it itself (ParseJob)
	}
	_, isBuild := doc["build"]
	var lane string
	if v, ok := doc["lane"]; ok {
		_ = json.Unmarshal(v, &lane)
	}
	if isBuild {
		lane = LaneBuild
	}
	if !hasPlace && !(placeBuilds && lane == LaneBuild) {
		return nil, nil
	}
	if _, ok := doc["placed_by"]; ok {
		return nil, &ValidationError{Problems: []string{"placed_by: set by a member's admission only"}}
	}
	var errs []string
	ps := &PlaceSpec{Lane: lane}
	if ps.Lane == "" {
		ps.Lane = LaneMain
	}
	if hasPlace && string(bytes.TrimSpace(place)) != "null" {
		var pv map[string]json.RawMessage
		if json.Unmarshal(place, &pv) != nil {
			errs = append(errs, `place: an object, {} or {"selector": "role=builder"}`)
		}
		for k, v := range pv {
			switch k {
			case "selector":
				if json.Unmarshal(v, &ps.Selector) != nil {
					errs = append(errs, "place.selector: a label selector")
				} else if _, err := labels.Parse(ps.Selector); err != nil {
					errs = append(errs, "place.selector: "+err.Error())
				}
			case "device_classes", "capabilities", "tolerations":
			default:
				errs = append(errs, "place: unknown field "+ctrlRE.ReplaceAllString(k, "?"))
			}
		}
		classes, caps, hwErrs := parseHardwareRequirements(pv, "place.")
		errs = append(errs, hwErrs...)
		ps.DeviceClasses = classes
		ps.Capabilities = caps
		if tv, ok := pv["tolerations"]; ok {
			tols, tolErrs := parseTolerations(tv, "place.")
			errs = append(errs, tolErrs...)
			ps.Tolerations = tols
		}
	}
	spec := &JobSpec{Notify: Notify{Topic: p.DefaultTopic, Spans: true}, Place: ps}
	if len(ps.Tolerations) == 0 {
		if tv, ok := doc["tolerations"]; ok {
			tols, tolErrs := parseTolerations(tv, "")
			errs = append(errs, tolErrs...)
			ps.Tolerations = tols
		}
	}
	if v, ok := doc["id"]; ok {
		if json.Unmarshal(v, &spec.ID) != nil || !ValidID(spec.ID) || len(spec.ID) > 44 {
			errs = append(errs, "id: letters, digits, '.', '_' and '-' only, at most 44 for a job to place (its placements add .pN), not starting with '.' or '-'")
		}
	}
	if json.Unmarshal(doc["owner"], &spec.Owner) != nil || !ValidOwner(spec.Owner) {
		errs = append(errs, "owner: a short name (letters, digits, '.', '_', '-')")
	}
	if v, ok := doc["priority"]; ok {
		n, ok := strictInt(v)
		if !ok || !ValidPriority(n) {
			errs = append(errs, fmt.Sprintf("priority: an integer from %d to %d", MinPriority, MaxPriority))
		}
		spec.Priority = n
	}
	if v, ok := doc["notes"]; ok {
		if json.Unmarshal(v, &spec.Notes) != nil || len(spec.Notes) > 2000 {
			errs = append(errs, "notes: text of at most 2000 characters")
		}
	}
	if v, ok := doc["notify"]; ok {
		var n struct {
			Topic *string `json:"topic"`
		}
		if json.Unmarshal(v, &n) == nil && n.Topic != nil {
			if !ValidTopic(*n.Topic) {
				errs = append(errs, "notify.topic: a plain topic name")
			}
			spec.Notify.Topic = *n.Topic
		}
	}
	if v, ok := doc["labels"]; ok {
		errs = append(errs, parseLabels(v, spec)...)
	}
	for _, k := range []string{"start_after", "start_when", "lease"} {
		if _, ok := doc[k]; ok {
			errs = append(errs, k+": not for a job to place (a member would read it against its own queue)")
		}
	}
	if len(errs) > 0 {
		return nil, &ValidationError{Problems: errs}
	}
	delete(doc, "place")
	delete(doc, "id")
	spec.Place.Doc, _ = json.Marshal(doc)
	return spec, nil
}

// MemberDoc is the document a member is given for a placement: the job without place, with
// its id and placement hardware requirements preserved.
func (p *PlaceSpec) MemberDoc(id string) []byte {
	var doc map[string]json.RawMessage
	_ = json.Unmarshal(p.Doc, &doc)
	if doc == nil {
		doc = map[string]json.RawMessage{}
	}
	doc["id"], _ = json.Marshal(id)
	if len(p.DeviceClasses) > 0 {
		doc["device_classes"], _ = json.Marshal(p.DeviceClasses)
	}
	if len(p.Capabilities) > 0 {
		doc["capabilities"], _ = json.Marshal(p.Capabilities)
	}
	if len(p.Tolerations) > 0 {
		doc["tolerations"], _ = json.Marshal(p.Tolerations)
	}
	out, _ := json.Marshal(doc)
	return out
}

var capabilityRE = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)

// parseHardwareRequirements validates and deduplicates device_classes (never adding npu or any
// unlisted class implicitly) and host capabilities from raw JSON map fields.
func parseHardwareRequirements(doc map[string]json.RawMessage, prefix string) ([]rootdomain.DeviceClass, []string, []string) {
	var errs []string
	var classes []rootdomain.DeviceClass
	var caps []string

	if raw, ok := doc["device_classes"]; ok {
		var items []string
		if json.Unmarshal(raw, &items) != nil || items == nil {
			errs = append(errs, prefix+"device_classes: an array of device class names (gpu, npu, rdma)")
		} else {
			seen := make(map[rootdomain.DeviceClass]bool, len(items))
			for _, item := range items {
				cls := rootdomain.DeviceClass(item)
				switch cls {
				case rootdomain.DeviceClassGPU, rootdomain.DeviceClassNPU, rootdomain.DeviceClassRDMA:
					if !seen[cls] {
						seen[cls] = true
						classes = append(classes, cls)
					}
				default:
					errs = append(errs, prefix+"device_classes: unsupported device class "+ctrlRE.ReplaceAllString(item, "?"))
				}
			}
		}
	}

	if raw, ok := doc["capabilities"]; ok {
		var items []string
		if json.Unmarshal(raw, &items) != nil || items == nil {
			errs = append(errs, prefix+"capabilities: an array of capability names")
		} else {
			seen := make(map[string]bool, len(items))
			for _, item := range items {
				if !capabilityRE.MatchString(item) {
					errs = append(errs, prefix+"capabilities: invalid capability name "+ctrlRE.ReplaceAllString(item, "?"))
					continue
				}
				if !seen[item] {
					seen[item] = true
					caps = append(caps, item)
				}
			}
		}
	}

	return classes, caps, errs
}

// ClusterState is a head's cluster as its queue answer shows it.
type ClusterState struct {
	Members []MemberStatus `json:"members"`
	// Unplaced: the jobs waiting for a member, in the order they are offered; Placed: those on
	// a member now.
	Unplaced []ClusterEntry `json:"unplaced"`
	Placed   []ClusterEntry `json:"placed"`
	// Links: the head's link graph (cluster.links), as configured.
	Links []ClusterPair `json:"links,omitempty"`
	// Job: the cluster job that drains or holds the members now (placement waits for it).
	Job *ClusterJobView `json:"job,omitempty"`
}

// ClusterJobView is the cluster job that drains or holds the members, with each member's hold.
type ClusterJobView struct {
	ID    string       `json:"id"`
	Owner string       `json:"owner"`
	State string       `json:"state"`
	Hold  *ClusterHold `json:"hold,omitempty"`
}

// MemberStatus is a member as the head last read it: up, and its claims answer, or why it
// could not be read.
type MemberStatus struct {
	Name   string      `json:"name"`
	Up     bool        `json:"up"`
	Error  string      `json:"error,omitempty"`
	Claims *ClaimsView `json:"claims,omitempty"`
	At     *time.Time  `json:"at,omitempty"`
}

// ClusterEntry is one job of a head's cluster queue.
type ClusterEntry struct {
	ID          string `json:"id"`
	Owner       string `json:"owner"`
	Priority    int    `json:"priority"`
	Lane        string `json:"lane"`
	Member      string `json:"member,omitempty"`
	MemberJob   string `json:"member_job,omitempty"`
	MemberState string `json:"member_state,omitempty"`
	MemberStep  string `json:"member_step,omitempty"`
	Waiting     string `json:"waiting,omitempty"`
	Placements  int    `json:"placements,omitempty"`
}

// IsClusterPlace reports whether a job's place block is {"cluster": true}, with machines or
// not: the job needs the members (a cluster job), it is not placed on one.
func IsClusterPlace(raw json.RawMessage) bool {
	var pv map[string]json.RawMessage
	if json.Unmarshal(raw, &pv) != nil {
		return false
	}
	for k := range pv {
		if k != "cluster" && k != "machines" {
			return false
		}
	}
	return string(bytes.TrimSpace(pv["cluster"])) == "true"
}

// clusterMachines reads place.machines of a cluster job: how many machines it needs, the head
// included (0: every member). It must be from 2 to the head and its members.
func clusterMachines(raw json.RawMessage, set *ClusterSettings) (int, []string) {
	var pv map[string]json.RawMessage
	_ = json.Unmarshal(raw, &pv)
	v, ok := pv["machines"]
	if !ok {
		return 0, nil
	}
	most := len(set.HoldMembers()) + 1
	n, isInt := strictInt(v)
	if !isInt || n < 2 || n > most {
		return 0, []string{fmt.Sprintf("place.machines: from 2 to %d (the head and its %d members); leave it out for every member", most, most-1)}
	}
	return n, nil
}

// clusterJobRules are what a cluster job may not be: it runs in the head's main lane.
func clusterJobRules(job *JobSpec) []string {
	var errs []string
	switch {
	case job.Build != nil:
		errs = append(errs, `place: {"cluster": true} is for a job of the main lane, not a build`)
	case job.LaneName() != LaneMain:
		errs = append(errs, `place: {"cluster": true} is for a job of the main lane`)
	case job.Lease != nil:
		errs = append(errs, `place: {"cluster": true} is not for a lease`)
	}
	return errs
}

// Cluster job errors.
const (
	// CodeDrainTimeout: the members did not drain (their running jobs did not end) within
	// cluster.drain_max_min.
	CodeDrainTimeout = "drain_timeout"
)

// Phases of a cluster job's hold (ClusterHold.Phase).
const (
	HoldDraining = "draining" // the holds are asked for; the members finish what runs
	HoldHeld     = "held"     // every member is held for the job
	HoldReleased = "released" // the holds are released
	// HoldWaiting: a cluster job that asks for a number of machines waits for a set of members
	// with links to the head that answer (Waiting says why none is there); nothing is drained.
	HoldWaiting = "waiting"
	HoldFailed  = "failed" // a hold ended with an error; see Error
)

// ClusterHold is a cluster job's record of its holds: one lease on each member, asked for when
// the drain starts and granted when the member has nothing running and its worker (if the job's
// engine has one) is up.
type ClusterHold struct {
	Phase       string     `json:"phase"`
	RequestedAt *time.Time `json:"requested_at,omitempty"`
	AcquiredAt  *time.Time `json:"acquired_at,omitempty"`
	ReleasedAt  *time.Time `json:"released_at,omitempty"`
	Error       string     `json:"error,omitempty"`
	Detail      string     `json:"detail,omitempty"`
	// Reason: why these members (a job with place.machines): "members m1: bottleneck 37 Gb/s
	// rdma". Waiting: why no set of members is chosen yet (phase waiting).
	Reason  string       `json:"reason,omitempty"`
	Waiting string       `json:"waiting,omitempty"`
	Members []MemberHold `json:"members"`
}

// MemberHold is the hold on one member: its lease, where it stands and, while it waits, what the
// member still runs.
type MemberHold struct {
	Member  string `json:"member"`
	Lease   string `json:"lease,omitempty"`
	State   string `json:"state"` // WorkerWaiting, WorkerGranted, WorkerReleased, WorkerFailed
	Waiting string `json:"waiting,omitempty"`
	Address string `json:"address,omitempty"`
	// Link: the link of cluster.links the worker is reached on ("link front, 37 Gb/s rdma");
	// empty for the peers.list link.
	Link        string       `json:"link,omitempty"`
	RenewedAt   *time.Time   `json:"renewed_at,omitempty"`
	Unreachable *time.Time   `json:"unreachable,omitempty"`
	Error       string       `json:"error,omitempty"`
	Detail      string       `json:"detail,omitempty"`
	Final       *WorkerFinal `json:"final,omitempty"`
	// Evicted: what the member evicted of its workspaces when it took the hold.
	Evicted string `json:"evicted,omitempty"`
}

// AllGranted reports whether every member holds for the job.
func (h *ClusterHold) AllGranted() bool {
	if h == nil || len(h.Members) == 0 {
		return false
	}
	for _, m := range h.Members {
		if m.State != WorkerGranted {
			return false
		}
	}
	return true
}

// Over reports whether nothing of the holds needs the head any more.
func (h *ClusterHold) Over() bool {
	if h == nil {
		return true
	}
	for _, m := range h.Members {
		if m.Lease != "" && m.State != WorkerReleased && m.State != WorkerFailed {
			return false
		}
	}
	return true
}

// HoldLeaseID is the id of a cluster job's hold on a member.
func HoldLeaseID(job string) string {
	if len(job) > 46 {
		job = job[:46]
	}
	return job + ".h"
}

// HoldDoc builds the document of a cluster job's hold on a member: a lease that holds all the
// member's lanes, with the worker engine of the link when the job's engine has one (w its
// block), else with the model server stopped.
func HoldDoc(link *WorkerLink, w *WorkerSpec, leaseID, owner, holder string, ttlS int, preempt bool, topic string) ([]byte, error) {
	return HoldDocWithOptions(link, w, leaseID, owner, holder, ttlS, preempt, false, topic)
}

// HoldDocWithOptions builds a cluster hold lease document with optional build preemption
// and container eviction flags.
func HoldDocWithOptions(link *WorkerLink, w *WorkerSpec, leaseID, owner, holder string, ttlS int, preempt, evictContainers bool, topic string) ([]byte, error) {
	server := any("stopped")
	if link != nil && w != nil {
		s := map[string]any{"engine": link.Engine, "image_tag": w.ImageTag}
		if len(w.Flags) > 0 {
			s["flags"] = w.Flags
		}
		server = s
	}
	lease := map[string]any{"holder": holder, "hold": true}
	if ttlS > 0 {
		lease["ttl_s"] = ttlS
	}
	if preempt {
		lease["preempt_builds"] = true
	}
	if evictContainers {
		lease["evict_containers"] = true
	}
	doc := map[string]any{"id": leaseID, "owner": owner, "server": server, "steps": []any{}, "lease": lease}
	if topic != "" {
		doc["notify"] = map[string]any{"topic": topic, "spans": false}
	}
	return json.Marshal(doc)
}
