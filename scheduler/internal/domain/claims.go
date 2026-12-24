package domain

import "math"

// ClaimsView is a daemon's answer to GET /v1/claims: how much room it has for one more job
// in each pool, and what holds its lanes, for a client that places a job on the machine with
// the most room (README, "Placing a job"). It is read from the same numbers as the queue's
// memory block; nothing is computed twice.
type ClaimsView struct {
	Machine string `json:"machine"`
	// Labels: the machine's machine.labels (a head matches a job's place.selector against them).
	Labels map[string]string `json:"labels,omitempty"`
	// Memory is the queue's memory block (nil without one: nothing is claimed and the room
	// is unknown). Models and Builds are the room for one more job in each pool.
	Memory *MemoryClaims `json:"memory,omitempty"`
	Models *PoolRoom     `json:"models,omitempty"`
	Builds *PoolRoom     `json:"builds,omitempty"`
	// EvictableGiB: what the kept workspaces hold; they are removed for a claim, so it counts
	// as free in both pools' room.
	EvictableGiB float64 `json:"evictable_gib"`
	// BuildsRunning and BuildSlots: the build lane (BuildSlots 0: no builds here).
	BuildsRunning int `json:"builds_running"`
	BuildSlots    int `json:"build_slots"`
	// BuildsHeld says why the build lane holds its builds now ("" when it does not);
	// QuietHold is true when a quiet job is why.
	BuildsHeld string `json:"builds_held,omitempty"`
	QuietHold  bool   `json:"quiet_hold"`
	// Pending counts the pending jobs of each lane (main, background, build).
	Pending map[string]int `json:"pending"`
	// MainBusy says what holds the main lane now ("" when it is free): the job that runs, a
	// paused job that holds the server, or a placed job about to start.
	MainBusy string `json:"main_busy,omitempty"`
	// Held: the cluster hold that holds the machine, in words ("held for cluster job HEAD/X").
	Held   string `json:"held,omitempty"`
	Paused bool   `json:"paused"`
	Halted string `json:"halted,omitempty"`
	// Schedule carries this node's cordon/drain/ephemeral/taints state for taint-aware placement.
	Schedule *NodeScheduleState `json:"schedule,omitempty"`
	// Job: for POST /v1/claims, what the job given would claim here (after the machine's own
	// check of it: its profile, its engine or state, its baseline).
	Job *JobClaim `json:"job,omitempty"`
}

// PoolRoom is one pool's room: its limit (the pool, or the usable memory without one), what
// is claimed in it now, and what one more job may claim (free_gib).
type PoolRoom struct {
	LimitGiB   float64 `json:"limit_gib"`
	ClaimedGiB float64 `json:"claimed_gib"`
	FreeGiB    float64 `json:"free_gib"`
}

// JobClaim is what one job would claim on a machine: its lane, the pool it claims in
// ("models" for the main lane, "builds" for a build, "" for a background job: no claim) and
// how much (0 without a memory block).
type JobClaim struct {
	Lane string  `json:"lane"`
	Pool string  `json:"pool,omitempty"`
	GiB  float64 `json:"gib"`
	// KeptWorkspace: for a build, the machine keeps a workspace of its profile and repository
	// that no build uses (the build would be incremental there). Retries: for a build, how
	// often a cluster head places it again after it failed for the machine's sake (the
	// profile's retries).
	KeptWorkspace bool         `json:"kept_workspace,omitempty"`
	Retries       int          `json:"retries,omitempty"`
	Tolerations   []Toleration `json:"tolerations,omitempty"`
	// HostNetwork: the job needs the host network, or its engine is one a cloud broker
	// refuses (EngineSettings.CloudBrokerRefusal: host network, another netns, a network
	// other than pasta, slirp4netns or none); a machine carrying TaintCloudBroker never
	// takes it.
	HostNetwork bool `json:"host_network,omitempty"`
	// Cloud: the job runs in a cloud pool (cloud:<pool>), brokered from the machine; a
	// machine carrying TaintNoLocalWorkloads takes only such jobs.
	Cloud bool `json:"cloud,omitempty"`
}

// ModelsRoom is the room for one more main-lane job: the usable memory less what the builds
// claim (kept workspaces are removed for it), within pools.models, less what the job holding
// the main lane claims now (a new job waits for it; the baseline's claim is replaced).
func (c *MemoryClaims) ModelsRoom() PoolRoom {
	limit := c.UsableGiB
	if c.ModelsPoolGiB > 0 {
		limit = c.ModelsPoolGiB
	}
	held := 0.0
	if c.Main != "baseline" {
		held = c.MainGiB
	}
	free := math.Min(c.UsableGiB-c.BuildsGiB, limit) - held
	return PoolRoom{LimitGiB: limit, ClaimedGiB: held, FreeGiB: math.Max(0, free)}
}

// BuildsRoom is the room for one more build: what is free with the kept workspaces removed,
// within pools.builds beside the running builds.
func (c *MemoryClaims) BuildsRoom() PoolRoom {
	limit := c.UsableGiB
	free := c.FreeGiB + c.KeptGiB
	if c.BuildsPoolGiB > 0 {
		limit = c.BuildsPoolGiB
		free = math.Min(free, c.BuildsPoolGiB-c.BuildsGiB)
	}
	return PoolRoom{LimitGiB: limit, ClaimedGiB: c.BuildsGiB, FreeGiB: math.Max(0, free)}
}
