package domain

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"time"
)

// A resource is something outside the test machine that a tool needs and that goes to sleep
// when it has no work: a host that stops itself after a while. The configuration says how to
// wake it, how to tell it is ready and, optionally, how to keep it awake. A tool names the
// resources it requires. The queue never looks at what the commands print: only at their exit
// status.

// Limits of a resource's settings.
const (
	MinResourceReadyMin   = 1
	MaxResourceReadyMin   = 120
	MinResourcePollS      = 5
	MaxResourcePollS      = 600
	MinResourceWakeS      = 1
	MaxResourceWakeS      = 3600
	MinResourceCommandS   = 1
	MaxResourceCommandS   = 600
	MinResourceKeepaliveM = 1
	MaxResourceKeepaliveM = 120

	DefaultResourcePollS      = 30
	DefaultResourceCommandS   = 60
	DefaultResourceWakeS      = 60
	DefaultResourceKeepaliveM = 10
)

// CodeResourceUnavailable is the error code of a job whose resource did not become ready
// within ready_timeout_min. The queue is not halted by it.
const CodeResourceUnavailable = "resource_unavailable"

var resourceNameRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// ValidResourceName reports whether s is a usable resource name.
func ValidResourceName(s string) bool { return resourceNameRE.MatchString(s) }

// ResourceSettings is one resource of the configuration.
type ResourceSettings struct {
	Name string
	// Wake (optional) starts the resource and may block until it answers; Ready exits 0 when
	// the resource is ready. Keepalive (optional) keeps it from going to sleep. All are
	// argument lists, never run through a shell. Without a wake command a wait only polls
	// Ready.
	Wake      []string
	Ready     []string
	Keepalive []string
	// ReadyTimeout: how long a wait for the resource lasts. Poll: the time between two
	// readiness checks. CommandTimeout: every command run is killed after this long.
	// KeepaliveEvery: the time between two keepalive runs while the resource is wanted.
	ReadyTimeout   time.Duration
	Poll           time.Duration
	CommandTimeout time.Duration
	// WakeTimeout: the wake command is killed after this long (it has its own limit because
	// it may block until the host answers; CommandTimeout applies to ready and keepalive).
	WakeTimeout    time.Duration
	KeepaliveEvery time.Duration
	// YieldExits: exit statuses of a tool that requires the resource and that mean "the
	// resource went away".
	YieldExits []int
}

// HasWake reports whether the resource has a wake command.
func (r *ResourceSettings) HasWake() bool { return len(r.Wake) > 0 }

func validArgv(what string, argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("%s: a list of the program and its arguments", what)
	}
	for _, a := range argv {
		if a == "" {
			return fmt.Errorf("%s: no entry may be empty", what)
		}
	}
	if !filepath.IsAbs(argv[0]) {
		return fmt.Errorf("%s: the first entry must be an absolute path (no shell, no PATH lookup)", what)
	}
	return nil
}

// ValidYieldExits checks a list of yield exit statuses: at most 8, each 1 to 255, no repeats.
func ValidYieldExits(codes []int) error {
	if len(codes) > 8 {
		return errors.New("at most 8 exit statuses")
	}
	seen := map[int]bool{}
	for _, c := range codes {
		if c < 1 || c > 255 {
			return errors.New("each must be an exit status from 1 to 255")
		}
		if seen[c] {
			return errors.New("a status is listed twice")
		}
		seen[c] = true
	}
	return nil
}

// Validate checks a resource's settings; the error names the setting.
func (r *ResourceSettings) Validate() error {
	if !ValidResourceName(r.Name) {
		return errors.New("the name is lower case letters, digits, '_' and '-', starting with a letter, at most 32 characters")
	}
	if r.HasWake() {
		if err := validArgv("wake", r.Wake); err != nil {
			return err
		}
	}
	if err := validArgv("ready", r.Ready); err != nil {
		return err
	}
	if len(r.Keepalive) > 0 {
		if err := validArgv("keepalive", r.Keepalive); err != nil {
			return err
		}
	}
	if r.ReadyTimeout < MinResourceReadyMin*time.Minute || r.ReadyTimeout > MaxResourceReadyMin*time.Minute {
		return fmt.Errorf("ready_timeout_min: a number of minutes from %d to %d", MinResourceReadyMin, MaxResourceReadyMin)
	}
	if r.Poll < MinResourcePollS*time.Second || r.Poll > MaxResourcePollS*time.Second {
		return fmt.Errorf("poll_seconds: a number of seconds from %d to %d", MinResourcePollS, MaxResourcePollS)
	}
	if r.CommandTimeout < MinResourceCommandS*time.Second || r.CommandTimeout > MaxResourceCommandS*time.Second {
		return fmt.Errorf("command_timeout_s: a number of seconds from %d to %d", MinResourceCommandS, MaxResourceCommandS)
	}
	if r.WakeTimeout < MinResourceWakeS*time.Second || r.WakeTimeout > MaxResourceWakeS*time.Second {
		return fmt.Errorf("wake_timeout_s: a number of seconds from %d to %d", MinResourceWakeS, MaxResourceWakeS)
	}
	if r.KeepaliveEvery < MinResourceKeepaliveM*time.Minute || r.KeepaliveEvery > MaxResourceKeepaliveM*time.Minute {
		return fmt.Errorf("keepalive_minutes: a number of minutes from %d to %d", MinResourceKeepaliveM, MaxResourceKeepaliveM)
	}
	if err := ValidYieldExits(r.YieldExits); err != nil {
		return fmt.Errorf("yield_exits: %w", err)
	}
	return nil
}

// ResourceNames returns the names of the configured resources, sorted.
func (p *Policy) ResourceNames() []string {
	out := make([]string, 0, len(p.Resources))
	for n := range p.Resources {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Resource returns the settings of a resource, or nil.
func (p *Policy) Resource(name string) *ResourceSettings {
	if p == nil {
		return nil
	}
	return p.Resources[name]
}

// StepResources returns the resources a step's tool requires, in the order the tool names
// them, without those the policy does not define.
func (p *Policy) StepResources(tool string) []string {
	var out []string
	for _, n := range p.Tools[tool].Requires {
		if p.Resources[n] != nil && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// YieldResource returns the resource whose yield_exits hold code, among those the tool
// requires (the first such, in the order the tool names them), or "".
func (p *Policy) YieldResource(tool string, code int) string {
	for _, n := range p.StepResources(tool) {
		if slices.Contains(p.Resources[n].YieldExits, code) {
			return n
		}
	}
	return ""
}

// YieldsOn reports whether a tool's exit status makes its step yield: the status is one of
// the tool's own yield_exits, or one of the yield_exits of a resource the tool requires.
func (p *Policy) YieldsOn(tool string, code int) bool {
	return p.Tools[tool].YieldsOn(code) || p.YieldResource(tool, code) != ""
}

// JobResources returns the resources the unfinished steps of a job require, sorted. done
// says whether step i needs no more work (nil: every step counts).
func (p *Policy) JobResources(spec *JobSpec, done func(i int) bool) []string {
	var out []string
	for i, s := range spec.Steps {
		if done != nil && done(i) {
			continue
		}
		for _, n := range p.StepResources(s.Tool) {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return out
}

// The states of a resource.
const (
	ResourceReady    = "ready"
	ResourceNotReady = "not_ready"
	// ResourceWaking: the wake command was run and the resource is not ready yet.
	ResourceWaking  = "waking"
	ResourceUnknown = "unknown"
)

// How a command run ended, as recorded: never its output.
const (
	RunOK    = "ok"    // exit status 0
	RunExit  = "exit"  // another exit status
	RunError = "error" // the command could not be run, or was killed at its time limit
)

// ResourceRun is the last run of one of a resource's commands: when, how it ended and the
// exit status when there was one. It holds no output.
type ResourceRun struct {
	At     time.Time `json:"at"`
	Result string    `json:"result"` // RunOK, RunExit or RunError
	Exit   *int      `json:"exit,omitempty"`
}

// ResourceWaiter is a job that waits for a resource.
type ResourceWaiter struct {
	Job   string    `json:"job"`
	Since time.Time `json:"since"`
	// Why: "starting" (a job that is starting, or about to start a step), "yielded" (a job
	// whose tool said the resource went away) or "paused" (a wait the paused queue stopped).
	Why string `json:"why"`
}

// ResourceStatus is what the queue knows about a resource.
type ResourceStatus struct {
	Name  string `json:"name"`
	State string `json:"state"`
	// LastCheck, LastWake and LastKeepalive are the latest runs of the readiness check,
	// the wake command and the keepalive; absent before the first.
	LastCheck *ResourceRun `json:"last_check,omitempty"`
	LastWake  *ResourceRun `json:"last_wake,omitempty"`
	// HasWake: a wake command is configured (false: a wait only polls, and says so in a post).
	HasWake       bool         `json:"has_wake"`
	LastKeepalive *ResourceRun `json:"last_keepalive,omitempty"`
	// Keepalive: a keepalive command is configured. KeepaliveActive: it runs now, because
	// a job that needs the resource is queued or running (and the queue is not paused).
	Keepalive       bool `json:"keepalive"`
	KeepaliveActive bool `json:"keepalive_active"`
	// Wakes, Keepalives and ReadyTimeouts count since the daemon started.
	Wakes         int `json:"wakes"`
	Keepalives    int `json:"keepalives"`
	ReadyTimeouts int `json:"ready_timeouts"`
	// ReadyTimeoutMin and PollSeconds are the configured wait.
	ReadyTimeoutMin int              `json:"ready_timeout_min"`
	PollSeconds     int              `json:"poll_seconds"`
	Tools           []string         `json:"tools,omitempty"`
	Waiting         []ResourceWaiter `json:"waiting"`
}

// The outcomes of a wait for a resource, as recorded on the job.
const (
	WaitReady     = "ready"     // the resource was ready
	WaitTimeout   = "timeout"   // it was not ready in time
	WaitCancelled = "cancelled" // the job was cancelled meanwhile
	WaitPaused    = "paused"    // the queue was paused meanwhile
	WaitStopped   = "stopped"   // the daemon stopped
)

// ResourceWait is the record of one wait of a job for a resource (RunRecord.ResourceWaits).
// A wait is install time: it is not counted in the job's running time.
type ResourceWait struct {
	Resource string    `json:"resource"`
	Since    time.Time `json:"since"`
	Seconds  float64   `json:"seconds"`
	Outcome  string    `json:"outcome"`
	// Why: "start" (before a step, as the job started or went on), "yield" (after the tool
	// said the resource went away).
	Why string `json:"why"`
	// Checks counts the readiness checks, Wakes the wake commands run (0 or 1), WakeExit is
	// the wake command's exit status when it ran and ended with one.
	Checks   int  `json:"checks"`
	Wakes    int  `json:"wakes"`
	WakeExit *int `json:"wake_exit,omitempty"`
}

// MaxResourceWaits caps the waits kept on a job's record.
const MaxResourceWaits = 20

// ResourceInfo describes a configured resource to the clients that write jobs. It holds no
// command.
type ResourceInfo struct {
	Name            string   `json:"name"`
	ReadyTimeoutMin int      `json:"ready_timeout_min"`
	Tools           []string `json:"tools,omitempty"`
	YieldExits      []int    `json:"yield_exits,omitempty"`
}

// resourceInfos describes the configured resources.
func (p *Policy) resourceInfos() []ResourceInfo {
	var out []ResourceInfo
	for _, name := range p.ResourceNames() {
		r := p.Resources[name]
		info := ResourceInfo{Name: name, ReadyTimeoutMin: int(r.ReadyTimeout / time.Minute), YieldExits: r.YieldExits}
		for _, t := range sortedKeys(p.Tools) {
			if slices.Contains(p.Tools[t].Requires, name) {
				info.Tools = append(info.Tools, t)
			}
		}
		out = append(out, info)
	}
	return out
}
