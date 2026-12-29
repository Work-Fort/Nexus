package domain

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// Patterns every job-supplied value must match before it can reach a unit file, a command
// line or the test machine.
var (
	idRE    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,47}$`)
	ownerRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,48}$`)
	// typedOwnerRE: "user:<oidc subject>" or "agent:<principal id>" (see TypedOwner); a
	// subject is any printable ASCII without spaces.
	typedOwnerRE = regexp.MustCompile(`^(user|agent):[!-~]{1,200}$`)
	flagRE       = regexp.MustCompile(`^--[a-z0-9-]+$`)
	valueRE      = regexp.MustCompile(`^[A-Za-z0-9_./:=,+-]+$`)
	tagRE        = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	relPathRE    = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*/?$`)
	cPathRE      = regexp.MustCompile(`^/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)
	topicRE      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	ctrlRE       = regexp.MustCompile(`[\x00-\x1f\x7f]`)
)

// Priority bounds. Higher runs first.
const (
	MinPriority = -100
	MaxPriority = 100
)

// Inject kinds: what the queue puts behind a flag it adds to a step itself.
const (
	InjectOut         = "out"          // the step's result directory
	InjectJobDir      = "job_dir"      // the job's result directory
	InjectJobID       = "job_id"       // the job id (the configuration tag)
	InjectServerFlags = "server_flags" // the server's flags as one string
	InjectBaseURL     = "base_url"     // the configured model server
)

// Tool is one allowlisted experiment tool.
type Tool struct {
	Argv        []string            `json:"argv"`
	Cwd         string              `json:"cwd,omitempty"`
	Env         map[string]string   `json:"env,omitempty"` // added to the tool's environment
	Subcommands []string            `json:"subcommands,omitempty"`
	Inject      map[string]string   `json:"inject,omitempty"`   // flag -> inject kind
	Forbid      []string            `json:"forbid,omitempty"`   // flags a job may not pass
	Restrict    map[string][]string `json:"restrict,omitempty"` // flag -> the only values allowed
	// RestrictOptional: restricted flags may be left out.
	RestrictOptional bool `json:"restrict_optional,omitempty"`
	// Flags, when given, lists the tool's real flags. A job's flag is then resolved the way
	// the tool's own parser does (an exact name, else a unique abbreviation) before it is
	// compared with the injected, forbidden and restricted flags; an unknown or ambiguous
	// flag is refused. Without the list, any abbreviation of a reserved flag is refused,
	// except the exact names in Allow.
	Flags []string `json:"flags,omitempty"`
	Allow []string `json:"allow,omitempty"`
	// NoServer: the tool does not use the model server, so a job of such tools may run
	// with the server stopped. BuildsImages marks a tool that builds model-server images
	// into the machine's store.
	// Pause says how a graceful pause reaches the tool: "progress" (the default, also
	// when empty) or "file". PauseWaitSeconds: how long a pause by file waits for the
	// tool to exit by itself before the step is stopped by signal.
	Pause            string `json:"pause,omitempty"`
	PauseWaitSeconds int    `json:"pause_wait_seconds,omitempty"`
	NoServer         bool   `json:"no_server,omitempty"`
	BuildsImages     bool   `json:"builds_images,omitempty"`
	Resumable        bool   `json:"resumable"`
	// Reentrant marks tools whose steps are idempotent over partial state in --out (for example
	// model_fetch downloads): graceful pause lands immediately without losing bytes, step
	// timeouts park to paused instead of failing, and reboot recovery ignores max_resumes.
	Reentrant bool `json:"reentrant,omitempty"`
	// StallMinutes is the tool's stall threshold (stall_minutes in its allowlist entry). Nil:
	// limits.stall_minutes applies. 0: the stall check is off for the tool.
	StallMinutes *float64 `json:"stall_minutes,omitempty"`
	// YieldExits: exit statuses that mean "temporary failure, run me again": the step
	// yields (its job is parked, to be resumed) instead of failing. Empty: none.
	YieldExits []int `json:"yield_exits,omitempty"`
	// Requires names the resources (the configuration's resources block) that must be ready
	// before a step of this tool starts. See resource.go.
	Requires []string `json:"requires,omitempty"`
}

// YieldsOn reports whether an exit status of the tool is one of its yield_exits.
func (t Tool) YieldsOn(code int) bool {
	for _, c := range t.YieldExits {
		if c == code {
			return true
		}
	}
	return false
}

// Policy is what jobs are checked against. It comes from configuration.
type Policy struct {
	Tools          map[string]Tool
	ProtectedFlags []string
	// ServiceSettings are the [Service] keys a server block may set; Companions the
	// units it may stop.
	ServiceSettings []string
	Companions      []string
	// EnvironmentNames are regular expressions (anchored by the code) for the variables a
	// server block may set in the unit's [Container] section. Empty: none may be set.
	EnvironmentNames []string
	// LocalImageTags are anchored patterns for the tags of locally built images, which
	// live under LocalImageName. With an empty name no local tag is accepted.
	LocalImageTags     []string
	LocalImageName     string
	VolumeHostPrefixes []string
	ServerBaseURL      string
	DefaultTopic       string
	DefaultGuards      Guards
	// JobKinds: the job kinds the configuration names (usage.kinds); a job's "kind" must be
	// one of them, or "other" or "verify".
	JobKinds []string
	// BackgroundTools: the tools a background job may run (limits.background_tools).
	// BackgroundSlots: how many background jobs run at once (limits.background_slots).
	BackgroundTools []string
	BackgroundSlots int
	// StallMinutes: limits.stall_minutes. A running step whose progress has not moved for
	// this long is flagged stalled. 0 turns the check off.
	StallMinutes float64
	// GPUClocks: gpu_clocks.driver is not none. While false, a job that sets gpu_clocks is refused.
	GPUClocks bool
	// Disk: the volumes and model roots the daemon watches (the config's disk block). A
	// step's disk field must name one of its volumes.
	Disk DiskSettings
	// Engines: the model-server engines a job may ask for, by name (the config's engines
	// block). A name that is not here is refused.
	Engines map[string]*EngineSettings
	// Resources: the external hosts a tool may require, by name (the config's resources
	// block). Empty: none.
	Resources map[string]*ResourceSettings
	// Exprs checks the CEL expressions of a job (steps' skip_when and pass_when, start_when).
	// nil: they are not type-checked.
	Exprs Expressions
	// Rules: the configuration's validation rules, evaluated over every submitted job.
	Rules []ValidationRule
	// Builds: the builds block (nil: builds are off). Memory: the memory block (nil: no
	// claims are kept).
	Builds *BuildSettings
	Memory *MemorySettings
	// Cluster: the cluster block (nil: this machine is neither head nor member).
	Cluster *ClusterSettings
}

// LocalTag reports whether tag is the tag of a locally built image under this policy.
// StallLimit is the stall threshold, in minutes, of a step of the tool: the tool's own
// stall_minutes when it has one, else limits.stall_minutes. 0 means the check is off.
func (p *Policy) StallLimit(tool string) float64 {
	if t, ok := p.Tools[tool]; ok && t.StallMinutes != nil {
		return *t.StallMinutes
	}
	return p.StallMinutes
}

func (p *Policy) LocalTag(tag string) bool {
	if p == nil || p.LocalImageName == "" || !localTagRE.MatchString(tag) || tagRE.MatchString(tag) {
		return false
	}
	for _, pat := range p.LocalImageTags {
		if re, err := regexp.Compile(pat); err == nil && ValidLocalTagPattern(pat) && re.MatchString(tag) {
			return true
		}
	}
	return false
}

// ValidLocalTagPattern reports whether pat is an anchored regular expression.
func ValidLocalTagPattern(pat string) bool {
	if !strings.HasPrefix(pat, "^") || !strings.HasSuffix(pat, "$") || strings.HasSuffix(pat, `\$`) || len(pat) > 200 {
		return false
	}
	_, err := regexp.Compile(pat)
	return err == nil
}

// JobKindNames lists the values of a job's "kind": the configured kinds, then "other" and "verify".
func (p *Policy) JobKindNames() []string {
	out := append([]string{}, p.JobKinds...)
	sort.Strings(out)
	return append(out, KindOther, KindVerify)
}

// ValidJobKind reports whether kind is a value a job's "kind" may have.
func (p *Policy) ValidJobKind(kind string) bool { return contains(p.JobKindNames(), kind) }

// ValidID reports whether s can be a job id.
func ValidID(s string) bool {
	return idRE.MatchString(s) && !strings.HasSuffix(s, ".status") && !strings.HasSuffix(s, ".cancel")
}

// ValidOwner reports whether s can be an owner name.
// It is a short name, or a typed owner ("user:<id>", "agent:<id>").
func ValidOwner(s string) bool { return ownerRE.MatchString(s) || typedOwnerRE.MatchString(s) }

// ValidTopic reports whether s is a plain ntfy topic name.
func ValidTopic(s string) bool { return topicRE.MatchString(s) }

// ValidPriority reports whether p is in range.
func ValidPriority(p int) bool { return p >= MinPriority && p <= MaxPriority }

// ParseJob checks a job document against the policy and returns it with defaults filled in.
// On failure the error is a *ValidationError listing every problem.
func ParseJob(raw []byte, p *Policy) (*JobSpec, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return nil, &ValidationError{Problems: []string{"the job must be one JSON object"}}
	}
	var errs []string
	known := map[string]bool{"id": true, "owner": true, "priority": true, "lane": true, "kind": true, "notes": true, "server": true, "steps": true, "guards": true, "notify": true, "gpu_clocks": true, "gpu_settle_s": true, "lease": true, "start_when": true, "start_after": true, "build": true, "quiet": true, "place": true, "device_classes": true, "capabilities": true, "tolerations": true, "labels": true, "principal": true, "remote_devices": true, "output_sink": true, "hive_project_id": true}
	var unknown []string
	for k := range doc {
		if !known[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		errs = append(errs, "unknown fields: "+ctrlRE.ReplaceAllString(strings.Join(unknown, ", "), "?"))
	}
	job := &JobSpec{Guards: p.DefaultGuards, Notify: Notify{Topic: p.DefaultTopic, Spans: true}}
	if v, ok := doc["place"]; ok {
		switch {
		case !IsClusterPlace(v):
			errs = append(errs, "place: this machine is not a cluster head (give the job to the head, or let the client choose with --place)")
		case !p.Cluster.CanLeadHead():
			errs = append(errs, `place: {"cluster": true} is for a cluster head: this machine is not one`)
		default:
			job.ClusterJob = true
			n, problems := clusterMachines(v, p.Cluster)
			job.ClusterMachines = n
			errs = append(errs, problems...)
		}
	}

	if v, ok := doc["id"]; ok {
		if json.Unmarshal(v, &job.ID) != nil || !ValidID(job.ID) {
			errs = append(errs, "id: letters, digits, '.', '_' and '-' only, at most 48, not starting with '.' or '-' (leave it out to get one assigned)")
		}
	}
	if json.Unmarshal(doc["owner"], &job.Owner) != nil || !ValidOwner(job.Owner) {
		errs = append(errs, "owner: a short name (letters, digits, '.', '_', '-'), or "+TypedOwnerRule)
	}
	if v, ok := doc["hive_project_id"]; ok {
		if json.Unmarshal(v, &job.HiveProjectID) != nil || !ValidHiveProjectID(job.HiveProjectID) {
			errs = append(errs, "hive_project_id: a Hive project ID (letters, digits, '_' and '-', at most 128)")
		}
	}
	if v, ok := doc["priority"]; ok {
		n, ok := strictInt(v)
		if !ok || !ValidPriority(n) {
			errs = append(errs, fmt.Sprintf("priority: an integer from %d to %d", MinPriority, MaxPriority))
		}
		job.Priority = n
	}
	if v, ok := doc["lane"]; ok {
		var lane string
		if json.Unmarshal(v, &lane) != nil || (lane != LaneMain && lane != LaneBackground && lane != LaneBuild) {
			errs = append(errs, `lane: "main" (the default), "background" or "build"`)
		}
		job.Lane = lane
	}
	classes, caps, hwErrs := parseHardwareRequirements(doc, "")
	errs = append(errs, hwErrs...)
	job.DeviceClasses = classes
	job.Capabilities = caps
	if v, ok := doc["tolerations"]; ok {
		tols, tolErrs := parseTolerations(v, "")
		errs = append(errs, tolErrs...)
		job.Tolerations = tols
	}
	if v, ok := doc["labels"]; ok {
		errs = append(errs, parseLabels(v, job)...)
	}
	errs = append(errs, parseRemoteDevices(doc, job)...)
	_, hasSink := doc["output_sink"]
	if _, ok := doc["build"]; ok || job.Lane == LaneBuild {
		if hasSink {
			sink, problems := parseOutputSink(doc["output_sink"], job.Owner)
			errs = append(errs, problems...)
			job.OutputSink = sink
		}
		if len(job.RemoteDevices) > 0 {
			errs = append(errs, "remote_devices: not for build jobs")
		}
		return parseBuildJob(doc, job, p, errs)
	}
	if hasSink {
		errs = append(errs, "output_sink: for build jobs only")
	}
	if len(job.RemoteDevices) > 0 && job.ClusterJob {
		errs = append(errs, "remote_devices: not for cluster jobs; a remote device is reachable only on the machine its client connected to")
	}
	if v, ok := doc["quiet"]; ok {
		s := string(bytes.TrimSpace(v))
		if s != "true" && s != "false" {
			errs = append(errs, "quiet: true or false")
		}
		job.Quiet = s == "true"
	} else if p.Builds != nil {
		job.Quiet = contains(p.Builds.QuietLanes, job.LaneName())
	}
	background := job.LaneName() == LaneBackground
	if v, ok := doc["kind"]; ok {
		var kind string
		if json.Unmarshal(v, &kind) != nil || !p.ValidJobKind(kind) {
			errs = append(errs, "kind: one of "+strings.Join(p.JobKindNames(), ", ")+" (it overrides the kind of every tool in the job)")
		}
		job.Kind = kind
	}
	if v, ok := doc["notes"]; ok {
		if json.Unmarshal(v, &job.Notes) != nil || len(job.Notes) > 2000 {
			errs = append(errs, "notes: text of at most 2000 characters")
		}
	}
	if v, ok := doc["server"]; ok {
		spec, problems := parseServer(v, p)
		errs = append(errs, problems...)
		job.Server = spec
	} else {
		job.Server = ServerSpec{Baseline: true}
	}
	_, hasServer := doc["server"]
	switch {
	case background && !hasServer:
		job.Server = ServerSpec{Any: true} // left out: the same as "any"
	case background && !job.Server.Any:
		errs = append(errs, `server: a background job never touches the model server, so it may only be left out or "any"`)
	case !background && job.Server.Any:
		errs = append(errs, `server: "any" is for background jobs only (lane "background"); a main job names the server configuration it needs`)
	}
	if v, ok := doc["start_when"]; ok {
		if msg := checkGate(p, ExprStartWhen, v); msg != "" {
			errs = append(errs, "start_when: "+msg)
		} else {
			json.Unmarshal(v, &job.StartWhen)
		}
	}
	if v, ok := doc["start_after"]; ok {
		ids, problems := parseStartAfter(v, job.ID)
		errs = append(errs, problems...)
		job.StartAfter = ids
	}
	if v, ok := doc["lease"]; ok {
		l, problems := parseLease(v)
		errs = append(errs, problems...)
		job.Lease = l
	}
	errs = append(errs, leaseRules(job, background, hasServer, p)...)
	var steps []Step
	if job.Lease != nil {
		if string(bytes.TrimSpace(doc["steps"])) != "[]" {
			errs = append(errs, "steps: a lease has none (give an empty list)")
		}
	} else {
		var problems []string
		steps, problems = parseSteps(doc["steps"], p)
		errs = append(errs, problems...)
	}
	job.Steps = steps
	if v, ok := doc["gpu_clocks"]; ok {
		g, problems := parseGPUSetting(v, "gpu_clocks")
		errs = append(errs, problems...)
		job.GPUClocks = g
	}
	if v, ok := doc["gpu_settle_s"]; ok {
		n, ok := strictInt(v)
		if !ok || n < 0 || n > GPUSettleMax {
			errs = append(errs, fmt.Sprintf("gpu_settle_s: a whole number of seconds from 0 to %d", GPUSettleMax))
		}
		job.GPUSettleS = &n
	}
	if job.GPUWants() || job.GPUSettleS != nil {
		switch {
		case background:
			errs = append(errs, "gpu_clocks: a background job may not set GPU clocks (the background lane never touches the machine's hardware state)")
		case !p.GPUClocks:
			errs = append(errs, "gpu_clocks: the feature is off on this daemon (gpu_clocks.driver is none), so a job cannot set GPU clocks")
		}
	}
	if background {
		for i, st := range steps {
			if !contains(p.BackgroundTools, st.Tool) {
				errs = append(errs, fmt.Sprintf("steps[%d]: the tool %s is not in limits.background_tools, so it cannot run in the background lane (allowed: %s)", i, st.Tool, strings.Join(p.BackgroundTools, ", ")))
			}
		}
	}
	if job.Server.Stopped && p != nil {
		for i, st := range steps {
			if tool, ok := p.Tools[st.Tool]; ok && !tool.NoServer {
				errs = append(errs, fmt.Sprintf(`steps[%d]: the tool %s needs the model server, so the job cannot run with "server": "stopped" (a tool is marked needs_server: false in the daemon's configuration)`, i, st.Tool))
			}
		}
	}

	if v, ok := doc["guards"]; ok {
		var g map[string]json.RawMessage
		if json.Unmarshal(v, &g) != nil || g == nil {
			errs = append(errs, "guards: an object with min_mem_available_gib, step_timeout_min, job_timeout_min")
		}
		for k, raw := range g {
			var f float64
			isNum := len(raw) > 0 && raw[0] != '"' && raw[0] != 't' && raw[0] != 'f' && raw[0] != 'n' && json.Unmarshal(raw, &f) == nil
			switch k {
			case "min_mem_available_gib":
				if !isNum || f < 0 || f > 512 {
					errs = append(errs, "guards.min_mem_available_gib: a number from 0 to 512")
				}
				job.Guards.MinMemAvailableGiB = f
			case "step_timeout_min", "job_timeout_min":
				if !isNum || f < 1 || f > 2880 {
					errs = append(errs, "guards."+k+": a number of minutes from 1 to 2880")
				}
				if k == "step_timeout_min" {
					job.Guards.StepTimeoutMin = f
				} else {
					job.Guards.JobTimeoutMin = f
				}
			default:
				errs = append(errs, "guards: unknown key (allowed: min_mem_available_gib, step_timeout_min, job_timeout_min)")
			}
		}
	}
	if v, ok := doc["notify"]; ok {
		errs = append(errs, parseNotify(v, job)...)
	}
	if job.ClusterJob {
		errs = append(errs, clusterJobRules(job)...)
		job.Quiet = true // it holds every machine
	}
	if len(errs) > 0 {
		return nil, &ValidationError{Problems: errs}
	}
	if problems := applyRules(job, p); len(problems) > 0 {
		return nil, &ValidationError{Problems: problems}
	}
	return job, nil
}

// parseNotify reads a job's notify block into job.Notify.
func parseNotify(v json.RawMessage, job *JobSpec) []string {
	var errs []string
	var n map[string]json.RawMessage
	if json.Unmarshal(v, &n) != nil || n == nil {
		errs = append(errs, "notify: an object with topic and spans")
	}
	for k, raw := range n {
		switch k {
		case "topic":
			if json.Unmarshal(raw, &job.Notify.Topic) != nil || !ValidTopic(job.Notify.Topic) {
				errs = append(errs, "notify.topic: a plain ntfy topic name")
			}
		case "spans":
			s := string(bytes.TrimSpace(raw))
			if s != "true" && s != "false" {
				errs = append(errs, "notify.spans: true or false")
			}
			job.Notify.Spans = s == "true"
		default:
			errs = append(errs, "notify: unknown key (allowed: topic, spans)")
		}
	}
	return errs
}

// applyRules evaluates the configuration's validation rules over a parsed job and returns the
// message of each rule that is false. A rule that cannot be evaluated refuses the job too
// (the message says so). A peer's lease, which is the daemon's own work, is not checked.
func applyRules(job *JobSpec, p *Policy) []string {
	if len(p.Rules) == 0 || job.Lease != nil {
		return nil
	}
	if p.Exprs == nil {
		return []string{"validation rules are configured but no expression evaluator is available"}
	}
	b, err := json.Marshal(job)
	var doc map[string]any
	if err == nil {
		err = json.Unmarshal(b, &doc)
	}
	if err != nil {
		return []string{"validation rules could not be applied: " + err.Error()}
	}
	var out []string
	for i, r := range p.Rules {
		ok, err := p.Exprs.Eval(context.Background(), ExprRule, r.Expr, map[string]any{"job": doc})
		switch {
		case err != nil:
			out = append(out, fmt.Sprintf("validation rule %d could not be evaluated: %s", i+1, err))
		case !ok:
			out = append(out, r.Message)
		}
	}
	return out
}

// strictInt accepts a JSON integer only (no strings, booleans or fractions).
func strictInt(raw json.RawMessage) (int, bool) {
	s := string(bytes.TrimSpace(raw))
	if !regexp.MustCompile(`^-?[0-9]{1,9}$`).MatchString(s) {
		return 0, false
	}
	var n int
	return n, json.Unmarshal(raw, &n) == nil
}

// parseServer reads the "server" field. With a nil policy only the syntax rules apply.
// ParseServerBlock checks one server block of a job by the policy.
func ParseServerBlock(raw json.RawMessage, p *Policy) (ServerSpec, []string) {
	return parseServer(raw, p)
}

func parseServer(raw json.RawMessage, p *Policy) (ServerSpec, []string) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if s == "baseline" {
			return ServerSpec{Baseline: true}, nil
		}
		if s == "stopped" {
			return ServerSpec{Stopped: true}, nil
		}
		if s == "any" {
			return ServerSpec{Any: true}, nil
		}
		return ServerSpec{}, []string{`server: "baseline", "stopped", or an object with image_tag, flags, volumes, service, companions and environment only`}
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return ServerSpec{}, []string{`server: "baseline", or an object with image_tag, flags and volumes only`}
	}
	if _, ok := doc["engine"]; ok {
		return parseEngineServer(doc, p)
	}
	if _, ok := doc["memory_gib"]; ok {
		return ServerSpec{}, []string{"server.memory_gib: only for a job with an engine (server.engine)"}
	}
	for k := range doc {
		if k == "image_name" && p == nil {
			continue // a stored block: the name was set from the configuration when the job was checked
		}
		if k != "image_tag" && k != "flags" && k != "volumes" && k != "service" && k != "companions" && k != "environment" {
			return ServerSpec{}, []string{`server: "baseline", or an object with image_tag, flags, volumes, service, companions and environment only (a job never supplies a whole unit)`}
		}
	}
	if len(doc) == 0 {
		return ServerSpec{}, []string{`server: an empty variant; write "baseline" instead`}
	}
	var errs []string
	spec := ServerSpec{}
	if v, ok := doc["image_tag"]; ok {
		_ = json.Unmarshal(v, &spec.ImageTag)
		switch {
		case p == nil && doc["image_name"] != nil:
			if json.Unmarshal(doc["image_name"], &spec.ImageName) != nil || !ValidImageName(spec.ImageName) || !localTagRE.MatchString(spec.ImageTag) {
				errs = append(errs, "server.image_tag: bad local image")
			}
		case tagRE.MatchString(spec.ImageTag):
		case p != nil && p.LocalTag(spec.ImageTag):
			spec.ImageName = p.LocalImageName
		case p != nil && p.LocalImageName != "" && len(p.LocalImageTags) > 0:
			errs = append(errs, "server.image_tag: must look like 0.35.0, or be the tag of a locally built image ("+strings.Join(p.LocalImageTags, " or ")+")")
		default:
			errs = append(errs, "server.image_tag: must look like 0.35.0")
		}
	} else if doc["image_name"] != nil {
		errs = append(errs, "server.image_tag: a local image needs a tag")
	}
	if v, ok := doc["flags"]; ok {
		var flags map[string]json.RawMessage
		if json.Unmarshal(v, &flags) != nil || flags == nil || len(flags) > 40 {
			errs = append(errs, "server.flags: a map of flag to value (at most 40)")
		}
		spec.Flags = map[string]FlagEdit{}
		for name, rv := range flags {
			if !flagRE.MatchString(name) || len(name) > 64 {
				errs = append(errs, "server.flags: bad flag name (must match ^--[a-z0-9-]+$)")
				continue
			}
			if p != nil && contains(p.ProtectedFlags, name) {
				errs = append(errs, "server.flags: "+name+" may not be changed by a job")
			}
			edit, ok := parseFlagValue(rv)
			if !ok {
				errs = append(errs, "server.flags: bad value for "+name+" (a string matching ^[A-Za-z0-9_./:=,+-]+$, an integer, true, or null)")
			}
			spec.Flags[name] = edit
		}
	}
	if v, ok := doc["volumes"]; ok {
		var vols map[string]json.RawMessage
		if json.Unmarshal(v, &vols) != nil || vols == nil || len(vols) > 8 {
			errs = append(errs, "server.volumes: a map of host path to container path (at most 8)")
		}
		spec.Volumes = map[string]string{}
		for host, rv := range vols {
			rel, ok := HostRel(host)
			allowed := p == nil
			if p != nil {
				for _, pre := range p.VolumeHostPrefixes {
					if strings.HasPrefix(rel, pre) && len(rel) > len(pre) {
						allowed = true
					}
				}
			}
			if !ok || !allowed {
				errs = append(errs, "server.volumes: a host path must be under an allowed directory of the home directory, written ~/..., without '..'")
				continue
			}
			var c string
			cpath, mode, _ := strings.Cut(c, ":")
			if json.Unmarshal(rv, &c) == nil {
				cpath, mode, _ = strings.Cut(c, ":")
			}
			if !cPathRE.MatchString(cpath) || hasDotDot(cpath) || (mode != "" && mode != "ro") || len(cpath) > 200 {
				errs = append(errs, "server.volumes: bad container path (an absolute path, optionally ending in :ro)")
				continue
			}
			spec.Volumes[host] = c
		}
	}
	if v, ok := doc["service"]; ok {
		var settings map[string]json.RawMessage
		if json.Unmarshal(v, &settings) != nil || settings == nil || len(settings) > 16 {
			errs = append(errs, "server.service: a map of [Service] setting to value (at most 16)")
		}
		spec.Service = map[string]string{}
		for _, key := range sortedKeys(settings) {
			rule, known := serviceRules[key]
			if !known || (p != nil && !contains(p.ServiceSettings, key)) {
				allowed := sortedKeys(serviceRules)
				if p != nil {
					allowed = append([]string{}, p.ServiceSettings...)
					sort.Strings(allowed)
				}
				errs = append(errs, "server.service: only these settings may be set: "+strings.Join(allowed, ", "))
				continue
			}
			value := ""
			if n, isInt := strictInt(settings[key]); isInt {
				value = strconv.Itoa(n)
			} else if json.Unmarshal(settings[key], &value) != nil {
				value = ""
			}
			if !rule.re.MatchString(value) {
				errs = append(errs, "server.service: "+key+" must be "+rule.what)
				continue
			}
			spec.Service[key] = value
		}
	}
	if v, ok := doc["environment"]; ok {
		var env map[string]json.RawMessage
		switch {
		case json.Unmarshal(v, &env) != nil || env == nil || len(env) > 16:
			errs = append(errs, "server.environment: a map of variable name to value (at most 16)")
		case p != nil && len(p.EnvironmentNames) == 0:
			errs = append(errs, "server.environment: this daemon allows no environment variables (limits.environment_names is empty)")
		default:
			var more []string
			spec.Environment, more = parseEnvironment(env, p)
			errs = append(errs, more...)
		}
	}
	if v, ok := doc["companions"]; ok {
		var comps map[string]json.RawMessage
		if json.Unmarshal(v, &comps) != nil || comps == nil || len(comps) > 8 {
			errs = append(errs, "server.companions: a map of unit name to stop or keep (at most 8)")
		}
		spec.Companions = map[string]string{}
		for _, name := range sortedKeys(comps) {
			if !unitNameRE.MatchString(name) || (p != nil && !contains(p.Companions, name)) {
				errs = append(errs, "server.companions: only the companion units named in the daemon's configuration may be listed")
				continue
			}
			var what string
			if json.Unmarshal(comps[name], &what) != nil || (what != CompanionStop && what != CompanionKeep) {
				errs = append(errs, "server.companions: "+name+" must be stop or keep")
				continue
			}
			spec.Companions[name] = what
		}
	}
	return spec, errs
}

var (
	envNameRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	envValueRE = regexp.MustCompile(`^[A-Za-z0-9_.,:=/+-]{0,256}$`)
)

// EnvironmentNameAllowed reports whether name matches one of the configured patterns. Each
// pattern is anchored here: ^(?:pattern)$.
func EnvironmentNameAllowed(patterns []string, name string) bool {
	for _, pat := range patterns {
		if re, err := regexp.Compile("^(?:" + pat + ")$"); err == nil && re.MatchString(name) {
			return true
		}
	}
	return false
}

// ValidEnvironmentPattern reports whether pat is a usable name pattern for the configuration.
func ValidEnvironmentPattern(pat string) bool {
	_, err := regexp.Compile("^(?:" + pat + ")$")
	return err == nil && len(pat) <= 200
}

// parseEnvironment checks a server block's environment: each name must be a variable name
// the configuration allows, each value a plain string of the allowed characters, or null to
// remove the baseline's variable. Nothing else reaches the unit file.
func parseEnvironment(env map[string]json.RawMessage, p *Policy) (map[string]FlagEdit, []string) {
	out := map[string]FlagEdit{}
	var errs []string
	for _, name := range sortedKeys(env) {
		if !envNameRE.MatchString(name) || (p != nil && !EnvironmentNameAllowed(p.EnvironmentNames, name)) {
			errs = append(errs, "server.environment: "+name+" is not allowed (its name must match limits.environment_names)")
			continue
		}
		var value *string
		if json.Unmarshal(env[name], &value) != nil || (value != nil && !envValueRE.MatchString(*value)) {
			errs = append(errs, "server.environment: bad value for "+name+" (a string matching ^[A-Za-z0-9_.,:=/+-]{0,256}$, or null)")
			continue
		}
		if value == nil {
			out[name] = FlagEdit{Remove: true}
		} else {
			out[name] = FlagEdit{Value: *value}
		}
	}
	return out, errs
}

var unitNameRE = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,80}\.service$`)

// ValidUnitName reports whether s can name a companion unit.
func ValidUnitName(s string) bool { return unitNameRE.MatchString(s) }

type serviceRule struct {
	re   *regexp.Regexp
	what string
}

var (
	sizeRE       = regexp.MustCompile(`^(infinity|[0-9]{1,15}[KMGT]?|(100|[0-9]{1,2})%)$`)
	durationRE   = regexp.MustCompile(`^(infinity|[0-9]{1,6}(s|min|h)?)$`)
	oomScoreRE   = regexp.MustCompile(`^-?(1000|[0-9]{1,3})$`)
	managedOOMRE = regexp.MustCompile(`^(auto|kill)$`)
	// serviceRules are the [Service] settings this program knows how to check. A setting
	// can be allowed by configuration only if it has a rule here.
	serviceRules = map[string]serviceRule{
		"MemorySwapMax":            {sizeRE, "a size in bytes (optionally with K, M, G or T), a percentage, or infinity"},
		"MemoryHigh":               {sizeRE, "a size in bytes (optionally with K, M, G or T), a percentage, or infinity"},
		"MemoryMax":                {sizeRE, "a size in bytes (optionally with K, M, G or T), a percentage, or infinity"},
		"TimeoutStartSec":          {durationRE, "a time in seconds (optionally with s, min or h), or infinity"},
		"OOMScoreAdjust":           {oomScoreRE, "an integer from -1000 to 1000"},
		"ManagedOOMMemoryPressure": {managedOOMRE, "auto or kill"},
	}
)

// KnownServiceSettings lists the [Service] settings that can be allowed.
func KnownServiceSettings() []string { return sortedKeys(serviceRules) }

func parseFlagValue(raw json.RawMessage) (FlagEdit, bool) {
	s := string(bytes.TrimSpace(raw))
	switch {
	case s == "null":
		return FlagEdit{Remove: true}, true
	case s == "true":
		return FlagEdit{Bare: true}, true
	case regexp.MustCompile(`^-?[0-9]{1,18}$`).MatchString(s):
		return FlagEdit{Value: s}, true
	}
	var v string
	if json.Unmarshal(raw, &v) != nil || !valueRE.MatchString(v) || len(v) > 200 || strings.HasPrefix(v, "--") {
		return FlagEdit{}, false
	}
	return FlagEdit{Value: v}, true
}

// HostRel turns "~/x/y" or "%h/x/y" into "x/y". Anything else is refused.
func HostRel(h string) (string, bool) {
	if len(h) > 200 {
		return "", false
	}
	for _, pre := range []string{"~/", "%h/"} {
		if strings.HasPrefix(h, pre) {
			rel := strings.TrimRight(h[len(pre):], "/")
			if !relPathRE.MatchString(rel) || hasDotDot(rel) {
				return "", false
			}
			for _, part := range strings.Split(rel, "/") {
				if part == "." {
					return "", false
				}
			}
			return rel, true
		}
	}
	return "", false
}

// ValidRelPath reports whether p is a plain path relative to a home directory.
func ValidRelPath(p string) bool { return relPathRE.MatchString(p) && !hasDotDot(p) }

func hasDotDot(p string) bool {
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// reservedHit reports the reserved flag that arg names. The Python tools use argparse, which
// accepts unique prefixes (--ou for --out), so a prefix of a reserved flag counts too.
// resolveFlag says which of the tool's flags an argument sets ("" when the argument is not
// a long flag). special are the flags the queue cares about: injected, forbidden and
// restricted ones. problem is set when the argument must be refused as it stands.
//
// A tool's argument parser accepts unambiguous abbreviations, so "--mod" may mean
// "--models". With the tool's flags listed, the abbreviation is resolved exactly as the
// parser would. Without the list the rule is conservative: anything that could abbreviate
// a special flag counts as that flag, unless it is an exact name in the tool's allow list.
func resolveFlag(tool Tool, arg string, special []string) (name, problem string) {
	head, _, _ := strings.Cut(arg, "=")
	if !strings.HasPrefix(head, "--") || len(head) < 3 {
		return "", ""
	}
	if contains(special, head) {
		return head, ""
	}
	if len(tool.Flags) > 0 {
		if contains(tool.Flags, head) {
			return head, ""
		}
		var match []string
		for _, f := range append(append([]string{}, tool.Flags...), special...) {
			if strings.HasPrefix(f, head) && !contains(match, f) {
				match = append(match, f)
			}
		}
		sort.Strings(match)
		switch len(match) {
		case 0:
			return "", flagText(head) + " is not a flag of this tool (its flags are listed in the configuration)"
		case 1:
			return match[0], ""
		}
		return "", flagText(head) + " is ambiguous: it abbreviates " + strings.Join(match, " and ")
	}
	if contains(tool.Allow, head) {
		return head, ""
	}
	for _, r := range special {
		if strings.HasPrefix(r, head) {
			return r, ""
		}
	}
	return head, ""
}

var flagNameRE = regexp.MustCompile(`^--[A-Za-z0-9][A-Za-z0-9_-]{0,62}$`)

// flagText is a job's flag as it may be repeated in a message.
func flagText(head string) string {
	if flagNameRE.MatchString(head) {
		return head
	}
	return "a flag"
}

func parseSteps(raw json.RawMessage, p *Policy) ([]Step, []string) {
	var docs []map[string]json.RawMessage
	if json.Unmarshal(raw, &docs) != nil || len(docs) < 1 || len(docs) > 20 {
		return nil, []string{"steps: a list of 1 to 20 steps"}
	}
	var errs []string
	var out []Step
	for i, d := range docs {
		w := fmt.Sprintf("step %d", i+1)
		bad := d == nil
		for k := range d {
			if k != "tool" && k != "args" && k != "timeout_min" && k != "stall_fail_min" && k != "gpu_clocks" && k != "disk" && k != "skip_when" && k != "pass_when" {
				bad = true
			}
		}
		if bad {
			errs = append(errs, w+": an object with tool, args and optionally timeout_min, stall_fail_min, gpu_clocks, disk, skip_when and pass_when")
			continue
		}
		var name string
		tool, ok := Tool{}, false
		if json.Unmarshal(d["tool"], &name) == nil {
			tool, ok = p.Tools[name]
		}
		if !ok {
			if len(p.Tools) == 0 {
				errs = append(errs, w+": this machine allowlists no tool (its configuration has no tools): it runs builds and leases, not steps")
			} else {
				errs = append(errs, w+": the tool is not in the allowlist ("+strings.Join(toolNames(p), ", ")+")")
			}
			continue
		}
		args := []string{}
		if v, has := d["args"]; has {
			if json.Unmarshal(v, &args) != nil || args == nil || len(args) > 100 {
				errs = append(errs, w+": args must be a list of at most 100 strings")
				continue
			}
		}
		long := false
		for _, a := range args {
			if len(a) > 300 || ctrlRE.MatchString(a) {
				long = true
			}
		}
		if long {
			errs = append(errs, w+": an argument is too long or holds a control character")
			continue
		}
		if len(tool.Subcommands) > 0 && (len(args) == 0 || !contains(tool.Subcommands, args[0])) {
			errs = append(errs, w+": the first argument must be one of "+strings.Join(tool.Subcommands, ", "))
		}
		baseFlag := ""
		var reserved []string
		for flag, kind := range tool.Inject {
			if kind == InjectBaseURL {
				baseFlag = flag
			} else {
				reserved = append(reserved, flag)
			}
		}
		reserved = append(reserved, tool.Forbid...)
		sort.Strings(reserved)
		value := func(n int) (string, bool) {
			if _, v, has := strings.Cut(args[n], "="); has {
				return v, true
			}
			if n+1 < len(args) {
				return args[n+1], true
			}
			return "", false
		}
		special := append([]string{}, reserved...)
		if baseFlag != "" {
			special = append(special, baseFlag)
		}
		special = append(special, sortedKeys(tool.Restrict)...)
		sort.Strings(special)
		resolved := make([]string, len(args))
		kept := []string{}
		for n := 0; n < len(args); n++ {
			a := args[n]
			name, problem := resolveFlag(tool, a, special)
			if problem != "" {
				errs = append(errs, w+": "+problem)
				continue
			}
			resolved[n] = name
			if contains(reserved, name) {
				head, _, _ := strings.Cut(a, "=")
				what := "forbidden"
				if _, injected := tool.Inject[name]; injected {
					what = "set by the queue"
				}
				if head == name {
					errs = append(errs, w+": "+name+" is "+what+"; a job may not pass it")
				} else if len(tool.Flags) > 0 {
					errs = append(errs, w+": "+flagText(head)+" abbreviates "+name+", which is "+what+"; a job may not pass it")
				} else {
					errs = append(errs, w+": "+flagText(head)+" is a prefix of "+name+", which is "+what+"; if it is a flag of its own, list the tool's flags (flags) or this one (allow) in the tool's configuration")
				}
				continue
			}
			if baseFlag != "" && name == baseFlag {
				if v, has := value(n); !has || v != p.ServerBaseURL {
					errs = append(errs, w+": "+baseFlag+" may only name the configured server")
				}
				if !strings.Contains(a, "=") {
					n++
				}
				continue // the queue adds it itself
			}
			kept = append(kept, a)
		}
		for _, flag := range sortedKeys(tool.Restrict) {
			allowed := tool.Restrict[flag]
			seen := false
			for n := range args {
				if resolved[n] != flag {
					continue
				}
				seen = true
				if v, has := value(n); !has || !contains(allowed, v) {
					errs = append(errs, w+": "+flag+" must be one of "+strings.Join(allowed, ", "))
				}
			}
			if !seen && !tool.RestrictOptional {
				errs = append(errs, w+": "+flag+" must be given (one of "+strings.Join(allowed, ", ")+")")
			}
		}
		st := Step{Tool: name, Args: kept}
		if v, has := d["timeout_min"]; has {
			if json.Unmarshal(v, &st.TimeoutMin) != nil || st.TimeoutMin < 1 || st.TimeoutMin > 2880 || v[0] == '"' {
				errs = append(errs, w+": timeout_min must be a number of minutes from 1 to 2880")
			}
		}
		if v, has := d["stall_fail_min"]; has {
			if json.Unmarshal(v, &st.StallFailMin) != nil || st.StallFailMin < 1 || st.StallFailMin > 1440 || st.StallFailMin != float64(int(st.StallFailMin)) || v[0] == '"' {
				errs = append(errs, w+": stall_fail_min must be a whole number of minutes from 1 to 1440")
			} else if p.StallLimit(name) <= 0 {
				errs = append(errs, w+": stall_fail_min needs the stall check on for the tool "+name+" (its stall_minutes, else limits.stall_minutes, is 0)")
			}
		}
		if v, has := d["gpu_clocks"]; has {
			g, problems := parseGPUSetting(v, w+" gpu_clocks")
			errs = append(errs, problems...)
			st.GPUClocks = g
		}
		if v, has := d["disk"]; has {
			dk, problems := parseStepDisk(v, p, w)
			errs = append(errs, problems...)
			st.Disk = dk
		}
		for _, g := range []struct {
			key string
			env ExprEnv
			dst *string
		}{{"skip_when", ExprSkipWhen, &st.SkipWhen}, {"pass_when", ExprPassWhen, &st.PassWhen}} {
			if v, has := d[g.key]; has {
				if msg := checkGate(p, g.env, v); msg != "" {
					errs = append(errs, w+" "+g.key+": "+msg)
				} else {
					json.Unmarshal(v, g.dst)
				}
			}
		}
		out = append(out, st)
	}
	return out, errs
}

// checkGate reads a gate's expression from its JSON value and type-checks it in the
// environment of its kind. It returns the problem, or "".
func checkGate(p *Policy, env ExprEnv, raw json.RawMessage) string {
	var src string
	if json.Unmarshal(raw, &src) != nil || strings.TrimSpace(src) == "" {
		return "a CEL expression (a string)"
	}
	if p.Exprs != nil {
		if err := p.Exprs.Check(env, src); err != nil {
			return err.Error()
		}
	}
	return ""
}

func toolNames(p *Policy) []string { return sortedKeys(p.Tools) }

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// StepName is the name of step i (0-based): its result directory and its label in posts.
func StepName(i int, s Step) string {
	if s.Tool == BuildTool && len(s.Args) > 0 {
		return fmt.Sprintf("%02d-%s", i+1, s.Args[0])
	}
	name := fmt.Sprintf("%02d-%s", i+1, s.Tool)
	if len(s.Args) > 0 && idRE.MatchString(s.Args[0]) {
		name += "-" + s.Args[0]
	}
	return name
}

// BuildArgv returns the full command line of a step: the tool's argv, the job's arguments,
// then the flags the queue injects.
func BuildArgv(t Tool, s Step, values map[string]string) []string {
	argv := append([]string{}, t.Argv...)
	argv = append(argv, s.Args...)
	for _, flag := range sortedKeys(t.Inject) {
		argv = append(argv, flag, values[t.Inject[flag]])
	}
	return argv
}

// JobFormat describes the job document for clients that write jobs.
type JobFormat struct {
	Fields           map[string]string `json:"fields"`
	Example          json.RawMessage   `json:"example"`
	Tools            map[string]Tool   `json:"tools"`
	ServerRules      map[string]string `json:"server_rules"`
	ProtectedFlags   []string          `json:"protected_flags"`
	VolumePrefixes   []string          `json:"volume_host_prefixes"`
	ServiceSettings  []string          `json:"service_settings"`
	EnvironmentNames []string          `json:"environment_names"`
	LocalImageTags   []string          `json:"local_image_tags,omitempty"`
	LocalImageName   string            `json:"local_image_name,omitempty"`
	Companions       []string          `json:"companions"`
	// Expressions: the variables of each kind of CEL expression (skip_when, pass_when,
	// start_when, and the configuration's validation rules).
	Expressions   map[string][]ExprVar `json:"expressions"`
	GuardDefaults Guards               `json:"guard_defaults"`
	DefaultTopic  string               `json:"default_topic"`
	PriorityRange [2]int               `json:"priority_range"`
	States        []string             `json:"states"`
	Results       string               `json:"results"`
	// BackgroundTools and BackgroundSlots: the background lane (see limits.background_tools).
	BackgroundTools []string `json:"background_tools"`
	BackgroundSlots int      `json:"background_slots"`
	// Kinds: the values of a job's "kind" (the configured usage kinds, "other" and "verify").
	Kinds []string `json:"kinds"`
	// Engines: the model-server engines this daemon is configured for (none: absent).
	Engines []EngineInfo `json:"engines,omitempty"`
	// EngineStates: the named engine settings a job's server block may refer to with
	// "engine_state" (none: absent).
	EngineStates []EngineStateInfo `json:"engine_states,omitempty"`
	// Resources: the resources this daemon is configured for and the tools that require
	// each (none: absent).
	Resources []ResourceInfo `json:"resources,omitempty"`
	// Builds: the build profiles a build job may name (none: builds are off). Their
	// commands, environment and wrapper are not shown.
	Builds []*BuildProfile `json:"builds,omitempty"`
}

// EngineStateInfo names an engine state for the clients that write jobs.
type EngineStateInfo struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Engine      string `json:"engine"`
	ImageTag    string `json:"image_tag"`
}

// EngineInfo describes a configured engine to the clients that write jobs. It holds no path
// of the machine.
type EngineInfo struct {
	Name         string   `json:"name"`
	ImageName    string   `json:"image_name"`
	AllowedFlags []string `json:"allowed_flags"`
	ModelFlags   []string `json:"model_flags"`
	// AllowedRPCPeers: the host:port endpoints a job may name in --rpc (empty: --rpc is not allowed).
	AllowedRPCPeers []string `json:"allowed_rpc_peers,omitempty"`
	// Params: "flags", "env" or "config_file". AllowedEnv: variable -> its rule in words; ForbiddenEnv and
	// EnvPathVars as configured. ModelsMount: "root" or "job_dir"; ExtraMounts: the read-only
	// mounts of a job_dir engine (Source relative to the job's models_dir).
	Params       string            `json:"params"`
	AllowedEnv   map[string]string `json:"allowed_env,omitempty"`
	ForbiddenEnv []string          `json:"forbidden_env,omitempty"`
	EnvPathVars  []string          `json:"env_path_vars,omitempty"`
	ModelsMount  string            `json:"models_mount"`
	ExtraMounts  []EngineMount     `json:"extra_mounts,omitempty"`
	// ConfigFile: for params "config_file", where the rendered file is in the container and
	// which settings a job may give: AllowedConfig maps a dotted path pattern to its rule in
	// words, ConfigPathKeys are the paths whose value is a path in the job's models dir.
	ConfigFile *ConfigFileInfo `json:"config_file,omitempty"`
	// FlagRanges: flag -> [low, high] for the flags that take an integer in a range.
	FlagRanges map[string][2]int `json:"flag_ranges,omitempty"`
	// Role is "worker" for an engine only a peer's lease starts (a job cannot name it; its
	// flags are what a head's server.worker.flags may set). Worker: for an engine whose job
	// needs a worker on another machine, where it runs.
	Role   string      `json:"role,omitempty"`
	Worker *WorkerInfo `json:"worker,omitempty"`
}

// ConfigFileInfo describes the config file of an engine with params "config_file" to the
// clients that write jobs. It holds no path of the machine and not the operator's defaults.
type ConfigFileInfo struct {
	ContainerPath  string            `json:"container_path"`
	Format         string            `json:"format"`
	AllowedConfig  map[string]string `json:"allowed_config,omitempty"`
	ConfigPathKeys []string          `json:"config_path_keys,omitempty"`
}

// WorkerInfo says where an engine's worker runs: the peer machine, the worker engine's name
// there, its port and the flag the engine takes its address with.
type WorkerInfo struct {
	Peer         string `json:"peer,omitempty"`
	PeerSelector string `json:"peer_selector,omitempty"`
	Engine       string `json:"engine"`
	Port         int    `json:"port"`
	Flag         string `json:"flag"`
}

// engineInfos describes the configured engines, by name.
func (p *Policy) engineInfos() []EngineInfo {
	var out []EngineInfo
	for _, name := range sortedKeys(p.Engines) {
		e := p.Engines[name]
		info := EngineInfo{Name: name, ImageName: e.ImageName, AllowedFlags: e.AllowedFlags, ModelFlags: e.ModelFlags, FlagRanges: e.FlagRanges, AllowedRPCPeers: e.AllowedRPCPeers,
			Params: ParamsFlags, ModelsMount: MountRoot, ForbiddenEnv: e.ForbiddenEnvNames, EnvPathVars: e.EnvPathVars}
		if e.TakesEnv() {
			info.Params = ParamsEnv
		}
		if e.TakesConfigFile() {
			info.Params = ParamsConfigFile
			info.ConfigFile = &ConfigFileInfo{ContainerPath: e.ConfigFile.ContainerPath, Format: e.ConfigFile.Format, ConfigPathKeys: e.ConfigPathKeys}
			if len(e.AllowedConfig) > 0 {
				info.ConfigFile.AllowedConfig = map[string]string{}
				for pat, r := range e.AllowedConfig {
					info.ConfigFile.AllowedConfig[pat] = r.Describe()
				}
			}
		}
		info.Role = e.Role
		if w := e.Worker; w != nil {
			info.Worker = &WorkerInfo{Peer: w.Peer, PeerSelector: w.PeerSelector, Engine: w.Engine, Port: w.Port, Flag: w.FlagName()}
		}
		if e.JobDirMount() {
			info.ModelsMount = MountJobDir
			for _, m := range e.ExtraMounts {
				info.ExtraMounts = append(info.ExtraMounts, EngineMount{Source: m.From, Target: m.To, ReadOnly: true})
			}
		}
		if len(e.AllowedEnv) > 0 {
			info.AllowedEnv = map[string]string{}
			for n, r := range e.AllowedEnv {
				info.AllowedEnv[n] = r.Describe()
			}
		}
		out = append(out, info)
	}
	return out
}

// DescribeFormat builds the job format description from the policy.
func DescribeFormat(p *Policy) JobFormat {
	states := make([]string, 0, 8)
	for _, s := range AllJobStates() {
		states = append(states, s.String())
	}
	return JobFormat{
		Fields: map[string]string{
			"id":           "optional; letters, digits, '.', '_', '-', at most 48; names the results directory and the configuration tag of every step; never reused; assigned when left out",
			"owner":        "required; a short name (letters, digits, '.', '_', '-'), or a typed owner \"user:<oidc subject>\" / \"agent:<principal id>\" (required with a web-bundle output sink)",
			"priority":     fmt.Sprintf("integer %d..%d, default 0; higher runs first; ties run in submit order; can be changed while the job is pending; never pre-empts a running job", MinPriority, MaxPriority),
			"kind":         `optional: what the job's machine time counts as in the usage reports ("other" and "verify" are always allowed, the others are the daemon's usage.kinds: see kinds); it overrides the kind of every tool in the job; left out, each step counts as its tool's kind, else "other"`,
			"lane":         `"main" (default): one job at a time, with the model server; "background": runs beside the main lane, up to background_slots at once, and never touches the model server (server must be left out or "any"; every tool must be in background_tools); "build": a build job (see build), implied by a build block`,
			"build":        `a build job, on a daemon with builds (see builds of this description): {"profile": NAME, "repo": NAME (one of the profile's repos) or "url": URL (an https:// or ssh:// URL its repo_patterns allow), "ref": a full commit id or a ref name its refs allow, "params": {NAME: VALUE} (only the profile's params, each by its pattern or values, no leading '-'), "timeout_min": N (at most the profile's)}. The job fetches the commit into a workspace on the machine's RAM disk, runs the profile's commands there (an argument list, never a shell) within the profile's memory claim, and keeps the files of the profile's artifact globs. server, steps, guards, gpu_clocks, kind and quiet are not for a build job; priority, notes, notify, start_when and start_after are`,
			"quiet":        "optional true or false: no build runs while a quiet job runs (a benchmark that builds beside it would skew): the job waits for the running builds to end, and new builds wait for it. The default is true for the lanes in the daemon's builds.quiet_lanes, else false",
			"notes":        "optional free text for people; never posted or logged",
			"labels":       "optional object of up to 32 labels {key: value}: each key 1 to 63 characters of letters, digits, '.', '_', '/' and '-', each value a string of at most 256 characters. Nexus gives them no meaning: they are returned with the job, kept when it is requeued, select jobs in the job list (label=k=v, or label=k for the key alone) and select the jobs a webhook subscription gets events for",
			"server":       `"baseline" (default); "stopped" (the model server is stopped while the job runs; only for tools marked no_server); "any" (background lane only: the server is neither changed nor checked); or an object of edits to the baseline unit: image_tag, flags, volumes, service, companions, environment; or an object with "engine" (see server_rules.engine and the engines of this description): the baseline server is stopped while the job runs and the engine runs instead; or an object with "engine_state": the name of a stored engine state (see engine_states of this description), plus optional overrides image_tag, flags, env, config, models_dir, memory_gib (in flags, env and config each key is merged alone, config down to its settings, null removes one): the job keeps the resolved settings`,
			"steps":        "1 to 20 objects {tool, args, timeout_min?, stall_fail_min?, gpu_clocks?, disk?, skip_when?, pass_when?}; tool must be in tools; args is a list of strings passed as an argument list, never through a shell; stall_fail_min (1 to 1440) stops the step when its reported progress has been stalled that long (needs the stall check on for the step's tool: its stall_minutes, else limits.stall_minutes, above 0); gpu_clocks is the step's GPU clock setting (see the job's gpu_clocks) and replaces the job's for this step; disk is {volume, expect_gib} (volume is a name from the daemon's disk.volumes, expect_gib from 0.1 to 100000): how much the step will write there. Before the step starts, when the volume's free space minus expect_gib is below its minimum free space the step is refused (error code disk_low, with the numbers in the job's error detail), the later steps are skipped and the job fails; a volume that is not mounted refuses it with error code disk_unavailable; a step without disk is not checked; skip_when and pass_when are CEL expressions: skip_when is evaluated before the step and true skips it (the step counts as passed), pass_when is evaluated when the tool exited 0 and false fails the step with error code pass_when_false (the expression is in the job's error detail); a gate that cannot be evaluated fails the step with pass_when_error or skip_when_error",
			"guards":       "optional {min_mem_available_gib, step_timeout_min, job_timeout_min}; a step is stopped, and an engine that is starting is stopped and the job fails (error guard), when the test machine's MemAvailable falls below the minimum; a time limit passing stops a step too",
			"notify":       "optional {topic, spans}; spans=false posts only the start and the finish of the job",
			"gpu_clocks":   "optional, main lane only, needs gpu_clocks.driver set on the daemon: pins the GPU's clocks for the steps. \"auto\", or an object {performance_level?, <clock>: MHz or a list of MHz, ...}; the clock names (for example sclk, mclk, fclk, socclk on an AMD GPU) and the MHz levels are those the device lists, and a request for another is refused with the levels it offers; any clock implies the device's pinning level (manual on an AMD GPU), and a different performance_level with clocks is refused; a clock that is not named stays free. A step's own gpu_clocks replaces the job's for that step. Each step with a setting is applied after the server is healthy and before the step starts, then settled for gpu_settle_s seconds, read back (a mismatch fails the step without running it: gpu_clocks_mismatch; a failed write is gpu_clocks_apply), and put back after the step. Every step of a job that sets gpu_clocks anywhere, auto steps included, records the clocks at 1 Hz in its result directory (gpu_clocks.jsonl: t, ts, level, clocks{domain: MHz}) and a gpu_clocks summary (clocks{domain: min, mean, max MHz})",
			"start_when":   "optional CEL expression (see expressions.start_when for its variables): while the job is pending the queue evaluates it each time it chooses the next job, and passes the job over until it gives true; the job shows why it waits (false, or the evaluation error). It is type-checked when the job is submitted; an expression whose worst case is over the cost limit is refused",
			"start_after":  "optional list of 1 to 50 job ids (pending, running, paused or finished; not the job itself; no cycle): the job waits, without holding up the jobs behind it, until every one is done, then start_when applies. When one ends failed or cancelled the job does not run: it ends cancelled with error dependency_failed (the dependency's id and state in error_detail), and so do the jobs that wait for it. A dependency that is requeued counts by its newest attempt, so the waiting jobs wait again; the job shows each dependency's state",
			"gpu_settle_s": "optional, 0 to 60: seconds to wait after the clocks are set and verified, before the step starts; default gpu_clocks.settle_seconds (2)",
		},
		Example: json.RawMessage(`{"id":"ram16g","owner":"research","priority":10,"server":{"flags":{"--cache-ram-bytes":"17179869184","--log-level":"debug"}},"steps":[{"tool":"compaction_cost","args":["exp3","--cases","w102-k3wjpm","--reps","1","--arms","ii"]}],"guards":{"min_mem_available_gib":6}}`),
		Tools:   p.Tools,
		ServerRules: map[string]string{
			"image_tag":   "X.Y.Z (a release, on the baseline's image name), or a tag matching one of local_image_tags (an image built on the test machine, under local_image_name; never pulled); the image must already be on the test machine",
			"flags":       "map of flag (^--[a-z0-9-]+$) to value: a string (^[A-Za-z0-9_./:=,+-]+$) or integer replaces the flag's value in place, or adds the flag at the end of the command if the baseline lacks it; null removes the flag; true adds a flag without a value",
			"volumes":     "map of host path (~/<allowed prefix>..., no '..') to container path (absolute, optional :ro)",
			"service":     "map of a [Service] setting to its value; only the settings in service_settings, each checked (sizes, percentages, times, infinity)",
			"environment": "map of variable name (matching environment_names) to a string of ^[A-Za-z0-9_.,:=/+-]{0,256}$, or null to remove the baseline's variable; each becomes an Environment= line of the [Container] section",
			"companions":  `map of a companion unit (only those in companions) to "stop" or "keep" (the default): a stopped companion is stopped after the variant is installed and started again when the machine leaves it`,
			"engine":      `an object {"engine": NAME, "image_tag": TAG, "flags": {...} or "env": {...} or "config": {...}, "models_dir": "family/variant", "memory_gib": N}, for main-lane jobs on a daemon that configures the engine NAME (see engines, which says for each engine whether it takes flags, env or config and whether it takes models_dir): the baseline server is stopped, the engine runs from the image NAME:TAG on the test machine (never pulled) as a transient unit, and the baseline server is started again afterwards. flags: only the engine's allowed_flags (a model flag takes a path relative to the models root, such as "family/model-Q4.gguf"); use true for a flag without a value. env: only the engine's allowed_env variables (0 to 40; an empty map is the same as none), each value by its rule (a path variable takes a path relative to models_dir); forbidden_env names are refused. config (engines with params config_file, whose server reads every setting from one YAML file): a nested object of settings, merged over the operator's defaults and written to a file the container reads read-only; every setting (a path such as models.NAME.max-num-seqs) must match an allowed_config pattern of the engine's config_file and its rule (a "*" in a pattern is one name), a setting is a string, a number or true/false (no list, no null), and a config_path_keys setting takes a path relative to models_dir; anything not allowed is refused with its path named. models_dir (engines with models_mount job_dir): the one directory under the models root that is mounted read-only in the container; it must exist and stay inside the root. memory_gib (1 to 1024) limits its container. volumes, service, environment and companions do not apply`,
			"whole":       "a job never supplies a whole unit file; use job_render to see the unit that would be installed",
		},
		ProtectedFlags:   p.ProtectedFlags,
		VolumePrefixes:   p.VolumeHostPrefixes,
		ServiceSettings:  p.ServiceSettings,
		EnvironmentNames: p.EnvironmentNames,
		LocalImageTags:   p.LocalImageTags,
		LocalImageName:   p.LocalImageName,
		Companions:       p.Companions,
		GuardDefaults:    p.DefaultGuards,
		DefaultTopic:     p.DefaultTopic,
		PriorityRange:    [2]int{MinPriority, MaxPriority},
		States:           states,
		Results:          "numbers, booleans and short id-like strings only; free text from experiment output is never returned or posted",
		BackgroundTools:  p.BackgroundTools,
		BackgroundSlots:  p.BackgroundSlots,
		Kinds:            p.JobKindNames(),
		Engines:          p.engineInfos(),
		Resources:        p.resourceInfos(),
		Builds:           p.buildInfos(),
		Expressions:      expressionDocs(),
	}
}

// expressionDocs lists the variables of each kind of CEL expression, by the field that holds it.
func expressionDocs() map[string][]ExprVar {
	out := map[string][]ExprVar{}
	for _, env := range ExprEnvs() {
		out[string(env)] = ExprVariables(env)
	}
	return out
}

// RunsBefore is the queue's order: a runs before b when it has the higher priority; then
// the lower position (set by a move); then, when its server configuration is the installed
// one and b's is not (so the server is not restarted needlessly); then the earlier submit
// time. Priority always wins over a matching configuration.
func RunsBefore(a, b *Job, installedKey string) bool {
	if a.Priority != b.Priority {
		return a.Priority > b.Priority
	}
	if a.Position != b.Position {
		return a.Position < b.Position
	}
	if am, bm := a.ServerKey == installedKey, b.ServerKey == installedKey; am != bm {
		return am
	}
	if !a.SubmittedAt.Equal(b.SubmittedAt) {
		return a.SubmittedAt.Before(b.SubmittedAt)
	}
	return a.ID < b.ID
}

// Move targets.
const (
	MoveTop    = "top"
	MoveBottom = "bottom"
	MoveBefore = "before"
	MoveAfter  = "after"
)

// PlanMove works out the new positions for moving job id within its priority level. order
// is every pending job in run order. The whole level is renumbered below zero, so its order
// becomes explicit and jobs submitted later (position 0) come after it.
func PlanMove(order []*Job, id, to, ref string) (map[string]int, error) {
	bad := func(msg string) (map[string]int, error) { return nil, &ValidationError{Problems: []string{msg}} }
	var job *Job
	for _, j := range order {
		if j.ID == id {
			job = j
		}
	}
	if job == nil {
		return nil, ErrNotPending
	}
	var level []*Job // the job's priority level without the job, in run order
	for _, j := range order {
		if j.Priority == job.Priority && j.ID != id {
			level = append(level, j)
		}
	}
	at := -1
	switch to {
	case MoveTop:
		at = 0
	case MoveBottom:
		at = len(level)
	case MoveBefore, MoveAfter:
		for i, j := range level {
			if j.ID == ref {
				at = i
			}
		}
		if at < 0 {
			return bad("ref: must be another pending job with the same priority (a move stays within a priority level; use reprioritize to change levels)")
		}
		if to == MoveAfter {
			at++
		}
	default:
		return bad("to: one of top, bottom, before, after")
	}
	next := append(append(append([]*Job{}, level[:at]...), job), level[at:]...)
	out := make(map[string]int, len(next))
	for i, j := range next {
		out[j.ID] = i - len(next)
	}
	return out, nil
}

// parseRemoteDevices reads a job's "principal" and "remote_devices".
func parseRemoteDevices(doc map[string]json.RawMessage, job *JobSpec) []string {
	var errs []string
	if v, ok := doc["principal"]; ok {
		if json.Unmarshal(v, &job.Principal) != nil || len(job.Principal) > 256 || ctrlRE.MatchString(job.Principal) {
			errs = append(errs, "principal: text of at most 256 characters")
		}
	}
	if v, ok := doc["remote_devices"]; ok {
		var sels []rootdomain.RemoteDeviceSelector
		dec := json.NewDecoder(bytes.NewReader(v))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&sels); err != nil {
			return append(errs, `remote_devices: a list of {"kind": "adb", "owner": "...", "serial": "..."}`)
		}
		if err := rootdomain.ValidateRemoteDeviceSelectors(sels); err != nil {
			return append(errs, strings.TrimSuffix(err.Error(), ": "+rootdomain.ErrValidation.Error()))
		}
		job.RemoteDevices = sels
	}
	return errs
}

// ValidHiveProjectID reports whether id has the form of a Hive project ID. Whether the project
// exists and whether the caller may bind a job to it is the service's check.
func ValidHiveProjectID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}
