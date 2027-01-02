package domain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// Builds: a job in the build lane fetches one commit of a repository into a workspace on a RAM
// disk, runs the commands of an operator-defined build profile there and keeps the files the
// profile names as the job's artifacts. A job only picks a profile, a repository the profile
// allows, a ref and the parameters the profile declares; the commands, the environment, the
// artifact globs and the limits are the operator's (README, "Builds").

// LaneBuild is the lane of build jobs: beside the main lane, admitted by memory claim.
const LaneBuild = "build"

// KindBuild is the usage kind of a build job's time.
const KindBuild = "build"

// Error codes of a build job.
const (
	CodeBuildFetch        = "fetch_failed"      // the commit could not be fetched
	CodeClaimExceeded     = "claim_exceeded"    // a step used more memory than the job claimed and was killed
	CodeWorkspaceNotRAM   = "workspace_not_ram" // builds.workspace_root is not a RAM disk (tmpfs)
	CodeBuildProfileGone  = "build_profile_gone"
	CodeArtifactsFailed   = "artifacts_failed" // an artifact was missing, a link, outside the workspace or over its cap
	CodeWorkspaceNoMemory = "workspace_no_room"
)

// Error codes of a cloud build job (design section 10). A cloud step that ends with one
// of them ends the job with it.
const (
	CodeCloudLost            = "cloud_lost"            // the task could not be found again
	CodeCloudStaging         = "cloud_staging"         // staging the source or the outputs failed
	CodeCloudCapacity        = "cloud_capacity"        // the task did not start within max_queue_minutes
	CodeCloudCredentials     = "cloud_credentials"     // the provider refused the pool's credentials
	CodeCloudCredentialsTTL  = "cloud_credentials_ttl" // the credentials cannot sign URLs that live long enough
	CodeCloudPoolNotBrokered = "cloud_pool_not_brokered"
	CodeCloudImagePull       = "cloud_image_pull"  // the provider could not pull the image
	CodeCloudSecret          = "cloud_secret"      // a secret the task names could not be read
	CodeCloudLimits          = "cloud_limits"      // the task asked more than the pool allows
	CodeCloudInterrupted     = "cloud_interrupted" // the provider reclaimed the task (spot)
)

// IsCloudCode says whether code is one of the cloud error codes.
func IsCloudCode(code string) bool {
	switch code {
	case CodeCloudLost, CodeCloudStaging, CodeCloudCapacity, CodeCloudCredentials, CodeCloudCredentialsTTL, CodeCloudPoolNotBrokered,
		CodeCloudImagePull, CodeCloudSecret, CodeCloudLimits, CodeCloudInterrupted:
		return true
	}
	return false
}

// RetryableCloud reports whether a cloud build that ended failed with code gets another
// attempt while its profile's retries remain (design section 10): the provider reclaimed
// the task, it did not start in time, staging failed, or the task was lost. A failed
// command, a cancel, or a code that would fail the same way again (cloud_image_pull,
// cloud_secret, cloud_limits, cloud_credentials*) is not retried.
func RetryableCloud(code string) bool {
	switch code {
	case CodeCloudInterrupted, CodeCloudCapacity, CodeCloudStaging, CodeCloudLost:
		return true
	}
	return false
}

// CloudAttempt is one ended attempt of a cloud job: its task name and the code it ended with.
type CloudAttempt struct {
	Task    string     `json:"task"`
	Code    string     `json:"code"`
	Detail  string     `json:"detail,omitempty"`
	EndedAt *time.Time `json:"ended_at,omitempty"`
}

// CloudAttemptTask is the task name of attempt n (1-based) of a job whose first attempt's
// task is base: a new name, and so a new staging prefix, for each attempt after the first.
func CloudAttemptTask(base string, n int) string {
	if n <= 1 {
		return base
	}
	return fmt.Sprintf("%s-a%d", base, n)
}

// ReasonReporter is a StepProcess that can say, once it is done, the machine-readable
// reason it ended with (a cloud error code or claim_exceeded; "" for a plain exit).
type ReasonReporter interface {
	Reason() string
}

// DetailReporter is a StepProcess that can say, once it is done, a free-text cause it
// ended with, for the job's error detail ("" for none). A cloud step reports what the
// stager or the provider said.
type DetailReporter interface {
	Detail() string
}

// ReasonedError is an error that carries a machine-readable reason (a cloud error code).
type ReasonedError interface {
	error
	StepReason() string
}

// ReasonOf is the reason an error carries anywhere in its chain, "" when none.
func ReasonOf(err error) string {
	var re ReasonedError
	if errors.As(err, &re) {
		return re.StepReason()
	}
	return ""
}

// BuildTool is the tool name of a build job's steps: no configured tool can have it (a
// tool's name may not start with '@'), so nothing of a tool's settings applies to them.
const BuildTool = "@build"

// Errors of the artifact endpoints.
var (
	// ErrArtifactsDisabled: the switch builds.serve_artifacts is off.
	ErrArtifactsDisabled = errors.New("build artifacts are not served by config (builds.serve_artifacts)")
	// ErrNotABuild: the job is not a build job.
	ErrNotABuild = errors.New("the job is not a build job")
)

// ArtifactReader opens one regular file of a job's results directory for reading, with the
// confinement of the output reads (no link on the path, not outside the directory).
type ArtifactReader interface {
	OpenFile(ctx context.Context, jobID, rel string) (io.ReadCloser, int64, error)
	// RemoveDir removes a directory of a job's results directory with what is in it (the
	// artifacts the retention ends).
	RemoveDir(ctx context.Context, jobID, rel string) error
}

// BuildFetchStep is the name of a build job's first step (the fetch of the commit).
const BuildFetchStep = "fetch"

// The placeholders of a build profile's argv, env and artifact globs, besides its params.
const (
	BuildWorkspace = "workspace" // the job's workspace directory (the checkout)
	BuildRef       = "ref"       // the ref the job named
	BuildCommit    = "commit"    // the commit the fetch resolved (40 hexadecimal digits)
	BuildArtifacts = "artifacts" // the job's artifact directory (under its results directory)
)

// BuildSettings is the builds block of the configuration.
type BuildSettings struct {
	WorkspaceRoot  string
	Slots          int
	KeepWorkspaces bool
	// RetentionDays and MaxArtifactsGiB bound the artifacts of finished build jobs.
	RetentionDays   int
	MaxArtifactsGiB float64
	// ServeArtifacts: the artifact list and fetch endpoints answer (builds.serve_artifacts).
	ServeArtifacts bool
	// QuietLanes: jobs of these lanes are quiet unless they say "quiet": false.
	QuietLanes []string
	Profiles   map[string]*BuildProfile
}

// BuildProfile is what may be built and how: one entry of builds.profiles.
type BuildProfile struct {
	Name string `json:"name"`
	// Repos: repository name -> URL (the job names the repository). RepoPatterns: anchored
	// regular expressions a URL the job gives must match. One or both.
	Repos        map[string]string     `json:"repos,omitempty"`
	RepoPatterns []string              `json:"repo_patterns,omitempty"`
	Refs         []string              `json:"refs,omitempty"`
	Params       map[string]BuildParam `json:"params,omitempty"`
	Steps        []BuildStep           `json:"steps"`
	Image        string                `json:"image,omitempty"`
	Runtime      string                `json:"runtime,omitempty"`
	Volumes      []string              `json:"volumes,omitempty"`
	Isolation    string                `json:"isolation,omitempty"`
	Allow        []string              `json:"allow,omitempty"`
	// Devices are the host device classes (gpu, npu, rdma) the steps' container gets, and
	// Capabilities the host capabilities (a kernel module, gpu.amd, gpu.nvidia, cuda, ...) a
	// machine must have to run the build. Both are placement requirements as well.
	Devices      []rootdomain.DeviceClass `json:"devices,omitempty"`
	Capabilities []string                 `json:"capabilities,omitempty"`
	// Network is "" (the runtime's default network) or "none" (loopback only, offline).
	Network   string            `json:"network,omitempty"`
	Env       map[string]string `json:"-"`
	Wrapper   []string          `json:"-"`
	Artifacts []string          `json:"artifacts"`
	// MaxArtifactMiB caps one file, MaxJobArtifactsMiB the job's files together.
	MaxArtifactMiB     int `json:"max_artifact_mib"`
	MaxJobArtifactsMiB int `json:"max_job_artifacts_mib"`
	// MemoryGiB is the job's claim: the workspace on the RAM disk and the build's own memory,
	// enforced as the steps' memory limit.
	MemoryGiB  int `json:"memory_gib"`
	TimeoutMin int `json:"timeout_min"`
	// Retries: how often a cluster head places a build of the profile again after it failed
	// for its machine's sake (README, "Cluster: a head and members"). For a cloud profile it
	// is also how many fresh attempts a node without a head gives a build that ended with a
	// retryable cloud code (RetryableCloud).
	Retries int `json:"retries,omitempty"`
	// Preemptible: a cluster job's drain may pause a running build of the profile and resume
	// it after the job (the head's cluster.preempt_builds).
	Preemptible bool `json:"preemptible,omitempty"`
	// CPUWeight ("idle" or 1 to 10000) and IOWeight (1 to 10000) are the steps' scheduling
	// weights, so a build yields the machine to everything else.
	CPUWeight string `json:"cpu_weight"`
	IOWeight  int    `json:"io_weight"`
	// Cloud-only keys (runtime cloud:<pool>). CPUs is a provider sizing hint only, never
	// scheduled (0: derived from MemoryGiB); DiskGiB defaults to 20; Arch to amd64; Secrets
	// maps an env name to a provider secret reference.
	CPUs    int               `json:"cpus,omitempty"`
	DiskGiB int               `json:"disk_gib,omitempty"`
	GPUs    int               `json:"gpus,omitempty"`
	Arch    string            `json:"arch,omitempty"`
	Secrets map[string]string `json:"-"`
}

// BuildParam is a parameter a job may give: a value that matches Pattern, or one of Values.
type BuildParam struct {
	Pattern string   `json:"pattern,omitempty"`
	Values  []string `json:"values,omitempty"`
	Default *string  `json:"default,omitempty"`
}

// BuildStep is one command of a profile.
type BuildStep struct {
	Name string   `json:"name"`
	Argv []string `json:"-"`
}

// MemorySettings is the memory block: what jobs may claim on this machine.
type MemorySettings struct {
	CapacityGiB float64
	// ReservedGiB is memory used by services nexus does not schedule; it is taken off
	// the capacity.
	ReservedGiB float64
	// BaselineGiB is what the baseline model server holds while it runs (an idle main lane
	// with the baseline up counts this much).
	BaselineGiB float64
	// ModelsPool and BuildsPool cap the claims of the main lane and of the build lane; 0
	// is no pool (one shared capacity, first come first served).
	ModelsPool, BuildsPool float64
}

// Usable is the capacity less the reserved memory.
func (m *MemorySettings) Usable() float64 { return m.CapacityGiB - m.ReservedGiB }

// MainClaimUnenforced says why a main-lane claim of gib can never fit (more than the usable
// memory, or than pools.models), "" when it can. Such a job does not wait for memory: it
// runs as it would without claims, and the answers that can tell say so (the caller adds
// whose claim it is).
func (m *MemorySettings) MainClaimUnenforced(gib float64) string {
	switch {
	case m == nil:
		return ""
	case gib > m.Usable():
		return fmt.Sprintf("claim %g GiB exceeds the usable %g GiB (memory.capacity_gib less reserved_gib)", gib, m.Usable())
	case m.ModelsPool > 0 && gib > m.ModelsPool:
		return fmt.Sprintf("claim %g GiB exceeds the models pool of %g GiB (memory.pools.models)", gib, m.ModelsPool)
	}
	return ""
}

// BuildSpec is a build job's build block, as stored: the profile, the repository (its name
// when the profile names it) and its URL, the ref, the parameters with their defaults, and
// the claim taken from the profile when the job was submitted.
type BuildSpec struct {
	Profile    string            `json:"profile"`
	Repo       string            `json:"repo,omitempty"`
	URL        string            `json:"url"`
	Ref        string            `json:"ref"`
	Params     map[string]string `json:"params,omitempty"`
	MemoryGiB  int               `json:"memory_gib"`
	TimeoutMin int               `json:"timeout_min"`
}

// RepoKey names the repository in a workspace's directory name: the profile's name for it,
// else a digest of its URL.
func (b *BuildSpec) RepoKey() string {
	if b.Repo != "" {
		return b.Repo
	}
	sum := sha256.Sum256([]byte(b.URL))
	return "u-" + hex.EncodeToString(sum[:6])
}

// FromRepos reports whether the URL is one the operator wrote in the profile's repos (only
// those may use a scheme other than https and ssh, such as a local path).
func (b *BuildSpec) FromRepos() bool { return b.Repo != "" }

var (
	commitRE     = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	refRE        = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,200}$`)
	buildValueRE = regexp.MustCompile(`^[A-Za-z0-9_./:=,+@-]{0,200}$`)
	repoURLRE    = regexp.MustCompile(`^(https|ssh)://[A-Za-z0-9._~@:+-]+(/[A-Za-z0-9._~+-]+)+/?$`)
	placeRE      = regexp.MustCompile(`\{([A-Za-z0-9_]*)\}`)
	buildNameRE  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
)

// ValidBuildName reports whether s can name a profile, a repository, a parameter or a step.
func ValidBuildName(s string) bool { return buildNameRE.MatchString(s) }

// ValidCommit reports whether s is a full commit id (SHA-1 or SHA-256).
func ValidCommit(s string) bool { return commitRE.MatchString(s) }

// ValidRef reports whether s is a ref a job may give: a full commit id, or a ref name of safe
// characters (no leading '-', no "..", no "//", no "@{", not ending in "/" or ".lock") that
// matches one of the profile's ref patterns.
func ValidRef(s string, patterns []string) bool {
	if ValidCommit(s) {
		return true
	}
	if !refRE.MatchString(s) || strings.HasPrefix(s, "-") || strings.HasPrefix(s, "/") || strings.Contains(s, "..") ||
		strings.Contains(s, "//") || strings.HasSuffix(s, "/") || strings.HasSuffix(s, ".lock") || strings.HasPrefix(s, ".") {
		return false
	}
	return matchesAny(s, patterns)
}

// ValidJobRepoURL reports whether a URL a job gives is safe to hand to git: https or ssh only,
// no leading '-', no spaces, quotes, "..", '%' or other transports (ext::, file, local paths).
func ValidJobRepoURL(u string) bool {
	return len(u) <= 300 && repoURLRE.MatchString(u) && !strings.Contains(u, "..") && !strings.Contains(u, "::")
}

func matchesAny(s string, patterns []string) bool {
	for _, pat := range patterns {
		if re, err := regexp.Compile(pat); err == nil && ValidLocalTagPattern(pat) && re.MatchString(s) {
			return true
		}
	}
	return false
}

// ValidBuildValue reports whether a parameter's value may reach an argument list: safe
// characters only and no leading '-', whatever the profile's own pattern allows.
func ValidBuildValue(v string) bool {
	return buildValueRE.MatchString(v) && !strings.HasPrefix(v, "-")
}

// Accepts reports whether v is a value of the parameter.
func (p BuildParam) Accepts(v string) bool {
	if !ValidBuildValue(v) {
		return false
	}
	if len(p.Values) > 0 {
		return contains(p.Values, v)
	}
	if p.Pattern == "" {
		return false
	}
	re, err := regexp.Compile(p.Pattern)
	return err == nil && ValidLocalTagPattern(p.Pattern) && re.MatchString(v)
}

// Placeholders lists the {names} in s.
func Placeholders(s string) []string {
	var out []string
	for _, m := range placeRE.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

// ExpandBuild replaces each {name} of s by its value. The values were checked (parameters by
// their rules, the paths are the daemon's own), and each is put into one argument: nothing is
// split or read by a shell.
func ExpandBuild(s string, vals map[string]string) string {
	return placeRE.ReplaceAllStringFunc(s, func(m string) string {
		if v, ok := vals[m[1:len(m)-1]]; ok {
			return v
		}
		return m
	})
}

// BuildValues are the values the placeholders of a job's profile take.
func BuildValues(b *BuildSpec, workspace, commit, artifacts string) map[string]string {
	vals := map[string]string{BuildWorkspace: workspace, BuildRef: b.Ref, BuildCommit: commit, BuildArtifacts: artifacts}
	for k, v := range b.Params {
		vals[k] = v
	}
	return vals
}

// StepLaunchContainer is the runner.step_launch value that starts every step in a containerd
// workload (steprun.ContainerRunner).
const StepLaunchContainer = "container"

// NeedsContainerSteps reports whether the profile's image can only run as a containerd
// workload: runtime containerd or kata. Podman images (runtime empty or podman) run with any
// runner.step_launch.
func (p *BuildProfile) NeedsContainerSteps() bool {
	return p.Image != "" && (p.Runtime == "containerd" || p.Runtime == "kata")
}

// CheckStepLaunch checks the profile against runner.step_launch: an image under containerd or
// kata runs only when steps are launched in containers, never as the raw step on the host.
func (p *BuildProfile) CheckStepLaunch(stepLaunch string) error {
	if p.NeedsContainerSteps() && stepLaunch != StepLaunchContainer {
		return fmt.Errorf("runtime: %s needs runner.step_launch: container (runner.step_launch is %q, which would run the step on the host, not in the image)", p.Runtime, stepLaunch)
	}
	return nil
}

// CheckProfile checks a profile for the configuration; the error says which key is wrong.
func (p *BuildProfile) Check() error {
	if len(p.Repos) == 0 && len(p.RepoPatterns) == 0 {
		return fmt.Errorf("repos or repo_patterns: name at least one repository or URL pattern")
	}
	for name, u := range p.Repos {
		if !ValidBuildName(name) {
			return fmt.Errorf("repos.%s: a repository name is lower case letters, digits, '_' and '-', starting with a letter, at most 32", name)
		}
		if strings.TrimSpace(u) == "" || strings.HasPrefix(u, "-") || strings.ContainsAny(u, " \t\r\n") {
			return fmt.Errorf("repos.%s: a URL or path git can fetch, with no spaces and not starting with '-'", name)
		}
	}
	for _, pat := range append(append([]string{}, p.RepoPatterns...), p.Refs...) {
		if !ValidLocalTagPattern(pat) {
			return fmt.Errorf("repo_patterns and refs: %q is not an anchored regular expression (^...$)", pat)
		}
	}
	known := map[string]bool{BuildWorkspace: true, BuildRef: true, BuildCommit: true, BuildArtifacts: true}
	for name, prm := range p.Params {
		if !ValidBuildName(name) || known[name] {
			return fmt.Errorf("params.%s: a parameter name is lower case letters, digits, '_' and '-', starting with a letter, and not one of workspace, ref, commit, artifacts", name)
		}
		if (prm.Pattern == "") == (len(prm.Values) == 0) {
			return fmt.Errorf("params.%s: give pattern or values, not both", name)
		}
		if prm.Pattern != "" && !ValidLocalTagPattern(prm.Pattern) {
			return fmt.Errorf("params.%s.pattern: an anchored regular expression (^...$)", name)
		}
		for _, v := range prm.Values {
			if !ValidBuildValue(v) {
				return fmt.Errorf("params.%s.values: %q has characters a value may not have (or starts with '-')", name, v)
			}
		}
		if prm.Default != nil && !prm.Accepts(*prm.Default) {
			return fmt.Errorf("params.%s.default: %q is not a value the parameter accepts", name, *prm.Default)
		}
	}
	for name := range p.Params {
		known[name] = true
	}
	placeholders := func(where, s string) error {
		for _, ph := range Placeholders(s) {
			if !known[ph] {
				return fmt.Errorf("%s: {%s} is neither a parameter of the profile nor workspace, ref, commit or artifacts", where, ph)
			}
		}
		return nil
	}
	if len(p.Steps) == 0 || len(p.Steps) > 20 {
		return fmt.Errorf("steps: 1 to 20 commands")
	}
	seen := map[string]bool{}
	for i, st := range p.Steps {
		if !ValidBuildName(st.Name) || st.Name == BuildFetchStep || seen[st.Name] {
			return fmt.Errorf("steps[%d].name: a name of lower case letters, digits, '_' and '-', unique in the profile and not %q", i, BuildFetchStep)
		}
		seen[st.Name] = true
		if len(st.Argv) == 0 || st.Argv[0] == "" || strings.Contains(st.Argv[0], "{") {
			return fmt.Errorf("steps[%d].argv: a command and its arguments (the command itself takes no placeholder)", i)
		}
		for _, a := range st.Argv {
			if err := placeholders(fmt.Sprintf("steps[%d].argv", i), a); err != nil {
				return err
			}
		}
	}
	for k, v := range p.Env {
		if !envNameRE.MatchString(k) {
			return fmt.Errorf("env: %q is not a variable name", k)
		}
		if err := placeholders("env."+k, v); err != nil {
			return err
		}
	}
	if len(p.Wrapper) > 0 && !strings.HasPrefix(p.Wrapper[0], "/") {
		return fmt.Errorf("wrapper: the first word is an absolute path")
	}
	cloudPool, isCloud := CloudPoolOfRuntime(p.Runtime)
	switch {
	case isCloud:
		if err := p.validateCloudShape(cloudPool); err != nil {
			return err
		}
	case p.Runtime == "", p.Runtime == "podman", p.Runtime == "containerd", p.Runtime == "kata":
	default:
		return fmt.Errorf("runtime: must be one of podman, containerd, kata or cloud:<pool> (got %q)", p.Runtime)
	}
	if err := p.validateCloudKeys(isCloud); err != nil {
		return err
	}
	if p.Image != "" && len(p.Wrapper) > 0 {
		return fmt.Errorf("image and wrapper cannot both be set")
	}
	if (p.Runtime != "" || len(p.Volumes) > 0) && p.Image == "" {
		return fmt.Errorf("image is required when runtime or volumes is set")
	}
	if (len(p.Devices) > 0 || len(p.Capabilities) > 0 || p.Network != "") && p.Image == "" {
		return fmt.Errorf("image is required when devices, capabilities or network is set")
	}
	for i, d := range p.Devices {
		switch d {
		case rootdomain.DeviceClassGPU, rootdomain.DeviceClassNPU, rootdomain.DeviceClassRDMA:
		default:
			return fmt.Errorf("devices[%d]: one of gpu, npu, rdma (got %q)", i, d)
		}
	}
	for i, c := range p.Capabilities {
		if !capabilityRE.MatchString(c) {
			return fmt.Errorf("capabilities[%d]: %q is not a capability name", i, c)
		}
	}
	switch p.Network {
	case "", string(rootdomain.NetworkNone):
	default:
		return fmt.Errorf(`network: "" (the default network) or "none" (got %q)`, p.Network)
	}
	if p.Network == string(rootdomain.NetworkNone) && strings.EqualFold(p.Isolation, "sandbox") {
		return fmt.Errorf("network: none and isolation: sandbox are mutually exclusive (a sandbox reaches its allow list through its own network)")
	}
	if strings.EqualFold(p.Runtime, "kata") {
		if len(p.Devices) > 0 {
			return fmt.Errorf("devices: not supported with runtime kata (it takes no shared or CDI devices)")
		}
		if p.Network != "" {
			return fmt.Errorf("network: none is not supported with runtime kata")
		}
	}
	if p.Image != "" && strings.ContainsAny(p.Image, " \t\r\n\x00") {
		return fmt.Errorf("image %q contains invalid whitespace", p.Image)
	}
	for i, v := range p.Volumes {
		if err := placeholders(fmt.Sprintf("volumes[%d]", i), v); err != nil {
			return err
		}
		if !validBuildVolume(v) {
			return fmt.Errorf("volumes[%d]: %q must be HOST:CONTAINER[:ro|rw]", i, v)
		}
	}
	if len(p.Artifacts) == 0 {
		return fmt.Errorf("artifacts: at least one glob, relative to the workspace")
	}
	for _, g := range p.Artifacts {
		if err := placeholders("artifacts", g); err != nil {
			return err
		}
		if !validArtifactGlob(g) {
			return fmt.Errorf("artifacts: %q must be a relative path or glob inside the workspace (no leading '/', no '..')", g)
		}
	}
	switch {
	case p.MemoryGiB < 1 || p.MemoryGiB > 1024:
		return fmt.Errorf("memory_gib: the claim, 1 to 1024 (required)")
	case p.TimeoutMin < 1 || p.TimeoutMin > 2880:
		return fmt.Errorf("timeout_min: 1 to 2880")
	case p.MaxArtifactMiB < 1 || p.MaxArtifactMiB > 65536 || p.MaxJobArtifactsMiB < p.MaxArtifactMiB || p.MaxJobArtifactsMiB > 262144:
		return fmt.Errorf("max_artifact_mib (1 to 65536) and max_job_artifacts_mib (at least max_artifact_mib, at most 262144)")
	case p.CPUWeight != "idle" && !regexp.MustCompile(`^[1-9][0-9]{0,4}$`).MatchString(p.CPUWeight):
		return fmt.Errorf(`cpu_weight: "idle" or 1 to 10000`)
	case p.IOWeight < 1 || p.IOWeight > 10000:
		return fmt.Errorf("io_weight: 1 to 10000")
	}
	return nil
}

func validArtifactGlob(g string) bool {
	if g == "" || strings.HasPrefix(g, "/") || strings.Contains(g, `\`) || strings.ContainsAny(g, "\x00\n") {
		return false
	}
	for _, part := range strings.Split(g, "/") {
		if part == ".." || part == "" || part == "." {
			return false
		}
	}
	_, err := path.Match(g, "")
	return err == nil
}

func validBuildVolume(spec string) bool {
	if spec == "" || strings.ContainsAny(spec, " \t\r\n\x00") {
		return false
	}
	parts := strings.Split(spec, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return false
	}
	if parts[0] == "" || parts[1] == "" {
		return false
	}
	if len(parts) == 3 && parts[2] != "ro" && parts[2] != "rw" {
		return false
	}
	return true
}

// parseBuild reads a job's build block against the policy.
func parseBuild(raw json.RawMessage, p *Policy) (*BuildSpec, *BuildProfile, []string) {
	if p == nil || p.Builds == nil || len(p.Builds.Profiles) == 0 {
		return nil, nil, []string{"build: builds are off on this daemon (no builds block in its configuration)"}
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return nil, nil, []string{"build: an object with profile, repo or url, ref and params"}
	}
	var errs []string
	for k := range doc {
		switch k {
		case "profile", "repo", "url", "ref", "params", "timeout_min":
		default:
			errs = append(errs, "build: unknown key "+ctrlRE.ReplaceAllString(k, "?")+" (allowed: profile, repo, url, ref, params, timeout_min)")
		}
	}
	b := &BuildSpec{}
	_ = json.Unmarshal(doc["profile"], &b.Profile)
	prof := p.Builds.Profiles[b.Profile]
	if prof == nil {
		names := make([]string, 0, len(p.Builds.Profiles))
		for n := range p.Builds.Profiles {
			names = append(names, n)
		}
		sort.Strings(names)
		return nil, nil, append(errs, "build.profile: one of "+strings.Join(names, ", "))
	}
	_, hasRepo := doc["repo"]
	_, hasURL := doc["url"]
	switch {
	case hasRepo == hasURL:
		errs = append(errs, "build: give repo (a repository the profile names) or url (one its repo_patterns allow), not both")
	case hasRepo:
		_ = json.Unmarshal(doc["repo"], &b.Repo)
		u, ok := prof.Repos[b.Repo]
		if !ok {
			names := make([]string, 0, len(prof.Repos))
			for n := range prof.Repos {
				names = append(names, n)
			}
			sort.Strings(names)
			errs = append(errs, "build.repo: one of the profile's repositories: "+strings.Join(names, ", "))
		}
		b.URL = u
	default:
		_ = json.Unmarshal(doc["url"], &b.URL)
		switch {
		case !ValidJobRepoURL(b.URL):
			errs = append(errs, "build.url: an https:// or ssh:// URL of letters, digits and . _ ~ @ : + - / only (no spaces, '..', '%', '::', or other transports)")
		case !matchesAny(b.URL, prof.RepoPatterns):
			errs = append(errs, "build.url: not a repository the profile allows (its repo_patterns)")
		}
	}
	if json.Unmarshal(doc["ref"], &b.Ref) != nil || !ValidRef(b.Ref, prof.Refs) {
		errs = append(errs, "build.ref: a full commit id (40 hexadecimal digits), or a ref name the profile allows")
	}
	given := map[string]string{}
	if v, ok := doc["params"]; ok {
		if json.Unmarshal(v, &given) != nil {
			errs = append(errs, "build.params: an object of parameter name to text value")
		}
	}
	b.Params = map[string]string{}
	keys := make([]string, 0, len(given))
	for k := range given {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		prm, ok := prof.Params[k]
		switch {
		case !ok:
			errs = append(errs, "build.params: "+ctrlRE.ReplaceAllString(k, "?")+" is not a parameter of the profile")
		case !prm.Accepts(given[k]):
			errs = append(errs, "build.params."+k+": not a value the profile allows")
		default:
			b.Params[k] = given[k]
		}
	}
	for k, prm := range prof.Params {
		if _, ok := given[k]; ok {
			continue
		}
		if prm.Default == nil {
			errs = append(errs, "build.params."+k+": required by the profile")
			continue
		}
		b.Params[k] = *prm.Default
	}
	if len(b.Params) == 0 {
		b.Params = nil
	}
	b.TimeoutMin = prof.TimeoutMin
	if v, ok := doc["timeout_min"]; ok {
		n, ok := strictInt(v)
		if !ok || n < 1 || n > prof.TimeoutMin {
			errs = append(errs, fmt.Sprintf("build.timeout_min: 1 to the profile's %d", prof.TimeoutMin))
		}
		b.TimeoutMin = n
	}
	b.MemoryGiB = prof.MemoryGiB
	if m := p.Memory; m != nil {
		switch {
		case float64(b.MemoryGiB) > m.Usable():
			errs = append(errs, fmt.Sprintf("build: the profile claims %d GiB, more than this machine's %g GiB (memory.capacity_gib less reserved_gib)", b.MemoryGiB, m.Usable()))
		case m.BuildsPool > 0 && float64(b.MemoryGiB) > m.BuildsPool:
			errs = append(errs, fmt.Sprintf("build: the profile claims %d GiB, more than the builds pool's %g GiB", b.MemoryGiB, m.BuildsPool))
		}
	}
	return b, prof, errs
}

// buildSteps are a build job's steps: the fetch, then each command of the profile.
func buildSteps(prof *BuildProfile) []Step {
	steps := []Step{{Tool: BuildTool, Args: []string{BuildFetchStep}}}
	for _, st := range prof.Steps {
		steps = append(steps, Step{Tool: BuildTool, Args: []string{st.Name}})
	}
	return steps
}

// BuildStepName is the profile step a build job's step i runs ("" for the fetch).
func BuildStepName(s *JobSpec, i int) string {
	if i <= 0 || i >= len(s.Steps) || len(s.Steps[i].Args) == 0 {
		return ""
	}
	return s.Steps[i].Args[0]
}

// IsBuild reports whether the job is a build job.
func (s JobSpec) IsBuild() bool { return s.Build != nil }

// BuildProfileName is the build profile of the job, "" when it is not a build. A head's job to
// place has it only in the document it passes on.
func (s JobSpec) BuildProfileName() string {
	if s.Build != nil {
		return s.Build.Profile
	}
	if s.Place == nil {
		return ""
	}
	var doc, build map[string]json.RawMessage
	var name string
	_ = json.Unmarshal(s.Place.Doc, &doc)
	_ = json.Unmarshal(doc["build"], &build)
	_ = json.Unmarshal(build["profile"], &name)
	return name
}

// WithPriorityAtMost returns the spec with its priority, also in the document of a job to place,
// lowered to most when it is higher.
func (s JobSpec) WithPriorityAtMost(most int) JobSpec {
	s.Priority = min(s.Priority, most)
	if s.Place == nil {
		return s
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(s.Place.Doc, &doc) != nil {
		return s
	}
	if n, ok := strictInt(doc["priority"]); ok && n > most {
		place := *s.Place
		doc["priority"], _ = json.Marshal(most)
		place.Doc, _ = json.Marshal(doc)
		s.Place = &place
	}
	return s
}

// parseBuildJob finishes the parse of a build job: job holds what ParseJob read before it saw
// the build block (id, owner, priority, lane), errs its problems so far.
func parseBuildJob(doc map[string]json.RawMessage, job *JobSpec, p *Policy, errs []string) (*JobSpec, error) {
	job.Lane = LaneBuild
	job.Kind = KindBuild
	job.Server = ServerSpec{Any: true}
	for _, k := range []string{"server", "steps", "guards", "gpu_clocks", "gpu_settle_s", "lease", "kind", "quiet"} {
		if _, ok := doc[k]; ok {
			errs = append(errs, k+": not for a build job (its commands, limits and kind come from the build profile)")
		}
	}
	if v, ok := doc["notes"]; ok {
		if json.Unmarshal(v, &job.Notes) != nil || len(job.Notes) > 2000 {
			errs = append(errs, "notes: text of at most 2000 characters")
		}
	}
	if v, ok := doc["start_when"]; ok {
		if msg := checkGate(p, ExprStartWhen, v); msg != "" {
			errs = append(errs, "start_when: "+msg)
		} else {
			_ = json.Unmarshal(v, &job.StartWhen)
		}
	}
	if v, ok := doc["start_after"]; ok {
		ids, problems := parseStartAfter(v, job.ID)
		errs = append(errs, problems...)
		job.StartAfter = ids
	}
	if v, ok := doc["notify"]; ok {
		errs = append(errs, parseNotify(v, job)...)
	}
	raw, ok := doc["build"]
	if !ok {
		errs = append(errs, `build: a job in lane "build" needs a build block (profile, repo or url, ref, params)`)
		return nil, &ValidationError{Problems: errs}
	}
	b, prof, problems := parseBuild(raw, p)
	errs = append(errs, problems...)
	if len(errs) > 0 {
		return nil, &ValidationError{Problems: errs}
	}
	job.Build = b
	job.Steps = buildSteps(prof)
	job.DeviceClasses = mergeUnique(job.DeviceClasses, prof.Devices)
	job.Capabilities = mergeUnique(job.Capabilities, prof.Capabilities)
	job.Guards.StepTimeoutMin = float64(b.TimeoutMin)
	job.Guards.JobTimeoutMin = float64(b.TimeoutMin)
	if problems := applyRules(job, p); len(problems) > 0 {
		return nil, &ValidationError{Problems: problems}
	}
	return job, nil
}

// mergeUnique appends the items of add that base does not have yet, keeping the order.
func mergeUnique[T comparable](base, add []T) []T {
	for _, x := range add {
		if !slices.Contains(base, x) {
			base = append(base, x)
		}
	}
	return base
}

// buildInfos lists the profiles, by name, for the job format.
func (p *Policy) buildInfos() []*BuildProfile {
	if p.Builds == nil {
		return nil
	}
	names := make([]string, 0, len(p.Builds.Profiles))
	for n := range p.Builds.Profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]*BuildProfile, 0, len(names))
	for _, n := range names {
		out = append(out, p.Builds.Profiles[n])
	}
	return out
}

// FetchRequest is one fetch of a build's commit into its workspace.
type FetchRequest struct {
	Dir string // the workspace (made a git repository when it is not one)
	URL string
	Ref string
	// AllowLocal: the URL was written by the operator (the profile's repos), so git may use
	// a local path or file://; a URL a job gave may only use https and ssh.
	AllowLocal bool
	LogPath    string // git's output is appended here
}

// SourceFetcher fetches one commit of a repository into a directory with git, as argument
// lists, never through a shell, and returns the commit it checked out.
type SourceFetcher interface {
	Fetch(ctx context.Context, r FetchRequest) (commit string, err error)
}

// Workspace is a directory under builds.workspace_root.
type Workspace struct {
	Name  string    `json:"name"`
	Bytes int64     `json:"bytes"` // what its files hold in memory
	Used  time.Time `json:"used"`  // when a build last took it
}

// Artifact is one file a build kept.
type Artifact struct {
	Name   string `json:"name"` // relative to the job's artifact directory
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// ArtifactRequest says which files of a workspace to keep and where.
type ArtifactRequest struct {
	Workspace string
	Globs     []string // relative to the workspace, placeholders replaced
	Dest      string   // the job's artifact directory
	MaxFile   int64
	MaxTotal  int64
}

// BuildWorkspaces is the RAM disk the workspaces live on.
type BuildWorkspaces interface {
	// IsRAM reports whether the root is on a tmpfs.
	IsRAM() (bool, error)
	// List lists the workspaces with their sizes.
	List() ([]Workspace, error)
	// Path is the directory of a workspace; Make creates it (and the root); Touch marks it
	// used now; Remove removes it with everything in it.
	Path(name string) string
	Make(name string) error
	Touch(name string) error
	Remove(name string) error
	// Collect copies the files the globs match into Dest and returns them; a missing match,
	// a link, a file outside the workspace or a cap passed is an error and copies nothing
	// more (what was copied is removed).
	Collect(r ArtifactRequest) ([]Artifact, error)
}

// BuildRun is what a build job's run record holds about the build.
type BuildRun struct {
	// Workspace: the workspace it builds in (its name under builds.workspace_root); Reused:
	// it held an earlier build's checkout and output.
	Workspace string `json:"workspace,omitempty"`
	Reused    bool   `json:"reused,omitempty"`
	Commit    string `json:"commit,omitempty"`
	// Runtime: the build profile runtime the job started with ("" for the default, or
	// "cloud:<pool>"); job.started and job.finished report it and its pool.
	Runtime string `json:"runtime,omitempty"`
	// CloudSource: where the checkout of a cloud job is, on a broker without a disk.
	CloudSource *CloudSource `json:"cloud_source,omitempty"`
	// CloudTask: the provider task name of a cloud job, stored before it is submitted.
	CloudTask string `json:"cloud_task,omitempty"`
	// Remote: the provider task of a cloud job, in the Proto JobRemoteStatus form; absent
	// for a local job.
	Remote *JobRemote `json:"remote,omitempty"`
	// CloudAttempts: the earlier attempts of a cloud job that ended with a retryable cloud
	// code (RetryableCloud) and were retried; the running or last attempt is not listed.
	CloudAttempts []CloudAttempt `json:"cloud_attempts,omitempty"`
	// Artifacts: the files kept, in the job's artifacts directory; ArtifactBytes their sum.
	Artifacts     []Artifact `json:"artifacts,omitempty"`
	ArtifactBytes int64      `json:"artifact_bytes,omitempty"`
	// Collected: the artifacts were collected (job.artifacts_ready is due).
	Collected bool `json:"collected,omitempty"`
	// ArtifactsRemoved: the retention removed the artifacts (the record stays).
	ArtifactsRemoved bool `json:"artifacts_removed,omitempty"`
}

// ArtifactsDir is the name of a build job's artifact directory under its results directory.
const ArtifactsDir = "artifacts"

// MemoryClaims is what is claimed of the machine's memory now, in GiB.
type MemoryClaims struct {
	CapacityGiB float64 `json:"capacity_gib"`
	ReservedGiB float64 `json:"reserved_gib"`
	UsableGiB   float64 `json:"usable_gib"`
	// HardwareVMsGiB: the bounded memory running hardware VMs hold, already taken off
	// UsableGiB; HardwareVMs counts them.
	HardwareVMsGiB float64 `json:"hardware_vms_gib,omitempty"`
	HardwareVMs    int     `json:"hardware_vms,omitempty"`
	// Main: the job that holds the main lane's claim, or "baseline"; MainGiB its claim.
	Main    string  `json:"main"`
	MainGiB float64 `json:"main_gib"`
	// Builds: the builds that run and BuildsGiB what they claim.
	Builds    int     `json:"builds"`
	BuildsGiB float64 `json:"builds_gib"`
	// KeptGiB: what the kept workspaces hold (removed, oldest first, when a job needs it);
	// Workspaces counts every workspace.
	KeptGiB    float64 `json:"kept_gib"`
	Workspaces int     `json:"workspaces"`
	FreeGiB    float64 `json:"free_gib"`
	// ModelsPoolGiB and BuildsPoolGiB: the pools (0: none).
	ModelsPoolGiB float64 `json:"models_pool_gib,omitempty"`
	BuildsPoolGiB float64 `json:"builds_pool_gib,omitempty"`
}
