package domain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// A model-server engine other than the baseline's: a job-scoped server that runs while the
// baseline model server is stopped, as a transient unit of the machine's service manager.
// The engine's name is a value of the job document and of the configuration; the code
// around it knows no vendor beyond that string.

// EngineLlamaServer is the name the starter configuration gives its flags-driven engine,
// and the server whose command line an engine with params "flags" runs unless the
// configuration names another (see DefaultEngineCommand).
const EngineLlamaServer = "llama-server"

const (
	// HealthCheckHTTP polls an HTTP endpoint on the engine for 200 OK readiness.
	HealthCheckHTTP = "http"
	// HealthCheckTCP dials a TCP socket on the engine port for readiness.
	HealthCheckTCP = "tcp"
)

// DefaultEngineCommand is the command an engine with params "flags" runs after the image
// unless the configuration says otherwise; {port} is the container port.
var DefaultEngineCommand = []string{"llama-server", "--host", "0.0.0.0", "--port", "{port}", "--no-webui"}

// EngineSettings is the configuration of one engine (the config's engines block).
type EngineSettings struct {
	// Name is the name a job's server.engine gives (lower case, digits and dashes).
	Name string
	// Params says how a job's settings reach the server: "flags" (the default) puts the
	// job's flags on the command line, "env" turns the job's env into -e NAME=value,
	// "config_file" renders the job's config into a file the server reads.
	Params string
	// Command is what the container runs after the image, one word each, {port} for the
	// container port. Empty: for params "flags" DefaultEngineCommand, for "env" nothing
	// (the image's own entry point).
	Command []string
	// Unit is the name of the transient unit the engine runs as (a ".service" suffix is
	// added when it has none).
	Unit string
	// ImageName is the local repository of the engine's image; a job names the tag.
	ImageName string
	// ModelsRootHost is the host directory with the models, mounted read-only at
	// ContainerModels. A job's model paths are relative to it.
	ModelsRootHost  string
	ContainerModels string
	ContainerPort   int
	// Network: optional Podman --network value (e.g. "host" for RDMA/RoCEv2 engines).
	// Publish: the -p arguments (host:container port mappings; must be empty when using
	// host network), Devices: the --device arguments, ExtraRunArgs: further arguments of
	// "podman run", each one a word.
	Network      string
	Publish      []string
	Devices      []string
	ExtraRunArgs []string
	// HealthCheck is "" (auto: HTTP unless role worker), "http", or "tcp".
	// HealthPath is the path that answers 200 when the engine is ready (503 while it loads).
	HealthCheck   string
	HealthPath    string
	HealthTimeout time.Duration
	// StopTimeoutS: seconds a container gets to stop on SIGTERM before SIGKILL (default 30,
	// 1 to 600). ContainerPrefix starts the names of its containers (default
	// "nexus-engine"); see engine_container.go.
	StopTimeoutS    int
	ContainerPrefix string
	// AllowedFlags: the flags a job may set. ModelFlags: those of them whose value is a
	// model path relative to ModelsRootHost.
	AllowedFlags []string
	ModelFlags   []string
	// FlagRanges: for a flag of AllowedFlags, the inclusive range [low, high] of its integer
	// value. A flag with a range takes an integer in it and nothing else.
	FlagRanges map[string][2]int
	// AllowedRPCPeers: the host:port endpoints a job may name in --rpc (a comma separated
	// subset). Empty keeps --rpc forbidden. Not for an engine with a worker part or role worker.
	AllowedRPCPeers []string
	// AllowedEnv: for params "env", the variables a job may set and the rule for each
	// value. ForbiddenEnvNames are refused whatever the rules say (a trailing * makes an
	// entry a prefix). EnvPathVars are variables whose value is a path relative to the job's
	// models dir, joined under ContainerModels; they need no rule.
	AllowedEnv        map[string]EnvRule
	ForbiddenEnvNames []string
	EnvPathVars       []string
	// ConfigFile, for params "config_file": where the engine reads its settings in the
	// container. ConfigBase is the operator's defaults, which a job's config is merged over.
	// AllowedConfig maps dotted path patterns ("models.*.max-num-seqs"; a "*" is one segment)
	// to the rule of the value at each path a job may set. ConfigPathKeys are path patterns
	// whose value is a path relative to the job's models dir, joined under ContainerModels.
	ConfigFile     *ConfigFile
	ConfigBase     map[string]any
	AllowedConfig  map[string]EnvRule
	ConfigPathKeys []string
	// ModelsMount says what is mounted at ContainerModels: "root" (the default) is the whole
	// models root, "job_dir" the one directory the job names with models_dir. ExtraMounts
	// (job_dir only) mount more of that directory elsewhere in the container.
	ModelsMount string
	ExtraMounts []ExtraMount
	// Role is "" for an engine of the queue's jobs and EngineRoleWorker for the worker part
	// of a job that runs on two machines: only a peer's lease starts it, and its health is a
	// TCP connection to HealthPort (default ContainerPort) unless HealthPath is set.
	Role       string
	HealthPort int
	// Worker, on an engine of the queue's jobs, says where its worker runs (see worker.go).
	Worker *WorkerLink
}

func (e *EngineSettings) rangeOf(name string) ([2]int, bool) {
	if e == nil {
		return [2]int{}, false
	}
	r, ok := e.FlagRanges[name]
	return r, ok
}

// UnitName is the unit's name with its ".service" suffix.
func (e *EngineSettings) UnitName() string {
	if strings.HasSuffix(e.Unit, ".service") {
		return e.Unit
	}
	return e.Unit + ".service"
}

// EngineUnit returns the unit name an engine's journal and service are known by, or "".
func (p *Policy) EngineUnit(name string) string {
	if e := p.Engine(name); e != nil {
		return e.UnitName()
	}
	return ""
}

// Engine returns the settings of the engine called name, or nil when it is not configured.
func (p *Policy) Engine(name string) *EngineSettings {
	if p == nil || p.Engines == nil {
		return nil
	}
	return p.Engines[name]
}

// EngineRun is what the machine is asked to start: a unit name and the command line of the
// process it runs. It is plain data; the machine adapter decides how a unit is started.
type EngineRun struct {
	Unit string
	Argv []string
	// Container is the name the command gives its container, StopTimeoutS how long the
	// container gets to stop: the adapter has the unit remove the container when the unit
	// ends, however it ends.
	Container    string
	StopTimeoutS int
	// Properties adds or overrides systemd unit properties on the transient engine service
	// (e.g. MemorySwapMax=0, OOMScoreAdjust=500, ManagedOOMMemoryPressure=kill).
	Properties []string
}

// DirCheck is what the machine says of a directory under a root: whether it exists as a
// directory and whether its real path (symbolic links followed) lies inside the root's.
type DirCheck struct {
	Exists bool
	Inside bool
}

// EngineControl starts and stops the engine's unit on the test machine.
type EngineControl interface {
	// CheckDirs looks at the directories rels (clean paths relative to root) and answers one
	// DirCheck each, in order. It only reads.
	CheckDirs(ctx context.Context, root string, rels []string) ([]DirCheck, error)
	// StartEngine starts the unit with the command line. It does not wait for the server.
	StartEngine(ctx context.Context, run EngineRun) error
	// EngineLog reads the end of the engine's output: the last tail lines (at most
	// maxBytes) of the unit's journal for its present run, or of the container's own log
	// when the journal has none. container may be empty. It only reads.
	EngineLog(ctx context.Context, unit, container string, tail int, maxBytes int64) ([]byte, error)
	// WriteFile writes a regular file on the machine at an absolute path: the directory is made,
	// the file is written whole and renamed into place (a reader never sees half of it) and is
	// readable by everyone. It is how an engine's rendered config file gets to the machine.
	WriteFile(ctx context.Context, path string, data []byte) error
	// StopEngine stops the unit and waits for it; a unit that is not there is not an error.
	StopEngine(ctx context.Context, unit string) error
	// EngineActive reports whether the unit is running or still going down.
	EngineActive(ctx context.Context, unit string) (bool, error)
	// Containers lists every container on the machine, running or not, with the engine
	// labels. The caller picks the ones that are the queue's (Policy.SplitContainers).
	Containers(ctx context.Context) ([]EngineContainer, error)
	// StopContainer stops the container, giving it timeoutS seconds on SIGTERM before
	// SIGKILL; a container that is not there is not an error.
	StopContainer(ctx context.Context, name string, timeoutS int) error
	// RemoveContainer removes the container, killing it first if it runs (podman rm -f); a
	// container that is not there is not an error.
	RemoveContainer(ctx context.Context, name string) error
}

var (
	engineTagRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	engineFlagRE = regexp.MustCompile(`^-{1,2}[A-Za-z0-9][A-Za-z0-9-]{0,39}$`)
	intRE        = regexp.MustCompile(`^[0-9]{1,9}$`)
	numberRE     = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)
	modelSegRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]*$`)
	engineUnitRE = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,80}$`)
)

// forbiddenEngineFlags are flags no job may set and no configuration may allow: the ones
// the daemon fixes, and every one that names a file or a download outside the models root.
var forbiddenEngineFlags = []string{
	"--host", "--port", "--path", "--api-prefix", "--api-key", "--api-key-file", "--log-file", "--log-prefix",
	"--slot-save-path", "--media-path", "--models-dir", "--models-preset", "--models-max",
	"--mmproj", "-mm", "--mmproj-url", "-mmu", "--lora", "--lora-scaled", "--control-vector",
	"--control-vector-scaled", "--chat-template-file", "--grammar-file", "--json-schema-file",
	"--system-prompt-file", "--ssl-key-file", "--ssl-cert-file", "--prompt-cache", "--model-url", "-mu",
	"--docker-repo", "-dr", "--webui-config-file", "--no-webui", "--webui", "--tools", "--override-kv",
	"--rpc", "--dump-kv-cache", "--offline",
}

// rpcFlag is the flag whose value is a list of RPC peers; a job may set it only on an engine
// with AllowedRPCPeers.
const rpcFlag = "--rpc"

// ValidRPCPeer reports whether s is a trimmed host:port (port 1 to 65535) with a host free
// of whitespace, commas and control characters.
func ValidRPCPeer(s string) bool {
	if s == "" || s != strings.TrimSpace(s) || len(s) > 200 {
		return false
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r == 0x7f || r == ',' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && intRE.MatchString(port) && n >= 1 && n <= 65535
}

// ForbiddenEngineFlag reports whether a flag is one no job may set (see forbiddenEngineFlags);
// every Hugging Face flag (--hf-*, -hf*) is among them.
func ForbiddenEngineFlag(name string) bool {
	if strings.HasPrefix(name, "--hf") || strings.HasPrefix(name, "-hf") {
		return true
	}
	return contains(forbiddenEngineFlags, name)
}

// ValidEngineUnit reports whether s can be the name of the engine's unit (with or without
// ".service").
func ValidEngineUnit(s string) bool {
	return engineUnitRE.MatchString(s) && !strings.HasSuffix(s, ".")
}

// ValidEngineFlagName reports whether s looks like a flag: one or two dashes and a name.
func ValidEngineFlagName(s string) bool { return engineFlagRE.MatchString(s) }

// ValidModelRel reports whether s is a clean path relative to the models root: segments of
// letters, digits and "_.+-" that start with a letter or a digit, joined by single slashes.
// Absolute paths, "..", ".", empty segments (a//b, a trailing slash) and the empty string
// are refused.
func ValidModelRel(s string) bool {
	if s == "" || len(s) > 200 {
		return false
	}
	for _, seg := range strings.Split(s, "/") {
		if !modelSegRE.MatchString(seg) {
			return false
		}
	}
	return true
}

// Validate checks the settings as the configuration file gives them.
func (e *EngineSettings) Validate() error {
	switch {
	case !ValidEngineUnit(e.Unit):
		return fmt.Errorf("unit: a unit name such as nexus-llama-server")
	case !ValidImageName(e.ImageName):
		return fmt.Errorf("image_name: a repository name such as localhost/llamacpp-image, without a tag")
	case e.ModelsRootHost == "" || !strings.HasPrefix(e.ModelsRootHost, "/") || strings.ContainsAny(e.ModelsRootHost, ":\x00\n"):
		return fmt.Errorf("models_root_host: an absolute path (or one that starts with ~/), without ':'")
	case !strings.HasPrefix(e.ContainerModels, "/") || !cPathRE.MatchString(e.ContainerModels):
		return fmt.Errorf("container_models: an absolute path in the container")
	case e.ContainerPort < 1 || e.ContainerPort > 65535:
		return fmt.Errorf("container_port: a port from 1 to 65535")
	case strings.ContainsAny(e.Network, " \t\r\n\x00"):
		return fmt.Errorf("network: a Podman network name or host without whitespace")
	case e.HealthCheck != "" && e.HealthCheck != HealthCheckHTTP && e.HealthCheck != HealthCheckTCP:
		return fmt.Errorf("health_check: leave out, http, or tcp")
	case e.HealthCheck == HealthCheckTCP && e.HealthPath != "":
		return fmt.Errorf("health_path: leave empty when health_check is tcp")
	case e.HealthPath == "" && (e.IsWorker() || e.HealthCheck == HealthCheckTCP):
		// a worker or tcp-checked engine answers a TCP connection
	case !strings.HasPrefix(e.HealthPath, "/") || strings.ContainsAny(e.HealthPath, " \x00\n?#"):
		return fmt.Errorf("health_path: a path that starts with /")
	case e.HealthTimeout <= 0:
		return fmt.Errorf("health_timeout_min: a positive number of minutes")
	case !e.UsesHostNetwork() && len(e.Publish) == 0:
		return fmt.Errorf("publish: at least one port mapping such as 127.0.0.1:8080:8080")
	case e.UsesHostNetwork() && len(e.Publish) > 0:
		return fmt.Errorf("publish: must be empty when using host network (--network=host)")
	}
	for _, list := range [][]string{e.Publish, e.Devices, e.ExtraRunArgs} {
		for _, w := range list {
			if w == "" || strings.ContainsAny(w, "\x00\n") {
				return fmt.Errorf("publish, devices and extra_run_args: words without line breaks, none empty")
			}
		}
	}
	switch {
	case e.Role != "" && e.Role != EngineRoleWorker:
		return fmt.Errorf("role: left out, or worker")
	case e.HealthPort < 0 || e.HealthPort > 65535:
		return fmt.Errorf("health_port: a port from 1 to 65535")
	case e.HealthPort > 0 && !e.IsWorker() && !e.UsesTCPHealth() && !e.UsesHostNetwork():
		return fmt.Errorf("health_port: only for an engine with role worker, health_check tcp, or host network")
	case e.Worker != nil && e.IsWorker():
		return fmt.Errorf("worker: an engine with role worker has no worker of its own")
	}
	if len(e.AllowedRPCPeers) > 0 {
		if e.Worker != nil || e.IsWorker() {
			return fmt.Errorf("allowed_rpc_peers: not for an engine with a worker part or role worker (the worker block sets --rpc)")
		}
		seen := map[string]bool{}
		for _, peer := range e.AllowedRPCPeers {
			if !ValidRPCPeer(peer) {
				return fmt.Errorf("allowed_rpc_peers: %q is not a host:port (port 1 to 65535)", peer)
			}
			if seen[peer] {
				return fmt.Errorf("allowed_rpc_peers: %q is listed twice", peer)
			}
			seen[peer] = true
		}
	}
	if e.Worker != nil {
		if err := e.Worker.Validate(); err != nil {
			return err
		}
	}
	if e.Name != "" && !ValidEngineName(e.Name) {
		return fmt.Errorf("name: lower case letters, digits and single dashes, starting with a letter")
	}
	if err := e.validateContainer(); err != nil {
		return err
	}
	if len(e.Command) > 40 {
		return fmt.Errorf("command: at most 40 words")
	}
	for _, w := range e.Command {
		if w == "" || strings.ContainsAny(w, "\x00\n") || len(w) > 200 {
			return fmt.Errorf("command: words without line breaks, none empty")
		}
	}
	if err := e.validateParams(); err != nil {
		return err
	}
	if err := e.validateMounts(); err != nil {
		return err
	}
	if err := e.validateConfigFile(); err != nil {
		return err
	}
	for _, f := range e.AllowedFlags {
		if !ValidEngineFlagName(f) {
			return fmt.Errorf("allowed_flags: %q is not a flag", f)
		}
		if f == rpcFlag && len(e.AllowedRPCPeers) > 0 {
			continue
		}
		if ForbiddenEngineFlag(f) {
			return fmt.Errorf("allowed_flags: %q may never be allowed (the daemon fixes it, or it names a file or a download)", f)
		}
	}
	for f, r := range e.FlagRanges {
		switch {
		case f == rpcFlag:
			return fmt.Errorf("flag_ranges: %q is not an integer flag", f)
		case !contains(e.AllowedFlags, f):
			return fmt.Errorf("flag_ranges: %q is not in allowed_flags", f)
		case contains(e.ModelFlags, f):
			return fmt.Errorf("flag_ranges: %q is a model flag", f)
		case r[0] > r[1]:
			return fmt.Errorf("flag_ranges: %q has a low above its high", f)
		}
	}
	for _, f := range e.ModelFlags {
		if f == rpcFlag {
			return fmt.Errorf("model_flags: %q is not a model flag", f)
		}
		if !contains(e.AllowedFlags, f) {
			return fmt.Errorf("model_flags: %q is not in allowed_flags", f)
		}
	}
	return nil
}

// engineWords are the fixed words of the container's command.
func engineWords(e *EngineSettings) []string {
	words := e.Command
	if len(words) == 0 && e.TakesFlags() {
		words = DefaultEngineCommand
	}
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = strings.ReplaceAll(w, "{port}", strconv.Itoa(e.ContainerPort))
		if e.ConfigFile != nil {
			out[i] = strings.ReplaceAll(out[i], "{config}", e.ConfigFile.ContainerPath)
		}
	}
	return out
}

// EngineCommand is the command the container runs: the server and its fixed and chosen flags.
// The chosen flags come in a fixed order (sorted by name). A model flag's value is the job's
// relative path joined to container_models (/models/family/model.gguf); no path of the host
// is in it. An engine with params "env" has only its fixed words (maybe none).
func EngineCommand(e *EngineSettings, s ServerSpec) []string {
	cmd := engineWords(e)
	for _, name := range s.SortedFlags() {
		edit := s.Flags[name]
		cmd = append(cmd, name)
		switch {
		case edit.Bare:
		case contains(e.ModelFlags, name):
			// the job holds the path relative to the models root; the container gets it under its mount
			cmd = append(cmd, path.Join(e.ContainerModels, edit.Value))
		default:
			cmd = append(cmd, edit.Value)
		}
	}
	return cmd
}

// EngineRecord is what the job's record and the page show of the settings the engine ran
// with, as words: for an engine with params "env" the NAME=value pairs (a path variable as
// the container sees it) and then the fixed command, else the command line. It holds no
// path of the host.
func EngineRecord(e *EngineSettings, s ServerSpec) []string {
	var out []string
	for _, name := range s.SortedEnv() {
		out = append(out, name+"="+EnvValue(e, name, s.Env[name]))
	}
	return append(out, EngineCommand(e, s)...)
}

// BuildEngineArgv builds the command line the machine runs for an engine job, from the
// configuration and the job's spec alone:
//
//	podman run --rm --name N --label ... <--device d>... <extra_run_args>... [--memory Ng] -v models:cm:ro
//	  <-v extra:to:ro>... <-e NAME=value>... <-p publish>... image:tag <EngineCommand>
func BuildEngineArgv(e *EngineSettings, s ServerSpec, jobID string) ([]string, error) {
	if e != nil && e.TakesConfigFile() {
		return nil, fmt.Errorf("an engine with a config file needs the file's place on the host (BuildEngineArgvFile)")
	}
	return BuildEngineArgvFile(e, s, jobID, "")
}

// BuildEngineArgvFile is BuildEngineArgv for an engine with params "config_file": configHost
// is the rendered file on the host, mounted read-only at config_file.container_path.
func BuildEngineArgvFile(e *EngineSettings, s ServerSpec, jobID, configHost string) ([]string, error) {
	return BuildEngineArgvCap(e, s, jobID, configHost, float64(s.MemoryGiB))
}

// EngineMemoryArg is the value of "--memory" for a cap in GiB: whole GiB as "Ng", else MiB
// rounded up.
func EngineMemoryArg(capGiB float64) string {
	if capGiB == math.Trunc(capGiB) {
		return strconv.Itoa(int(capGiB)) + "g"
	}
	return strconv.Itoa(int(math.Ceil(capGiB*1024))) + "m"
}

// BuildEngineArgvCap is BuildEngineArgvFile with the container's hard memory cap given: the
// claim the job is charged (memory_gib, else the baseline's claim). A cap of 0 leaves the
// container uncapped. The cap comes with swap 0 unless extra_run_args set --memory-swap.
func BuildEngineArgvCap(e *EngineSettings, s ServerSpec, jobID, configHost string, capGiB float64) ([]string, error) {
	if e == nil || s.Engine == "" || s.Engine != e.Name {
		return nil, fmt.Errorf("not a job of a configured engine")
	}
	if s.ImageTag == "" || !engineTagRE.MatchString(s.ImageTag) {
		return nil, fmt.Errorf("the engine's image tag is missing or malformed")
	}
	if e.JobDirMount() && !ValidModelRel(s.ModelsDir) {
		return nil, fmt.Errorf("the engine's models_dir is missing or malformed")
	}
	argv := []string{"podman", "run", "--rm", "--name", e.ContainerName(jobID), "--label", LabelEngine + "=" + e.Name, "--label", LabelJob + "=" + jobID}
	for _, d := range e.Devices {
		argv = append(argv, "--device", d)
	}
	if netName := strings.TrimSpace(e.Network); netName != "" && !hasPodmanFlag(e.ExtraRunArgs, "--network") && !hasPodmanFlag(e.ExtraRunArgs, "--net") {
		argv = append(argv, "--network", netName)
	}
	argv = append(argv, e.ExtraRunArgs...)
	if !hasPodmanFlag(e.ExtraRunArgs, "--oom-score-adj") {
		argv = append(argv, "--oom-score-adj", "500")
	}
	if capGiB > 0 {
		mem := EngineMemoryArg(capGiB)
		argv = append(argv, "--memory", mem)
		if !hasPodmanFlag(e.ExtraRunArgs, "--memory-swap") {
			argv = append(argv, "--memory-swap", mem)
		}
	}
	argv = append(argv, "-v", e.ModelsSource(s)+":"+e.ContainerModels+":ro")
	argv = append(argv, engineMountAndEnvArgs(e, s)...)
	if e.TakesConfigFile() {
		if configHost == "" || strings.ContainsAny(configHost, ":\x00\n") {
			return nil, fmt.Errorf("the engine's config file has no place on the host")
		}
		argv = append(argv, "-v", configHost+":"+e.ConfigFile.ContainerPath+":ro")
	}
	if !e.UsesHostNetwork() {
		for _, p := range e.Publish {
			argv = append(argv, "-p", p)
		}
	}
	argv = append(argv, e.ImageName+":"+s.ImageTag)
	return append(argv, EngineCommand(e, s)...), nil
}

// EngineRunCommand is the whole "podman run" command an engine job runs, as the render shows it:
// the container's name and labels, devices, extra arguments, memory, mounts, variables, port
// mappings, the image and the command after it ({config} replaced). The host's paths are not in
// it: the models root is "<models root>" and the rendered config file "<job dir>/engine-config.yaml".
func EngineRunCommand(e *EngineSettings, s ServerSpec, jobID string) ([]string, error) {
	argv, err := BuildEngineArgvFile(e, s, jobID, "<job dir>/"+EngineConfigFile)
	if err != nil {
		return nil, err
	}
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == "-v" && strings.HasPrefix(argv[i+1], e.ModelsRootHost) {
			argv[i+1] = "<models root>" + strings.TrimPrefix(argv[i+1], e.ModelsRootHost)
		}
	}
	return argv, nil
}

// EngineImageRef is the image a spec names, "name:tag".
func EngineImageRef(e *EngineSettings, s ServerSpec) string { return e.ImageName + ":" + s.ImageTag }

func hasPodmanFlag(args []string, name string) bool {
	for _, a := range args {
		if a == name || strings.HasPrefix(a, name+"=") {
			return true
		}
	}
	return false
}

// UsesHostNetwork reports whether the engine runs on the host network namespace.
func (e *EngineSettings) UsesHostNetwork() bool {
	if e == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(e.Network), "host") {
		return true
	}
	return extraRunArgsHasHostNetwork(e.ExtraRunArgs)
}

func extraRunArgsHasHostNetwork(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--network=host" || a == "--net=host" {
			return true
		}
		if (a == "--network" || a == "--net") && i+1 < len(args) && args[i+1] == "host" {
			return true
		}
	}
	return false
}

// JoinsOtherNetNS reports whether the engine joins another network namespace
// instead of getting its own: a "container:" or "ns:" network mode (in Network or
// a --network/--net extra run arg, also inside a comma list) or a --pod or
// --pod-id-file run arg
// (the pod's infra container owns the namespace). Such a namespace may be the
// host's, so a node with a cloud account refuses it like host networking.
func (e *EngineSettings) JoinsOtherNetNS() bool {
	if e == nil {
		return false
	}
	joins := func(v string) bool {
		for _, part := range strings.Split(v, ",") {
			l := strings.ToLower(strings.TrimSpace(part))
			if strings.HasPrefix(l, "container:") || strings.HasPrefix(l, "ns:") {
				return true
			}
		}
		return false
	}
	if joins(e.Network) {
		return true
	}
	args := e.ExtraRunArgs
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		switch {
		case a == "--pod" || strings.HasPrefix(a, "--pod=") || a == "--pod-id-file" || strings.HasPrefix(a, "--pod-id-file="):
			return true
		case a == "--network" || a == "--net":
			if i+1 < len(args) && joins(args[i+1]) {
				return true
			}
			i++
		case strings.HasPrefix(a, "--network="):
			if joins(strings.TrimPrefix(a, "--network=")) {
				return true
			}
		case strings.HasPrefix(a, "--net="):
			if joins(strings.TrimPrefix(a, "--net=")) {
				return true
			}
		}
	}
	return false
}

// NetworkNames returns the named Podman networks the engine attaches, from Network
// and from --network/--net extra run args, in order and de-duplicated. Built-in
// modes (host, none, bridge, private, slirp4netns, pasta, container:, ns:) are not
// named networks and are skipped; per-network options after ':' are dropped.
func (e *EngineSettings) NetworkNames() []string {
	if e == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		for _, part := range strings.Split(v, ",") {
			name := strings.TrimSpace(part)
			lower := strings.ToLower(name)
			if strings.HasPrefix(lower, "container:") || strings.HasPrefix(lower, "ns:") {
				continue
			}
			if i := strings.IndexByte(name, ':'); i >= 0 {
				name = name[:i]
				lower = lower[:i]
			}
			switch lower {
			case "", "host", "none", "bridge", "private", "slirp4netns", "pasta":
				continue
			}
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	add(e.Network)
	args := e.ExtraRunArgs
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--network" || a == "--net":
			if i+1 < len(args) {
				i++
				add(args[i])
			}
		case strings.HasPrefix(a, "--network="):
			add(strings.TrimPrefix(a, "--network="))
		case strings.HasPrefix(a, "--net="):
			add(strings.TrimPrefix(a, "--net="))
		}
	}
	return out
}

// UsesTCPHealth reports whether engine readiness is probed with a TCP dial instead of HTTP GET.
func (e *EngineSettings) UsesTCPHealth() bool {
	if e == nil {
		return false
	}
	return e.HealthCheck == HealthCheckTCP || (e.IsWorker() && e.HealthPath == "")
}

// EffectiveHealthPort returns the port used for engine health checks (HealthPort, or ContainerPort).
func (e *EngineSettings) EffectiveHealthPort() int {
	if e == nil {
		return 0
	}
	if e.HealthPort > 0 {
		return e.HealthPort
	}
	return e.ContainerPort
}

// parseEngineServer reads a server block that names an engine. With a nil policy only the
// syntax rules apply (a stored block).
func parseEngineServer(doc map[string]json.RawMessage, p *Policy) (ServerSpec, []string) {
	var errs []string
	spec := ServerSpec{}
	if json.Unmarshal(doc["engine"], &spec.Engine) != nil || !ValidEngineName(spec.Engine) {
		return ServerSpec{}, []string{`server.engine: the name of a configured engine` + engineChoices(p) + ` (or left out for the baseline's server)`}
	}
	var set *EngineSettings
	if p != nil {
		if set = p.Engine(spec.Engine); set == nil {
			return ServerSpec{}, []string{"server.engine: engine " + spec.Engine + " is not configured" + engineChoices(p)}
		}
	}
	for k := range doc {
		switch k {
		case "engine", "image_tag", "memory_gib":
		case "flags", "env", "config", "models_dir":
			if set != nil {
				switch {
				case k == "flags" && !set.TakesFlags():
					errs = append(errs, "server.flags: engine "+spec.Engine+" takes "+paramsWord(set)+", not flags")
				case k == "env" && !set.TakesEnv():
					errs = append(errs, "server.env: engine "+spec.Engine+" takes "+paramsWord(set)+", not env")
				case k == "config" && !set.TakesConfigFile():
					errs = append(errs, "server.config: engine "+spec.Engine+" takes "+paramsWord(set)+", not config")
				case k == "models_dir" && !set.JobDirMount():
					errs = append(errs, "server.models_dir: engine "+spec.Engine+" mounts the whole models root, so it takes no models_dir")
				}
			}
		case "image_name":
			if p != nil {
				errs = append(errs, "server: image_name is set by the daemon")
			}
		case "worker":
			if set != nil && set.Worker == nil {
				errs = append(errs, "server.worker: engine "+spec.Engine+" has no worker part")
			}
		case "volumes", "service", "environment", "companions":
			errs = append(errs, "server."+k+": not for engine "+spec.Engine+" (it takes "+engineKeys(set)+" only)")
		default:
			errs = append(errs, "server: engine "+spec.Engine+" takes "+engineKeys(set)+" only")
		}
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		return ServerSpec{}, errs
	}
	if v, ok := doc["image_tag"]; !ok || json.Unmarshal(v, &spec.ImageTag) != nil || !engineTagRE.MatchString(spec.ImageTag) {
		errs = append(errs, "server.image_tag: required for engine "+spec.Engine+" (letters, digits, '.', '_', '-', at most 64), the tag of an image on the test machine")
	}
	switch {
	case set != nil:
		spec.ImageName = set.ImageName
	case doc["image_name"] != nil:
		if json.Unmarshal(doc["image_name"], &spec.ImageName) != nil || !ValidImageName(spec.ImageName) {
			errs = append(errs, "server.image_name: bad image name")
		}
	}
	if v, ok := doc["memory_gib"]; ok {
		n, isInt := strictInt(v)
		if !isInt || n < 1 || n > 1024 {
			errs = append(errs, "server.memory_gib: a whole number of GiB from 1 to 1024")
		}
		spec.MemoryGiB = n
	}
	if set != nil && set.JobDirMount() && doc["models_dir"] == nil {
		errs = append(errs, "server.models_dir: required for engine "+spec.Engine+" (the directory of the model under the models root, such as family/variant)")
	}
	if v, ok := doc["models_dir"]; ok {
		if json.Unmarshal(v, &spec.ModelsDir) != nil || !ValidModelRel(spec.ModelsDir) {
			spec.ModelsDir = ""
			errs = append(errs, "server.models_dir: a directory relative to the models root (letters, digits and '_.+-' in segments joined by single '/'; no absolute path, no '..', no empty segment)")
		}
	}
	if v, ok := doc["flags"]; ok {
		var flags map[string]json.RawMessage
		if json.Unmarshal(v, &flags) != nil || flags == nil || len(flags) > 40 {
			errs = append(errs, "server.flags: a map of flag to value (at most 40)")
		}
		spec.Flags = map[string]FlagEdit{}
		for _, name := range sortedKeys(flags) {
			edit, problem := parseEngineFlag(name, flags[name], set)
			if problem != "" {
				errs = append(errs, problem)
				continue
			}
			spec.Flags[name] = edit
		}
	}
	if v, ok := doc["env"]; ok {
		env, problems := parseEnvBlock(v, set)
		errs = append(errs, problems...)
		spec.Env = env
	}
	if v, ok := doc["config"]; ok {
		cfg, problems := parseConfigBlock(v, set)
		errs = append(errs, problems...)
		spec.Config = cfg
	}
	switch w, has := doc["worker"]; {
	case has:
		wk, problems := parseWorkerBlock(w, set)
		errs = append(errs, problems...)
		spec.Worker = wk
	case set != nil && set.Worker != nil:
		errs = append(errs, "server.worker: required for engine "+spec.Engine+" (the image_tag and flags of its worker on "+set.Worker.PeerTarget()+")")
	}
	if len(errs) > 0 {
		return ServerSpec{}, errs
	}
	return spec, nil
}

// paramsWord names how an engine takes its settings, for a message.
func paramsWord(set *EngineSettings) string {
	switch {
	case set.TakesEnv():
		return "env"
	case set.TakesConfigFile():
		return "config"
	}
	return "flags"
}

// engineChoices lists the configured engines for an error message.
func engineChoices(p *Policy) string {
	if names := p.EngineNames(); len(names) > 0 {
		return " (" + strings.Join(names, ", ") + ")"
	}
	return ""
}

// engineKeys names the keys an engine's server block takes.
func engineKeys(set *EngineSettings) string {
	if set != nil && set.Worker != nil {
		return strings.TrimSuffix(engineKeysPlain(set), " only") + " and worker"
	}
	return engineKeysPlain(set)
}

func engineKeysPlain(set *EngineSettings) string {
	switch {
	case set == nil:
		return "engine, image_tag, memory_gib, flags, env, config and models_dir"
	case set.TakesConfigFile() && set.JobDirMount():
		return "engine, image_tag, config, models_dir and memory_gib"
	case set.TakesConfigFile():
		return "engine, image_tag, config and memory_gib"
	case set.TakesEnv() && set.JobDirMount():
		return "engine, image_tag, env, models_dir and memory_gib"
	case set.TakesEnv():
		return "engine, image_tag, env and memory_gib"
	case set.JobDirMount():
		return "engine, image_tag, flags, models_dir and memory_gib"
	}
	return "engine, image_tag, flags and memory_gib"
}

// parseEngineFlag checks one flag of an engine block; the problem is "" when it is fine.
func parseEngineFlag(name string, raw json.RawMessage, set *EngineSettings) (FlagEdit, string) {
	if name == rpcFlag && set != nil && len(set.AllowedRPCPeers) > 0 {
		return parseRPCFlag(raw, set)
	}
	switch {
	case !ValidEngineFlagName(name):
		return FlagEdit{}, "server.flags: bad flag name (a dash or two and letters, digits and '-')"
	case ForbiddenEngineFlag(name):
		return FlagEdit{}, "server.flags: " + name + " may not be set by a job"
	case set != nil && !contains(set.AllowedFlags, name):
		return FlagEdit{}, "server.flags: " + name + " is not an allowed flag of this engine"
	}
	if strings.TrimSpace(string(raw)) == `""` {
		return FlagEdit{}, "server.flags: " + name + `: an empty value is refused; use true for a flag without a value`
	}
	edit, ok := parseFlagValue(raw)
	switch {
	case !ok || edit.Remove:
		return FlagEdit{}, "server.flags: bad value for " + name + " (a string matching ^[A-Za-z0-9_./:=,+-]+$, an integer, or true; null does not apply to an engine)"
	case !edit.Bare && strings.HasPrefix(edit.Value, "-") && !numberRE.MatchString(edit.Value):
		return FlagEdit{}, "server.flags: the value of " + name + " may not look like a flag"
	}
	if r, ok := set.rangeOf(name); ok {
		n, err := strconv.Atoi(edit.Value)
		switch {
		case edit.Bare || err != nil || !intRE.MatchString(edit.Value):
			return FlagEdit{}, fmt.Sprintf("server.flags: %s takes an integer from %d to %d", name, r[0], r[1])
		case n < r[0] || n > r[1]:
			return FlagEdit{}, fmt.Sprintf("server.flags: %s is %d; this daemon allows %d to %d", name, n, r[0], r[1])
		}
	}
	if set != nil && contains(set.ModelFlags, name) {
		if edit.Bare || !ValidModelRel(edit.Value) {
			return FlagEdit{}, "server.flags: " + name + " takes a model path relative to the models root (letters, digits and '_.+-' in segments joined by single '/'; no absolute path, no '..', no empty segment)"
		}
	}
	return edit, ""
}

// parseRPCFlag checks --rpc on an engine with AllowedRPCPeers: a comma separated list of
// distinct endpoints, each one of them.
func parseRPCFlag(raw json.RawMessage, set *EngineSettings) (FlagEdit, string) {
	allowed := "allowed_rpc_peers: " + strings.Join(set.AllowedRPCPeers, ", ")
	var v string
	if json.Unmarshal(raw, &v) != nil || v == "" || len(v) > 1000 || strings.ContainsAny(v, " \t\r\n\x00") {
		return FlagEdit{}, "server.flags: --rpc takes a comma separated list of endpoints without spaces (" + allowed + ")"
	}
	seen := map[string]bool{}
	for _, ep := range strings.Split(v, ",") {
		switch {
		case ep == "":
			return FlagEdit{}, "server.flags: --rpc has an empty endpoint"
		case seen[ep]:
			return FlagEdit{}, "server.flags: --rpc lists " + ep + " twice"
		case !contains(set.AllowedRPCPeers, ep):
			return FlagEdit{}, "server.flags: --rpc endpoint " + ep + " is not in " + allowed
		}
		seen[ep] = true
	}
	return FlagEdit{Value: v}, ""
}

// NetworkModes returns every network value the engine names, from Network and
// from --network/--net extra run args (also inside comma lists), lowercased and
// with per-mode options after ':' dropped (for example "pasta:-T,8080" gives
// "pasta"; "container:x" gives "container"), in order and de-duplicated.
func (e *EngineSettings) NetworkModes() []string {
	if e == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		// options after the first ':' may hold commas (pasta:-T,8080)
		if i := strings.IndexByte(v, ':'); i >= 0 {
			v = v[:i]
		}
		for _, part := range strings.Split(v, ",") {
			m := strings.ToLower(strings.TrimSpace(part))
			if m != "" && !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	add(e.Network)
	args := e.ExtraRunArgs
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		switch {
		case a == "--network" || a == "--net":
			if i+1 < len(args) {
				i++
				add(args[i])
			}
		case strings.HasPrefix(a, "--network="):
			add(strings.TrimPrefix(a, "--network="))
		case strings.HasPrefix(a, "--net="):
			add(strings.TrimPrefix(a, "--net="))
		}
	}
	return out
}

// CloudBrokerRefusal returns why the engine must never be placed on, nor started
// on, a node with a cloud account (a cloud broker), or nil when it may run there:
// it uses the host network, joins another network namespace (JoinsOtherNetNS), or
// is on a network other than pasta, slirp4netns or none (CheckCloudBrokerNetwork).
// A named network is never pasta, slirp4netns or none, so a macvlan or ipvlan
// network is refused here too. name names the engine in the error.
func (e *EngineSettings) CloudBrokerRefusal(name string) error {
	if e == nil {
		return nil
	}
	if err := rootdomain.CheckHostNetworkAllowed(true, e.UsesHostNetwork() || e.JoinsOtherNetNS(), "engine", name); err != nil {
		return err
	}
	return e.CheckCloudBrokerNetwork(name)
}

// ErrEngineNetworkOnCloudNode marks an engine network refused on a node with a
// cloud account.
var ErrEngineNetworkOnCloudNode = errors.New("engine network not allowed on a node with a cloud account")

// CheckCloudBrokerNetwork refuses, on a node with a cloud account, an engine
// whose network is not a per-container user-mode stack (pasta or slirp4netns)
// or none. Bridge, private and named Podman networks send through the shared
// rootless netns, whose pasta/slirp4netns process may run outside the matched
// workload cgroup, so the output-hook metadata block may not see that traffic.
// An engine with no network set is refused too: the default depends on the
// host's containers.conf. It fails closed.
func (e *EngineSettings) CheckCloudBrokerNetwork(name string) error {
	if e == nil {
		return nil
	}
	modes := e.NetworkModes()
	if len(modes) == 0 {
		return fmt.Errorf("engine %q: set network to pasta, slirp4netns or none explicitly (the default network depends on the host): %w: %w", name, ErrEngineNetworkOnCloudNode, rootdomain.ErrValidation)
	}
	for _, m := range modes {
		switch m {
		case "pasta", "slirp4netns", "none":
		default:
			return fmt.Errorf("engine %q: network %q is not pasta, slirp4netns or none: %w: %w", name, m, ErrEngineNetworkOnCloudNode, rootdomain.ErrValidation)
		}
	}
	return nil
}
