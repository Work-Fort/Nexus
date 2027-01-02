// Package config loads the scheduler's configuration (koanf: the scheduler: section of nexus's
// YAML file, then the NEXUS_SCHEDULER__ environment variables) and knows the XDG paths.
package config

import (
	_ "embed"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/sandbox"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/labels"
)

// Name is the service name: directories and the MCP server name.
const Name = "nexus"

// Section is the top-level key of nexus's configuration file that holds the scheduler's
// keys. The file's other top-level keys belong to the VM service.
const Section = "scheduler"

// EnvPrefix starts every environment variable the scheduler reads as configuration. Every
// other NEXUS_ variable is the VM service's and is ignored here.
const EnvPrefix = "NEXUS_SCHEDULER__"

// Starter is the commented configuration file "nexus config init" writes.
//
//go:embed config.example.yaml
var Starter []byte

// Tool is one allowlist entry as written in the configuration file.
type Tool struct {
	Argv             []string            `koanf:"argv" json:"argv"`
	Cwd              string              `koanf:"cwd" json:"cwd,omitempty"`
	Env              map[string]string   `koanf:"env" json:"env,omitempty"`
	Subcommands      []string            `koanf:"subcommands" json:"subcommands,omitempty"`
	Inject           map[string]string   `koanf:"inject" json:"inject,omitempty"`
	Forbid           []string            `koanf:"forbid" json:"forbid,omitempty"`
	Restrict         map[string][]string `koanf:"restrict" json:"restrict,omitempty"`
	RestrictOptional bool                `koanf:"restrict_optional" json:"restrict_optional,omitempty"`
	Flags            []string            `koanf:"flags" json:"flags,omitempty"`
	Allow            []string            `koanf:"allow" json:"allow,omitempty"`
	// NeedsServer (default true): false marks a tool that does not use the model server.
	NeedsServer *bool `koanf:"needs_server" json:"needs_server,omitempty"`
	// Pause: "progress" (default) or "file". PauseWait: how long a pause by file waits.
	Pause        string        `koanf:"pause" json:"pause,omitempty"`
	PauseWait    time.Duration `koanf:"pause_wait" json:"pause_wait,omitempty"`
	BuildsImages bool          `koanf:"builds_images" json:"builds_images,omitempty"`
	Resumable    bool          `koanf:"resumable" json:"resumable,omitempty"`
	// Reentrant: opt in/out of reentrant pause, timeout-park, and reboot recovery (defaults true for model_fetch).
	Reentrant *bool `koanf:"reentrant" json:"reentrant,omitempty"`
	// StallMinutes: this tool's stall threshold. Absent: limits.stall_minutes applies; 0: the
	// check is off for the tool; otherwise 1 to 1440.
	StallMinutes *float64 `koanf:"stall_minutes" json:"stall_minutes,omitempty"`
	// YieldExits: exit statuses (1 to 255, at most 8, no duplicates) with which the tool
	// says "temporary failure, run me again": the step yields instead of failing.
	YieldExits []int `koanf:"yield_exits" json:"yield_exits,omitempty"`
	// Requires: the names of resources (see Resources) that must be ready before a step of
	// this tool starts.
	Requires []string `koanf:"requires" json:"requires,omitempty"`
}

// ResourceConfig is one entry of the resources map: an external host a tool may require
// (see README, "Resources").
type ResourceConfig struct {
	// Wake and Ready: argument lists (an absolute program first, no shell). Wake requests
	// the start and returns; Ready exits 0 when the resource is ready. Keepalive (optional)
	// keeps it from sleeping.
	Wake      []string `koanf:"wake"` // optional; may block until the host answers (wake_timeout_s)
	Ready     []string `koanf:"ready"`
	Keepalive []string `koanf:"keepalive"`
	// ReadyTimeoutMin: how long a wait lasts (1 to 120). PollSeconds: the time between two
	// readiness checks (5 to 600, default 30). CommandTimeoutS: every command run is killed
	// after this (1 to 600, default 60). KeepaliveMinutes: the time between two keepalive
	// runs (1 to 120, default 10).
	ReadyTimeoutMin  int `koanf:"ready_timeout_min"`
	PollSeconds      int `koanf:"poll_seconds"`
	CommandTimeoutS  int `koanf:"command_timeout_s"`
	WakeTimeoutS     int `koanf:"wake_timeout_s"` // 1 to 3600, default 60: the wake command is killed after this
	KeepaliveMinutes int `koanf:"keepalive_minutes"`
	// YieldExits: exit statuses of a tool that requires this resource and that mean "the
	// resource went away" (1 to 255, at most 8, no duplicates).
	YieldExits []int `koanf:"yield_exits"`
}

// Settings is the entry as the domain takes it.
func (r *ResourceConfig) Settings(name string) *domain.ResourceSettings {
	return &domain.ResourceSettings{Name: name, Wake: r.Wake, Ready: r.Ready, Keepalive: r.Keepalive,
		ReadyTimeout: time.Duration(r.ReadyTimeoutMin) * time.Minute, Poll: time.Duration(r.PollSeconds) * time.Second,
		CommandTimeout: time.Duration(r.CommandTimeoutS) * time.Second, WakeTimeout: time.Duration(r.WakeTimeoutS) * time.Second, KeepaliveEvery: time.Duration(r.KeepaliveMinutes) * time.Minute,
		YieldExits: r.YieldExits}
}

// EnvRuleConfig is the rule for the value of an allowed environment variable: exactly one
// of pattern (a regular expression for the whole value, starting with ^ and ending with $),
// range ([low, high], integers) or positive_number.
type EnvRuleConfig struct {
	Pattern        string `koanf:"pattern" json:"pattern,omitempty"`
	Range          []int  `koanf:"range" json:"range,omitempty"`
	PositiveNumber bool   `koanf:"positive_number" json:"positive_number,omitempty"`
	// Enum: the values a setting may have (strings, numbers, true/false).
	Enum []any `koanf:"enum" json:"enum,omitempty"`
}

func (r EnvRuleConfig) rule() domain.EnvRule {
	kinds := 0
	out := domain.EnvRule{}
	if r.Pattern != "" {
		kinds++
		out = domain.EnvRule{Kind: domain.RulePattern, Pattern: r.Pattern}
	}
	if r.Range != nil {
		kinds++
		out = domain.EnvRule{Kind: domain.RuleRange}
		if len(r.Range) == 2 {
			out.Min, out.Max = r.Range[0], r.Range[1]
		} else {
			kinds++ // a range of anything but two numbers is not one rule
		}
	}
	if r.Enum != nil {
		kinds++
		out = domain.EnvRule{Kind: domain.RuleEnum}
		for _, v := range r.Enum {
			n, ok := domain.NormalizeConfigValue(v)
			if _, isList := n.([]any); !ok || n == nil || isList {
				kinds++ // a value that is no scalar is not a rule
				break
			}
			if _, isMap := n.(map[string]any); isMap {
				kinds++
				break
			}
			out.Enum = append(out.Enum, n)
		}
	}
	if r.PositiveNumber {
		kinds++
		out = domain.EnvRule{Kind: domain.RulePositive}
	}
	if kinds != 1 {
		return domain.EnvRule{}
	}
	return out
}

// BaselineConfig holds the baseline server configuration block.
type BaselineConfig struct {
	UnitSHA256      string `koanf:"unit_sha256" json:"unit_sha256,omitempty"`
	Manage          *bool  `koanf:"manage" json:"manage,omitempty"`
	TotalSlots      int    `koanf:"total_slots" json:"total_slots,omitempty"`
	NCtx            int    `koanf:"n_ctx" json:"n_ctx,omitempty"`
	ModelsRootHost  string `koanf:"models_root_host" json:"models_root_host,omitempty"`
	ContainerModels string `koanf:"container_models" json:"container_models,omitempty"`
}

// GPUClocksExternalConfig holds settings for the external GPU clocks helper plugin.
type GPUClocksExternalConfig struct {
	Helper       string   `koanf:"helper" json:"helper,omitempty"`
	Device       string   `koanf:"device" json:"device,omitempty"`
	Sudo         string   `koanf:"sudo" json:"sudo,omitempty"`
	FixedDomains []string `koanf:"fixed_domains" json:"fixed_domains,omitempty"`
}

// GPUClocksConfig holds gpu_clocks settings.
type GPUClocksConfig struct {
	Driver        string                  `koanf:"driver" json:"driver,omitempty"`
	SettleSeconds int                     `koanf:"settle_seconds" json:"settle_seconds"`
	VerifySeconds int                     `koanf:"verify_seconds" json:"verify_seconds"`
	External      GPUClocksExternalConfig `koanf:"external" json:"external,omitempty"`
}

// ExtraMountConfig is one more read-only mount of an engine with models_mount: job_dir.
type ExtraMountConfig struct {
	From string `koanf:"from" json:"from"`
	To   string `koanf:"to" json:"to"`
}

// EngineConfig is the configuration of one engine, an entry of the engines map. The key is
// the engine's name in a job with its underscores turned into dashes (llama_server is
// "llama-server"), unless the entry has a name of its own.
type EngineConfig struct {
	// Name: the name a job's server.engine gives; default: the key with "_" made "-".
	Name string `koanf:"name" json:"name,omitempty"`
	// Params: how a job's settings reach the server: "flags" (the default) or "env".
	Params string `koanf:"params" json:"params,omitempty"`
	// Command: what the container runs after the image, {port} for container_port. Default:
	// llama-server's command line for params flags, nothing for env.
	Command []string `koanf:"command" json:"command,omitempty"`
	// Unit: the name of the transient user unit the engine runs as.
	Unit string `koanf:"unit" json:"unit,omitempty"`
	// ImageName: the local repository of the engine's image (a job names the tag).
	ImageName string `koanf:"image_name" json:"image_name"`
	// ModelsRootHost: the host directory with the models (mounted read-only in the
	// container at ContainerModels); "~/" is the home directory of the daemon's user.
	ModelsRootHost  string `koanf:"models_root_host" json:"models_root_host,omitempty"`
	ContainerModels string `koanf:"container_models" json:"container_models,omitempty"`
	ContainerPort   int    `koanf:"container_port" json:"container_port,omitempty"`
	// Publish: the -p arguments; Devices: the --device arguments; ExtraRunArgs: further
	// arguments of "podman run", one word each.
	Network      string   `koanf:"network" json:"network,omitempty"`
	Publish      []string `koanf:"publish" json:"publish,omitempty"`
	Devices      []string `koanf:"devices" json:"devices,omitempty"`
	ExtraRunArgs []string `koanf:"extra_run_args" json:"extra_run_args,omitempty"`
	HealthCheck  string   `koanf:"health_check" json:"health_check,omitempty"`
	HealthPath   string   `koanf:"health_path" json:"health_path,omitempty"`
	// HealthTimeoutMin: minutes to wait for the engine's health (1 to 120, default 20).
	HealthTimeoutMin float64 `koanf:"health_timeout_min" json:"health_timeout_min,omitempty"`
	// StopTimeoutS: seconds the engine's container gets to stop on SIGTERM before SIGKILL
	// (1 to 600, default 30). ContainerPrefix starts the names of its containers (default
	// nexus-engine).
	StopTimeoutS    int    `koanf:"stop_timeout_s" json:"stop_timeout_s,omitempty"`
	ContainerPrefix string `koanf:"container_prefix" json:"container_prefix,omitempty"`
	// AllowedFlags: the flags a job may set. ModelFlags: those whose value is a model path
	// relative to ModelsRootHost.
	AllowedFlags []string `koanf:"allowed_flags" json:"allowed_flags,omitempty"`
	ModelFlags   []string `koanf:"model_flags" json:"model_flags,omitempty"`
	// AllowedRPCPeers: host:port endpoints a job may pick (a comma separated subset) for
	// --rpc. Empty keeps --rpc forbidden; not for an engine with a worker block.
	AllowedRPCPeers []string `koanf:"allowed_rpc_peers" json:"allowed_rpc_peers,omitempty"`
	// FlagRanges: flag -> [low, high], the integers a job may give it (optional).
	FlagRanges map[string][]int `koanf:"flag_ranges" json:"flag_ranges,omitempty"`
	// AllowedEnv (params env): the variables a job may set and the rule for each value.
	// ForbiddenEnv: names refused whatever else says (a trailing * is a prefix). EnvPathVars:
	// variables whose value is a path relative to the job's models dir.
	AllowedEnv   map[string]EnvRuleConfig `koanf:"allowed_env" json:"allowed_env,omitempty"`
	ForbiddenEnv []string                 `koanf:"forbidden_env" json:"forbidden_env,omitempty"`
	EnvPathVars  []string                 `koanf:"env_path_vars" json:"env_path_vars,omitempty"`
	// ConfigFile (params config_file): where the engine reads its settings in the container.
	// ConfigBase: the operator's defaults, any keys. AllowedConfig: dotted path pattern ("*" is
	// one segment) -> the rule of the value, as for allowed_env. ConfigPathKeys: path patterns
	// whose value is a path relative to the job's models dir.
	ConfigFile     *ConfigFileConfig        `koanf:"config_file" json:"config_file,omitempty"`
	ConfigBase     map[string]any           `koanf:"config_base" json:"config_base,omitempty"`
	AllowedConfig  map[string]EnvRuleConfig `koanf:"allowed_config" json:"allowed_config,omitempty"`
	ConfigPathKeys []string                 `koanf:"config_path_keys" json:"config_path_keys,omitempty"`
	// ModelsMount: "root" (default) mounts the models root; "job_dir" mounts the one
	// directory the job names with models_dir. ExtraMounts (job_dir only): more read-only
	// mounts, From relative to that directory.
	ModelsMount string             `koanf:"models_mount" json:"models_mount,omitempty"`
	ExtraMounts []ExtraMountConfig `koanf:"extra_mounts" json:"extra_mounts,omitempty"`
	// Role: "worker" for the worker part of a job that runs on two machines (it is started
	// only by a peer's lease; health: a TCP connection to HealthPort, default container_port,
	// unless health_path is set). Worker: on the head's engine, where its worker runs.
	Role       string        `koanf:"role" json:"role,omitempty"`
	HealthPort int           `koanf:"health_port" json:"health_port,omitempty"`
	Worker     *WorkerConfig `koanf:"worker" json:"worker,omitempty"`
}

// ConfigFileConfig is the config file of an engine with params config_file.
type ConfigFileConfig struct {
	ContainerPath string `koanf:"container_path" json:"container_path"`
	Format        string `koanf:"format" json:"format"`
}

// WorkerConfig says where an engine's worker runs: the peer (a name of peers.list), the
// worker engine's name there, its port on the peer's link address, and the flag the engine
// takes the address with (default --rpc).
type WorkerConfig struct {
	Peer string `koanf:"peer" json:"peer,omitempty"`
	// PeerSelector: instead of peer, a label selector (role=peripheral) that exactly one peer of
	// peers.list with a link must match when a job's lease is asked for. The labels are those of
	// peers.list entries under the peer's own machine.labels, read from its queue.
	PeerSelector string `koanf:"peer_selector" json:"peer_selector,omitempty"`
	Engine       string `koanf:"engine" json:"engine,omitempty"`
	Port         int    `koanf:"port" json:"port,omitempty"`
	Flag         string `koanf:"flag" json:"flag,omitempty"`
	// AttachedWhen: the check that the engine took the worker, made on its log after it is healthy.
	AttachedWhen *AttachedWhenConfig `koanf:"attached_when" json:"attached_when,omitempty"`
}

// AttachedWhenConfig is a worker's attach check (domain.AttachCheck).
type AttachedWhenConfig struct {
	HeadLogNotMatches string `koanf:"head_log_not_matches" json:"head_log_not_matches,omitempty"`
	WorkerLogMatches  string `koanf:"worker_log_matches" json:"worker_log_matches,omitempty"`
	WithinS           int    `koanf:"within_s" json:"within_s,omitempty"`
}

// Settings is the block as the domain takes it.
func (e *EngineConfig) Settings() *domain.EngineSettings {
	env := map[string]domain.EnvRule{}
	for name, r := range e.AllowedEnv {
		env[name] = r.rule()
	}
	cfgRules := map[string]domain.EnvRule{}
	for pat, r := range e.AllowedConfig {
		cfgRules[pat] = r.rule()
	}
	var cfgFile *domain.ConfigFile
	if e.ConfigFile != nil {
		cfgFile = &domain.ConfigFile{ContainerPath: e.ConfigFile.ContainerPath, Format: e.ConfigFile.Format}
	}
	base, _ := domain.NormalizeConfigMap(e.ConfigBase)
	var mounts []domain.ExtraMount
	for _, m := range e.ExtraMounts {
		mounts = append(mounts, domain.ExtraMount{From: m.From, To: m.To})
	}
	return &domain.EngineSettings{
		Name: e.Name, Params: e.Params, Command: e.Command, AllowedEnv: env, ForbiddenEnvNames: e.ForbiddenEnv, EnvPathVars: e.EnvPathVars,
		ConfigFile: cfgFile, ConfigBase: base, AllowedConfig: cfgRules, ConfigPathKeys: e.ConfigPathKeys,
		ModelsMount: e.ModelsMount, ExtraMounts: mounts, Role: e.Role, HealthPort: e.HealthPort, Worker: e.Worker.link(),
		Unit: e.Unit, ImageName: e.ImageName, ModelsRootHost: Expand(e.ModelsRootHost), ContainerModels: e.ContainerModels,
		ContainerPort: e.ContainerPort, Network: e.Network, Publish: e.Publish, Devices: e.Devices, ExtraRunArgs: e.ExtraRunArgs,
		HealthCheck: e.HealthCheck, HealthPath: e.HealthPath, HealthTimeout: time.Duration(e.HealthTimeoutMin * float64(time.Minute)),
		StopTimeoutS: e.StopTimeoutS, ContainerPrefix: e.ContainerPrefix,
		AllowedFlags: e.AllowedFlags, ModelFlags: e.ModelFlags, FlagRanges: e.ranges(),
		AllowedRPCPeers: e.AllowedRPCPeers,
	}
}

func (w *WorkerConfig) link() *domain.WorkerLink {
	if w == nil {
		return nil
	}
	l := &domain.WorkerLink{Peer: w.Peer, PeerSelector: w.PeerSelector, Engine: w.Engine, Port: w.Port, Flag: w.Flag}
	if a := w.AttachedWhen; a != nil {
		l.Attached = &domain.AttachCheck{HeadLogNotMatches: a.HeadLogNotMatches, WorkerLogMatches: a.WorkerLogMatches, WithinS: a.WithinS}
	}
	return l
}

func (e *EngineConfig) ranges() map[string][2]int {
	if len(e.FlagRanges) == 0 {
		return nil
	}
	out := make(map[string][2]int, len(e.FlagRanges))
	for f, r := range e.FlagRanges {
		if len(r) == 2 {
			out[f] = [2]int{r[0], r[1]}
		}
	}
	return out
}

// Config is everything machine-specific. Nothing about a machine is compiled in.
type Config struct {
	// Enabled: "nexus daemon" runs the scheduler. Off by default: an empty section is not a
	// configuration the scheduler can run with (server.base_url and others are required).
	Enabled bool `koanf:"enabled"`
	// HiveDirectoryURL: Hive's API root, read for the team and principal directories that
	// decide who oversees a job's project (project Leads, team-scoped reads, project
	// binding at submit). The authz block's service identity (cert_file, key_file, ca_file,
	// token_file) is presented when configured, else the daemon's client certificate.
	// Empty: no directory, and every path that needs it refuses.
	HiveDirectoryURL string `koanf:"hive_directory_url" json:"hive_directory_url,omitempty"`
	// DeniedHostPaths is the file's top-level denied_host_paths (bootstrap only, never stored in
	// the database or changed over the API): host folders no build volume may equal, lie under,
	// or be an ancestor of.
	DeniedHostPaths []string `koanf:"-" json:"-"`
	// LocalWorkloads: this node runs local workloads (VMs, engines, builds, step tools,
	// service containers). Default true. false makes a broker-only node: placement never
	// selects it for local work (domain.TaintNoLocalWorkloads), the runtime router refuses
	// every local launch, and on a cloud broker the metadata block (and so the VM service)
	// is not required. Cloud steps (cloud:<pool>) are still brokered from it. Restart-required.
	LocalWorkloads *bool `koanf:"local_workloads"`
	// Stateless: a cloud broker that writes nothing to this machine's disk, temporary files
	// included. State is in PostgreSQL, logs, outputs and spans in the pools' object
	// storage. Every option that needs the disk is refused (CheckStateless). Default false;
	// local_workloads: false alone does not turn it on. Restart-required.
	Stateless bool `koanf:"stateless"`
	// CloudLogs bounds what a stateless broker keeps of the steps' logs in the database.
	CloudLogs CloudLogsConfig `koanf:"cloud_logs"`
	// Blobs: where bundles and the results of ended jobs are kept. Restart-required.
	Blobs BlobsConfig `koanf:"blobs"`
	// Listen is where the daemon serves: one host:port, or a list of them. The first is the
	// primary address (url defaults from it); every address serves the same API.
	Listen []string `koanf:"listen"`
	// MTLSListen adds dedicated TLS 1.3 mutual-auth listeners (host:port) beside the plain
	// HTTP Listen addresses, serving the same API with auth.mtls's certificates. Needs
	// auth.mtls enabled. Empty keeps the previous behaviour: when auth.mtls is enabled,
	// every Listen address serves TLS.
	MTLSListen []string `koanf:"mtls_listen"`
	// AdvertiseAddress is the host name or IP address other machines reach this node at,
	// such as the address a Prometheus server scrapes. The operator sets it; Nexus never
	// guesses it. It holds no port: the port is the first mtls_listen address's (or the
	// first listen address's without one). Empty: callers fall back to the address a
	// request reached.
	AdvertiseAddress string        `koanf:"advertise_address"`
	ListenWait       time.Duration `koanf:"listen_wait"`
	URL              string        `koanf:"url"` // where clients reach the daemon
	Server           struct {
		BaseURL       string        `koanf:"base_url"`
		HealthPath    string        `koanf:"health_path"`
		HealthTimeout time.Duration `koanf:"health_timeout"`
		HealthPoll    time.Duration `koanf:"health_poll"`
	} `koanf:"server"`
	Baseline BaselineConfig `koanf:"baseline"`
	Machine  struct {
		// Name: how this machine is called on the page and in notifications. Default: the
		// OS hostname.
		Name string `koanf:"name"`
		// AdoptUnlabeled: a container that carries no nexus.instance label (one an older
		// version started) is this daemon's when its nexus.engine label names an engine of
		// this daemon's configuration. Default true: one daemon on a host behaves as before.
		// false: a daemon that shares its host with another (a rehearsal) never takes one.
		AdoptUnlabeled *bool `koanf:"adopt_unlabeled"`
		// Labels: what clients select this machine by (nexus --selector role=head), in
		// Kubernetes label syntax: keys and values of letters, digits, - _ and . (a key may
		// have a DNS prefix and a slash). Shown
		// in the queue, on the page and by "nexus machines".
		Labels         map[string]string `koanf:"labels"`
		Kind           string            `koanf:"kind"`
		SSHWrapper     string            `koanf:"ssh_wrapper"`
		FakeRoot       string            `koanf:"fake_root"`
		Unit           string            `koanf:"unit"`
		Backup         string            `koanf:"backup"`
		Service        string            `koanf:"service"`
		CommandTimeout time.Duration     `koanf:"command_timeout"`
	} `koanf:"machine"`
	Limits struct {
		ProtectedFlags     []string `koanf:"protected_flags"`
		VolumeHostPrefixes []string `koanf:"volume_host_prefixes"`
		// ServiceSettings: the [Service] settings a job or state may set. Companions: the
		// units that belong to the model server and that a job or state may stop.
		ServiceSettings []string `koanf:"service_settings"`
		Companions      []string `koanf:"companions"`
		// EnvironmentNames: regular expressions (anchored by the code) for the variables a
		// job or state may set in its server block. Empty (the default): none may be set.
		EnvironmentNames []string `koanf:"environment_names"`
		// LocalImageTags: anchored patterns for the tags of images built on the machine.
		// LocalImageName: the local repository those tags live under; empty turns the
		// feature off.
		LocalImageTags []string `koanf:"local_image_tags"`
		LocalImageName string   `koanf:"local_image_name"`
		// BackgroundTools: the tools a background-lane job may run. BackgroundSlots: how many
		// background jobs run at once, beside the one main job. Defaults: the download and
		// model-move tools, one slot.
		BackgroundTools []string `koanf:"background_tools"`
		BackgroundSlots int      `koanf:"background_slots"`
		// StallMinutes: a running step whose progress has not moved for this long is flagged
		// stalled. 0 turns the check off. Default 15.
		StallMinutes float64 `koanf:"stall_minutes"`
		// MaxToolYields: how many times one job may yield because of a tool's yield_exits;
		// one more fails the step with yield_limit. Default 3, 1 to 20.
		MaxToolYields int `koanf:"max_tool_yields"`
		// ServerJournalMaxMiB: the size cap of a job's saved server journal (compressed),
		// in MiB. Default 256, 1 to 4096.
		ServerJournalMaxMiB int `koanf:"server_journal_max_mib"`
	} `koanf:"limits"`
	// Usage: the machine-hours ledger and its reports (see README, "Usage").
	Usage struct {
		// Timezone: the zone of the reports' days and weeks (an IANA name; default UTC).
		Timezone string `koanf:"timezone"`
		// Kinds: job kind -> the tools whose time counts as it. A tool in no list counts as
		// "other"; a job's own "kind" overrides its tools'. "other" and "verify" are reserved.
		Kinds map[string][]string `koanf:"kinds"`
		// IdleAlertMinutes: post once when the main lane has been idle (empty queue, not
		// paused, not halted) this long. Default 60; 0 turns it off.
		IdleAlertMinutes int `koanf:"idle_alert_minutes"`
		// HeartbeatSeconds: how often the ledger records that the daemon is alive; a crash
		// loses at most this much of an open interval's end. Default 15, 1 to 3600.
		HeartbeatSeconds int `koanf:"heartbeat_seconds"`
		// EnergyProbe: a program that prints the machine's cumulative energy counter as one
		// JSON line (an absolute program first, no shell); EnergyProbeTimeoutS: it is killed
		// after this (default 10, 1 to 120). Empty: no energy is recorded.
		EnergyProbe         []string `koanf:"energy_probe"`
		EnergyProbeTimeoutS int      `koanf:"energy_probe_timeout_s"`
		// EnergySampleMinutes: the counter is also read this often (default 10, 1 to 30), so
		// a wrap of the counter between two readings cannot go unseen.
		EnergySampleMinutes int `koanf:"energy_sample_minutes"`
	} `koanf:"usage"`
	// ServerJournal: whether the runner saves the model server's journal for each main-lane
	// job's window (see README, "Server journal"). Default true.
	ServerJournal struct {
		Enabled bool `koanf:"enabled"`
	} `koanf:"server_journal"`
	// Outputs: whether the API, the page and MCP serve the text of a job's step logs and
	// result files, read only (see README, "Reading job outputs"). Off by default: with it
	// on, anything that can reach the listen address can read tool output. MaxReadBytes caps
	// one read (default 1 MiB, 1 to 64 MiB), MaxTailLines a tail (default 2000, 1 to 100000),
	// MaxFollowers the followers of a log at once (default 4, 1 to 32), FollowIdleSeconds how
	// long a follower waits for a log to grow before it is ended (default 60, 5 to 3600).
	Outputs struct {
		Serve             bool `koanf:"serve"`
		MaxReadBytes      int  `koanf:"max_read_bytes"`
		MaxTailLines      int  `koanf:"max_tail_lines"`
		MaxFollowers      int  `koanf:"max_followers"`
		FollowIdleSeconds int  `koanf:"follow_idle_seconds"`
	} `koanf:"outputs"`
	// Validation: rules every submitted job must pass, each one CEL expression over the
	// parsed job ("job"); a job is refused with the rule's message when it gives false.
	Validation struct {
		Rules []ValidationRule `koanf:"rules"`
	} `koanf:"validation"`
	// Expressions: the limits of the CEL expressions (validation rules, start_when, step
	// gates): MaxLength the characters of one (default 1000, 20 to 10000), Cost the cost
	// units one evaluation may use, also the bound of the worst case estimated when the
	// expression is compiled (default 100000, 100 to 10000000).
	Expressions struct {
		MaxLength int    `koanf:"max_length"`
		Cost      uint64 `koanf:"cost"`
	} `koanf:"expressions"`
	// Peers: the other nexus daemons this one may show on its page. The page's machine
	// selector reaches a peer through this daemon (/v1/peers/NAME/...), never directly, so
	// the browser needs no CORS and talks to one address. List names each peer (the name is
	// the one machines.yaml uses) and its daemon's URL. The proxy is read-only unless
	// AllowWrite is true.
	//
	// A job can also run on two machines (README, "A job on two machines"): the head runs
	// the engine and a worker runs on the peripheral. On the peripheral, AcceptWorkersFrom
	// lists the addresses (never a network, never "whatever arrives on an interface") a lease
	// may come from: the head's address on the control network, its address on the link, and
	// loopback for a test. Empty: this machine takes no worker. Lease holds the head's side:
	// how long the peripheral waits for a heartbeat (TTLS, 120), how often the head sends one
	// (HeartbeatS, 30), how long a lease may wait for the peripheral's main lane (GrantWaitMin,
	// 360), how long an unreachable peripheral is retried before the job fails (RetryWindowMin,
	// 10) and how long the head waits for the worker's address on the link (LinkTimeoutS, 20).
	Peers struct {
		AllowWrite        bool         `koanf:"allow_write" json:"allow_write,omitempty"`
		AcceptWorkersFrom []string     `koanf:"accept_workers_from" json:"accept_workers_from,omitempty"`
		Lease             LeaseConfig  `koanf:"lease" json:"lease,omitempty"`
		List              []PeerConfig `koanf:"list" json:"list,omitempty"`
	} `koanf:"peers" json:"peers,omitempty"`
	// GPUClocks lets jobs pin the GPU's clocks via an external helper plugin (see README,
	// "GPU clocks"). Driver chooses the adapter: "none" (default: jobs that set gpu_clocks are
	// refused), "external", or "fake" (a directory under machine.fake_root, for tests; needs
	// machine.kind fake). SettleSeconds (default 2, 0 to 60): the wait after the clocks are set
	// and verified, before the step starts. External holds the settings of the external helper
	// plugin: Helper, the helper binary path, run with Sudo ("sudo" default, "none" for direct
	// execution); Device, an optional device identifier; FixedDomains, clock domains that are
	// read only and never pinned.
	GPUClocks GPUClocksConfig `koanf:"gpu_clocks"`
	// Disk: the filesystems and model directories the daemon watches (see README, "Disk").
	// Volumes: filesystems with the free space below which a step that declares a disk
	// need is refused and a warning is posted. ModelRoots: directories that hold models,
	// <root>/<model>/<variant>/...; they are measured by a scan every ScanMinutes (default
	// 15, 1 to 1440). Both lists default to empty: the feature is off.
	Disk struct {
		Volumes []struct {
			Name       string  `koanf:"name"`
			Path       string  `koanf:"path"`
			MinFreeGiB float64 `koanf:"min_free_gib"`
		} `koanf:"volumes"`
		ModelRoots []struct {
			Name   string `koanf:"name"`
			Path   string `koanf:"path"`
			Volume string `koanf:"volume"`
		} `koanf:"model_roots"`
		ScanMinutes int `koanf:"scan_minutes"`
		// Tiering: moves models between FastRoot and ColdRoot (names of ModelRoots) by
		// itself; off unless Enabled (see README, "Tiering").
		Tiering struct {
			Enabled  bool   `koanf:"enabled"`
			FastRoot string `koanf:"fast_root"`
			ColdRoot string `koanf:"cold_root"`
			// SettleMin: minutes a unit must have no file changed before it is retired (default 15).
			SettleMin int `koanf:"settle_min"`
			// StallMin: minutes a local copy or check of a unit may read nothing before it is
			// killed and the unit skipped (default 10). MinMiBs: the slowest it may go on
			// average, which sets its limit (default 10 MiB/s, at least 30 minutes).
			StallMin int     `koanf:"stall_min"`
			MinMiBs  float64 `koanf:"min_mib_s"`
			// MountCommand: argv run once (no shell, 60 s) when cold storage is not mounted.
			MountCommand []string `koanf:"mount_command"`
			// Keep: paths under the fast root that are never retired (the baseline's models);
			// relative to it, or absolute inside it.
			Keep []string `koanf:"keep"`
			// Serve: roots ("cold", "fast") that peers of peers.accept_workers_from may read.
			Serve []string `koanf:"serve"`
			// Sources: peers a model may be staged from, after this machine's cold storage.
			Sources []struct {
				Peer       string   `koanf:"peer"`
				Root       string   `koanf:"root"`
				Copy       []string `koanf:"copy"`
				TimeoutMin int      `koanf:"timeout_min"`
				StallMin   int      `koanf:"stall_min"`
			} `koanf:"sources"`
			// Cold: cold storage on a peer instead of cold_root (README, "Cold storage on a peer").
			Cold struct {
				Peer       string   `koanf:"peer"`
				Copy       []string `koanf:"copy"`
				TimeoutMin int      `koanf:"timeout_min"`
				StallMin   int      `koanf:"stall_min"`
			} `koanf:"cold"`
			// AcceptInto: peers whose retires this machine's cold root takes, known by From.
			AcceptInto []struct {
				Peer       string   `koanf:"peer"`
				From       []string `koanf:"from"`
				Copy       []string `koanf:"copy"`
				TimeoutMin int      `koanf:"timeout_min"`
				StallMin   int      `koanf:"stall_min"`
			} `koanf:"accept_into"`
		} `koanf:"tiering"`
	} `koanf:"disk"`
	// Engines: model servers other than the baseline's that a job may run instead of it (see
	// README, "Engines"), by key. An engine that is absent is off: a job that asks for it is
	// refused.
	Engines map[string]*EngineConfig `koanf:"engines"`
	// Resources: external hosts that tools may require (see README, "Resources"), by name.
	Resources   map[string]*ResourceConfig `koanf:"resources"`
	ResultsRoot string                     `koanf:"results_root"`
	Ntfy        struct {
		URLFile  string `koanf:"url_file"`
		URL      string `koanf:"url"`
		Topic    string `koanf:"topic"`
		SinkFile string `koanf:"sink_file"` // write posts to this file instead (tests, dry runs)
	} `koanf:"ntfy"`
	// PublicURL: the base URL people and programs reach this daemon at (for example through a
	// proxy). The links in job events (webhooks) are built from it; empty: they are relative.
	PublicURL string `koanf:"public_url"`
	// Webhooks: the delivery of job events to the subscriptions (see README, "Webhooks").
	// Retention: how long sent events are kept for a replay (default 168h).
	Webhooks struct {
		Retention time.Duration `koanf:"retention"`
	} `koanf:"webhooks"`
	Runner struct {
		GuardPoll            time.Duration `koanf:"guard_poll"`
		GuardMaxReadFailures int           `koanf:"guard_max_read_failures"`
		IdlePoll             time.Duration `koanf:"idle_poll"`
		UnitCheck            time.Duration `koanf:"unit_check"`
		// StepLaunch: how a step's tool is started. "systemd": a transient systemd user unit,
		// outside the daemon's control group, so a restart of the daemon does not touch a
		// running step. "detached": a process in its own session (enough where the daemon is
		// not a systemd service). "child": a child of the daemon; a stop of the daemon stops
		// the step. "auto" (the default): systemd when a user manager answers, else detached.
		StepLaunch           string        `koanf:"step_launch"`
		MaxResumes           int           `koanf:"max_resumes"`
		ShutdownTimeout      time.Duration `koanf:"shutdown_timeout"`
		ContainerSocket      string        `koanf:"container_socket"`
		ContainerNamespace   string        `koanf:"container_namespace"`
		ContainerSnapshotter string        `koanf:"container_snapshotter"`
		DefaultImage         string        `koanf:"default_image"`
	} `koanf:"runner"`
	Guards struct {
		MinMemAvailableGiB float64 `koanf:"min_mem_available_gib"`
		StepTimeoutMin     float64 `koanf:"step_timeout_min"`
		JobTimeoutMin      float64 `koanf:"job_timeout_min"`
	} `koanf:"guards"`
	DB       string `koanf:"db"`
	LogLevel string `koanf:"log_level"`
	// States.SeedDir holds seed files (*.yaml, *.yml, *.json) with states to bring into
	// the database at start. Default: states.d beside the configuration file. Seeds are
	// data the operator supplies; the program itself knows no state.
	States struct {
		SeedDir string `koanf:"seed_dir"`
	} `koanf:"states"`
	// Metrics.Enabled serves GET /metrics (Prometheus text format) on the same listener.
	// Default: on. It shows what "status" shows, with ids only.
	Metrics struct {
		Enabled *bool `koanf:"enabled"`
	} `koanf:"metrics"`
	Tools map[string]Tool `koanf:"tools"`
	// Builds: build jobs and their profiles (README, "Builds"). Absent: builds are off.
	Builds *BuildsConfig `koanf:"builds"`
	// Cloud: this node's cloud account bootstrap (scheduler.cloud.accounts). Absent: this
	// node brokers nothing. Restart-required; never stored in the database or returned by the API.
	Cloud CloudBootstrapConfig `koanf:"cloud"`
	// CloudPools: the cloud_pools config-store section (database only, never YAML).
	CloudPools domain.CloudPools `koanf:"-"`
	// Memory: what jobs may claim on this machine (README, "Memory claims"). Absent: no claims.
	Memory *MemoryConfig `koanf:"memory"`
	// Cluster: this machine as a cluster head or member (README, "Cluster: a head and
	// members"). Absent: neither, as before.
	Cluster *ClusterConfig `koanf:"cluster"`
	// Interactive configures workstation reserve caps and memory lending to preemptible jobs.
	Interactive *InteractiveConfig `koanf:"interactive"`
	// Caches configures shared Go build cache, shared git checkouts, and OCI registry artifacts.
	Caches *CachesConfig `koanf:"caches"`
	// RDMA configures hardware RDMA monitoring and multi-node RDMA gang coordination.
	RDMA *RDMAConfig `koanf:"rdma"`
	// Registry configures CA trust and credentials for OCI registry pulls
	// (containerd image pulls and OCI artifacts). Absent: anonymous pulls.
	Registry *RegistryAuthConfig `koanf:"registry"`
	// Storage configures live btrfs send/receive replication and shared NFSv4 mounts.
	Storage *StorageConfig `koanf:"storage"`
	// Auth configures generic OIDC bearer auth, mTLS peer auth, and HuJSON ACL policy.
	Auth *AuthConfig `koanf:"auth"`
	// RemoteDevicePeers is the dedicated per-node mTLS transport for the
	// cross-node /v1/peer/remote-devices/ RPCs. Bootstrap-only: never stored in
	// the database, never returned by an API. Absent or disabled: cross-node
	// remote devices are off when auth is on (no fallback to legacy peer auth).
	RemoteDevicePeers *RemoteDevicePeersConfig `koanf:"remote_device_peers" json:"-"`
	// Isolated holds the isolated-job ceilings. Bootstrap-only: never stored in the database
	// or changed over the API.
	Isolated IsolatedConfig `koanf:"isolated" json:"-"`
}

// IsolatedConfig is the isolated block.
type IsolatedConfig struct {
	// InferenceEndpoints is the allowlist of KATA_INFERENCE upstreams, keyed by endpoint name.
	// Ceilings only: each use is authorized by a durable per-generation grant within them.
	InferenceEndpoints map[string]domain.InferenceCeiling `koanf:"inference_endpoints"`
	// TrustedFixtureHarness is the default-off restricted harness: when enabled, only isolated
	// jobs matching a pinned fixture verbatim are submitted, admitted, started or advertised.
	TrustedFixtureHarness TrustedFixtureHarnessConfig `koanf:"trusted_fixture_harness"`
}

// TrustedFixtureHarnessConfig is isolated.trusted_fixture_harness. Absent or enabled: false (the
// default): no isolated capability is probed or advertised and every isolated job is refused.
type TrustedFixtureHarnessConfig struct {
	Enabled bool `koanf:"enabled"`
	// AllowedSubmitters are the principals a static head accepts fixture isolated jobs from.
	AllowedSubmitters []string `koanf:"allowed_submitters"`
	// AllowedDiscoveryPeers are the peer identities that may observe this member's advertised
	// isolated capabilities; every other peer is answered with none.
	AllowedDiscoveryPeers []string `koanf:"allowed_discovery_peers"`
	// Fixtures are the trusted immutable execution templates, keyed by name.
	Fixtures map[string]domain.TrustedFixture `koanf:"fixtures"`
}

// validateTrustedFixtureHarness refuses an enabled harness without explicit non-empty
// allowlists and fixtures, with an invalid fixture, or under a dynamic (auto) head.
func (c *Config) validateTrustedFixtureHarness() error {
	h := &c.Isolated.TrustedFixtureHarness
	if !h.Enabled {
		return nil
	}
	var probs []string
	if len(h.AllowedSubmitters) == 0 || slices.Contains(h.AllowedSubmitters, "") {
		probs = append(probs, "allowed_submitters: an explicit non-empty allowlist is required")
	}
	if len(h.AllowedDiscoveryPeers) == 0 || slices.Contains(h.AllowedDiscoveryPeers, "") {
		probs = append(probs, "allowed_discovery_peers: an explicit non-empty allowlist is required")
	}
	if len(h.Fixtures) == 0 {
		probs = append(probs, "fixtures: at least one trusted fixture template is required")
	}
	for _, name := range slices.Sorted(maps.Keys(h.Fixtures)) {
		f := h.Fixtures[name]
		f.Name = name
		if err := f.Validate(); err != nil {
			probs = append(probs, fmt.Sprintf("fixtures.%s: %v", name, err))
		}
		if f.Profile == domain.FixtureProfileKataInference {
			if _, ok := c.Isolated.InferenceEndpoints[f.InferenceEndpoint]; !ok {
				probs = append(probs, fmt.Sprintf("fixtures.%s.inference_endpoint: %q is not in isolated.inference_endpoints", name, f.InferenceEndpoint))
			}
		}
		h.Fixtures[name] = f
	}
	if a, b := domain.AmbiguousFixtures(h.Fixtures); a != "" {
		probs = append(probs, fmt.Sprintf("fixtures.%s and fixtures.%s: a job cannot tell them apart", a, b))
	}
	if c.Cluster != nil && c.Cluster.Role == "auto" {
		probs = append(probs, "cluster.role auto: the harness runs under a static head only (no Raft-elected isolated coordination)")
	}
	if len(probs) > 0 {
		return fmt.Errorf("config: isolated.trusted_fixture_harness: %s", strings.Join(probs, "; "))
	}
	return nil
}

// loadInferenceEndpoints names every ceiling after its map key and refuses an invalid one.
func (c *Config) loadInferenceEndpoints() error {
	eps := c.Isolated.InferenceEndpoints
	for _, name := range slices.Sorted(maps.Keys(eps)) {
		e := eps[name]
		e.Name = name
		if err := e.Validate(); err != nil {
			return fmt.Errorf("config: isolated.inference_endpoints.%s: %w", name, err)
		}
		eps[name] = e
	}
	return nil
}

// AuthOIDCConfig configures OpenID Connect JWT verification for API callers.
type AuthOIDCConfig struct {
	Enabled      bool   `koanf:"enabled"`
	IssuerURL    string `koanf:"issuer_url"`
	Audience     string `koanf:"audience"`
	GroupsClaim  string `koanf:"groups_claim"`
	SubjectClaim string `koanf:"subject_claim"`
}

// AuthMTLSConfig configures TLS 1.3 mutual authentication for peers and clients.
type AuthMTLSConfig struct {
	Enabled           bool     `koanf:"enabled"`
	CAFile            string   `koanf:"ca_file"`
	CertFile          string   `koanf:"cert_file"`
	KeyFile           string   `koanf:"key_file"`
	RequireClientCert bool     `koanf:"require_client_cert"`
	AllowedPeers      []string `koanf:"allowed_peers"`
	// SANSuffix marks agent/service client certificates (DNS SAN or CN
	// "<principal>.<san_suffix>"): their principal is the name without the suffix
	// and they do not join cluster:peers. Empty: every client certificate is a peer.
	SANSuffix string `koanf:"san_suffix"`
}

// AuthConfig configures API and cluster peer authentication and HuJSON ACL policy.
type AuthConfig struct {
	OIDC              *AuthOIDCConfig `koanf:"oidc"`
	MTLS              *AuthMTLSConfig `koanf:"mtls"`
	PolicyFile        string          `koanf:"policy_file"`
	PolicyURL         string          `koanf:"policy_url"`
	PolicyPollSeconds int             `koanf:"policy_poll_seconds"`
	PolicyCacheFile   string          `koanf:"policy_cache_file"`
	PeerToken         string          `koanf:"peer_token"`
	PeerTokenFile     string          `koanf:"peer_token_file"`
	AllowLoopback     *bool           `koanf:"allow_loopback"`
	RequireAuth       bool            `koanf:"require_auth"`
	ExemptPaths       []string        `koanf:"exempt_paths"`
	// BootstrapAdmins are protected super-admins (subjects, emails or "group:<token group>")
	// that no runtime policy can lock out; they seed and repair the database-backed policy.
	BootstrapAdmins []string `koanf:"bootstrap_admins"`
}

// ConsensusPeerConfig defines one Raft peer in cluster.consensus.peers.
type ConsensusPeerConfig struct {
	ID                string   `koanf:"id" json:"id"`
	Role              string   `koanf:"role" json:"role,omitempty"` // voter, witness, non_voter
	Address           string   `koanf:"address" json:"address"`
	FallbackAddresses []string `koanf:"fallback_addresses" json:"fallback_addresses,omitempty"`
	// RaftID pins the peer's Raft ID (0: derived as before, or taken from the directory). Pin it
	// when the directory or a join descriptor already gave the node one, so they never disagree.
	RaftID uint64 `koanf:"raft_id" json:"raft_id,omitempty"`
}

// LinkFailoverConfig configures automatic primary-link carrier detection, fast failover onto
// fallback VPN/Wi-Fi peer URLs, and undock workload evacuation for transient nodes.
type LinkFailoverConfig struct {
	Enabled          bool   `koanf:"enabled" json:"enabled,omitempty"`
	PrimaryInterface string `koanf:"primary_interface" json:"primary_interface,omitempty"`
	PollMS           int    `koanf:"poll_ms" json:"poll_ms,omitempty"`
	ProbeTimeoutMS   int    `koanf:"probe_timeout_ms" json:"probe_timeout_ms,omitempty"`
	EvacuateOnUndock *bool  `koanf:"evacuate_on_undock" json:"evacuate_on_undock,omitempty"`
	UncordonOnRedock *bool  `koanf:"uncordon_on_redock" json:"uncordon_on_redock,omitempty"`
}

// VIPConfig defines the floating cluster virtual IP announced by the elected Raft leader.
type VIPConfig struct {
	Enabled   bool   `koanf:"enabled" json:"enabled,omitempty"`
	CIDR      string `koanf:"cidr" json:"cidr,omitempty"`
	Interface string `koanf:"interface" json:"interface,omitempty"`
}

// ConsensusConfig enables embedded etcd/raft consensus and optional VIP failover.
type ConsensusConfig struct {
	Enabled  bool                  `koanf:"enabled" json:"enabled,omitempty"`
	NodeID   string                `koanf:"node_id" json:"node_id,omitempty"`
	Role     string                `koanf:"role" json:"role,omitempty"` // voter, witness, non_voter
	StateDir string                `koanf:"state_dir" json:"state_dir,omitempty"`
	TickMS   int                   `koanf:"tick_ms" json:"tick_ms,omitempty"`
	Peers    []ConsensusPeerConfig `koanf:"peers" json:"peers,omitempty"`
	VIP      *VIPConfig            `koanf:"vip" json:"vip,omitempty"`
	// Join makes a node with no Raft state yet join an existing cluster instead of bootstrapping
	// one from peers: it learns membership and the directory from the leader. The node must
	// already be a member there, and its entry in peers must carry its raft_id.
	Join bool `koanf:"join" json:"join,omitempty"`
}

// TaintConfig defines a Kubernetes-style node taint configured statically on startup.
type TaintConfig struct {
	Key    string `koanf:"key" json:"key"`
	Value  string `koanf:"value" json:"value,omitempty"`
	Effect string `koanf:"effect" json:"effect"` // NoSchedule, PreferNoSchedule, NoExecute
}

// InteractiveConfig configures workstation resource reservations and memory lending to preemptible jobs.
type InteractiveConfig struct {
	Enabled          bool   `koanf:"enabled"`
	TotalMemoryGiB   int    `koanf:"total_memory_gib"`
	TotalCores       int    `koanf:"total_cores"`
	DesktopMemoryGiB int    `koanf:"desktop_memory_gib"`
	DesktopCores     int    `koanf:"desktop_cores"`
	LendMemoryGiB    int    `koanf:"lend_memory_gib"`
	CgroupRoot       string `koanf:"cgroup_root"`
	DesktopCgroup    string `koanf:"desktop_cgroup"`
	SlicePath        string `koanf:"slice_path"`
}

// CachesConfig configures shared build/source caches and OCI artifact storage.
type CachesConfig struct {
	GoCacheDir        string `koanf:"gocache_dir"`
	SharedCheckoutDir string `koanf:"shared_checkout_dir"`
	RegistryURL       string `koanf:"registry_url"`
	RegistryUsername  string `koanf:"registry_username"`
	RegistryPassword  string `koanf:"registry_password"`
	RegistryPlainHTTP bool   `koanf:"registry_plain_http"`
}

// RegistryAuthConfig configures authenticated, CA-trusted OCI registry access.
// Credentials and the client certificate go only to TrustedOrigins and the
// hosts named in AuthFile (exact scheme, host and port); signed blob
// redirects to other origins are followed without them.
type RegistryAuthConfig struct {
	CAFile         string   `koanf:"ca_file"`
	AuthFile       string   `koanf:"auth_file"`
	CertFile       string   `koanf:"cert_file"`
	KeyFile        string   `koanf:"key_file"`
	TrustedOrigins []string `koanf:"trusted_origins"`
	HostsDir       string   `koanf:"hosts_dir"`
}

// RDMAConfig configures hardware RDMA probing and bandwidth monitoring.
type RDMAConfig struct {
	Enabled       bool   `koanf:"enabled"`
	DriverDebugfs string `koanf:"driver_debugfs_dir"`
	BWDurationS   int    `koanf:"bw_duration_s"`
	// LinkHealthIntervalS: how often (seconds) this node probes its RDMA ports, publishes them
	// through gossip and exchanges gossip with its peers (0: 15 s).
	LinkHealthIntervalS int `koanf:"link_health_interval_s"`
}

// NFSMountConfig defines a shared NFSv4 mount (auto RDMA/TCP fallback, explicit rdma, or tcp).
type NFSMountConfig struct {
	Name         string   `koanf:"name"`
	Server       string   `koanf:"server"`
	ExportPath   string   `koanf:"export_path"`
	MountPoint   string   `koanf:"mount_point"`
	Transport    string   `koanf:"transport"`
	Port         int      `koanf:"port"`
	ReadOnly     bool     `koanf:"read_only"`
	RDMAIBDev    string   `koanf:"rdma_ibdev"`
	ExtraOptions []string `koanf:"extra_options"`
}

// StorageConfig configures live btrfs send/receive replication and shared NFSv4 mounts.
type StorageConfig struct {
	BtrfsHelper             string           `koanf:"btrfs_helper"`
	ReplicationReceiveRoots []string         `koanf:"replication_receive_roots"`
	ReplicationStatePath    string           `koanf:"replication_state_path"`
	NFSMounts               []NFSMountConfig `koanf:"nfs_mounts"`
}

// ClusterConfig is the cluster block. Role is head or member. A head places the jobs of its
// cluster queue on Members (names of peers.list; it may name itself through its own entry);
// it looks at them every PollS seconds (default 5). PlaceBuilds: every build job submitted to
// the head goes to the cluster queue, not only those with place. AgedMin: a job that has waited
// that long (default 10, 0 never) is placed on a member where its claim fits even when jobs
// wait in the member's lane, and waits there in the member's order. Any machine with the
// block takes placements from the addresses of peers.accept_workers_from.
type ClusterConfig struct {
	Role        string   `koanf:"role" json:"role,omitempty"`
	Members     []string `koanf:"members" json:"members,omitempty"`
	PollS       int      `koanf:"poll_s" json:"poll_s,omitempty"`
	PlaceBuilds bool     `koanf:"place_builds" json:"place_builds,omitempty"`
	AgedMin     *int     `koanf:"aged_min" json:"aged_min,omitempty"`
	// DrainMaxMin: how long a cluster job waits for the members' running jobs to end before it
	// fails with drain_timeout (default 120). PreemptBuilds: a cluster job's drain pauses the
	// members' running builds of preemptible profiles instead of waiting for them (default off).
	DrainMaxMin   int  `koanf:"drain_max_min" json:"drain_max_min,omitempty"`
	PreemptBuilds bool `koanf:"preempt_builds" json:"preempt_builds,omitempty"`
	// Links: the head's link graph (README, "Cluster links"): which machines (the head's
	// machine.name and members) are linked point to point, by which links.
	Links []ClusterPairConfig `koanf:"links" json:"links,omitempty"`
	// Consensus configures embedded etcd/raft coordination and floating VIP failover.
	Consensus *ConsensusConfig `koanf:"consensus" json:"consensus,omitempty"`
	// Taints defines initial node taints evaluated by the cluster scheduler.
	Taints []TaintConfig `koanf:"taints" json:"taints,omitempty"`
	// Ephemeral marks transient nodes (non-voters, never VIP/sole state holder, automatic taint).
	Ephemeral bool `koanf:"ephemeral" json:"ephemeral,omitempty"`
	// EvictContainers enables evicting untolerated/overflow containers during cluster hold drains.
	EvictContainers bool `koanf:"evict_containers" json:"evict_containers,omitempty"`
	// LinkFailover configures primary-link carrier monitoring and fast fallback onto peer VPN URLs.
	LinkFailover *LinkFailoverConfig `koanf:"link_failover" json:"link_failover,omitempty"`
}

// ClusterPairConfig is one entry of cluster.links: two machines and the links between them.
type ClusterPairConfig struct {
	Machines []string            `koanf:"machines" json:"machines"`
	Links    []ClusterLinkConfig `koanf:"links" json:"links"`
}

// ClusterLinkConfig is one link of a pair: each end's address on it (in the order of the pair's
// machines), its rails (default 1), and what was measured on it.
type ClusterLinkConfig struct {
	Name          string   `koanf:"name" json:"name,omitempty"`
	Addresses     []string `koanf:"addresses" json:"addresses"`
	Subnet        string   `koanf:"subnet" json:"subnet,omitempty"`
	MACs          []string `koanf:"macs" json:"macs,omitempty"`
	RDMAPCIAddrs  []string `koanf:"rdma_pci_addrs" json:"rdma_pci_addrs,omitempty"`
	RDMANodeGUIDs []string `koanf:"rdma_node_guids" json:"rdma_node_guids,omitempty"`
	Health        string   `koanf:"health" json:"health,omitempty"`
	Rails         int      `koanf:"rails" json:"rails,omitempty"`
	RDMAGbps      *float64 `koanf:"rdma_gbps" json:"rdma_gbps,omitempty"`
	IPGbps        *float64 `koanf:"ip_gbps" json:"ip_gbps,omitempty"`
	// MeasuredAt: a date or a time (YAML may read a bare date as a time).
	MeasuredAt any `koanf:"measured_at" json:"measured_at,omitempty"`
}

// measuredAt is a link's measured_at as text, "" when unset; ok is false when it is neither a
// date (2026-12-06) nor a time (RFC 3339).
func (l ClusterLinkConfig) measuredAt() (string, bool) {
	switch v := l.MeasuredAt.(type) {
	case nil:
		return "", true
	case time.Time:
		if h, m, s := v.Clock(); h == 0 && m == 0 && s == 0 && v.Nanosecond() == 0 {
			return v.Format(time.DateOnly), true
		}
		return v.Format(time.RFC3339), true
	case string:
		if _, err := time.Parse(time.DateOnly, v); err == nil {
			return v, true
		}
		if _, err := time.Parse(time.RFC3339, v); err == nil {
			return v, true
		}
	}
	return "", false
}

// ClusterSettings is the cluster block with its defaults, nil when it is absent.
func (c *Config) ClusterSettings() *domain.ClusterSettings {
	cl := c.Cluster
	if cl == nil {
		return nil
	}
	role := cl.Role
	if role == "" && cl.Consensus != nil && cl.Consensus.Enabled {
		role = domain.ClusterAuto
	}
	members := append([]string(nil), cl.Members...)
	if len(members) == 0 && (role == domain.ClusterAuto || role == domain.ClusterHead) {
		for _, p := range c.Peers.List {
			if p.Role != "witness" {
				members = append(members, p.Name)
			}
		}
	}
	out := &domain.ClusterSettings{Role: role, Members: members, Poll: time.Duration(cl.PollS) * time.Second, PlaceBuilds: cl.PlaceBuilds}
	if out.Poll == 0 {
		out.Poll = 5 * time.Second
	}
	out.DrainMax = 120 * time.Minute
	if cl.DrainMaxMin > 0 {
		out.DrainMax = time.Duration(cl.DrainMaxMin) * time.Minute
	}
	out.PreemptBuilds = cl.PreemptBuilds
	out.EvictContainers = cl.EvictContainers
	out.Self = c.Machine.Name
	for _, pc := range cl.Links {
		if len(pc.Machines) != 2 {
			continue // refused by config check
		}
		pair := domain.ClusterPair{Machines: [2]string{pc.Machines[0], pc.Machines[1]}, Links: []domain.ClusterLink{}}
		for _, lc := range pc.Links {
			at, _ := lc.measuredAt()
			l := domain.ClusterLink{
				Name:       lc.Name,
				Subnet:     lc.Subnet,
				Health:     lc.Health,
				Rails:      lc.Rails,
				RDMAGbps:   lc.RDMAGbps,
				IPGbps:     lc.IPGbps,
				MeasuredAt: at,
			}
			if l.Rails == 0 {
				l.Rails = 1
			}
			copy(l.Addresses[:], lc.Addresses)
			copy(l.MACs[:], lc.MACs)
			copy(l.RDMAPCIAddrs[:], lc.RDMAPCIAddrs)
			copy(l.RDMANodeGUIDs[:], lc.RDMANodeGUIDs)
			pair.Links = append(pair.Links, l)
		}
		out.Links = append(out.Links, pair)
	}
	out.AgedAfter = 10 * time.Minute
	if cl.AgedMin != nil {
		out.AgedAfter = time.Duration(*cl.AgedMin) * time.Minute
	}
	return out
}

// EffectiveConsensusPeers returns explicit cluster.consensus.peers when configured, or derives
// Raft peer entries from the unified peers.list registry (plus self when omitted).
func (c *Config) EffectiveConsensusPeers() []ConsensusPeerConfig {
	if c == nil || c.Cluster == nil || c.Cluster.Consensus == nil {
		return nil
	}
	cc := c.Cluster.Consensus
	if len(cc.Peers) > 0 {
		out := make([]ConsensusPeerConfig, len(cc.Peers))
		copy(out, cc.Peers)
		return out
	}
	selfID := strings.TrimSpace(cc.NodeID)
	if selfID == "" {
		selfID = strings.TrimSpace(c.Machine.Name)
	}
	selfRole := strings.TrimSpace(cc.Role)
	if selfRole == "" {
		if c.Cluster.Ephemeral {
			selfRole = "non_voter"
		} else {
			selfRole = "voter"
		}
	}
	out := make([]ConsensusPeerConfig, 0, len(c.Peers.List)+1)
	seenSelf := false
	for _, p := range c.Peers.List {
		role := strings.TrimSpace(p.Role)
		if role == "" {
			role = "voter"
		}
		if p.Name == selfID {
			seenSelf = true
		}
		out = append(out, ConsensusPeerConfig{
			ID:                p.Name,
			Address:           strings.TrimRight(p.URL, "/"),
			FallbackAddresses: append([]string(nil), p.FallbackURLs...),
			Role:              role,
		})
	}
	if !seenSelf && selfID != "" {
		out = append(out, ConsensusPeerConfig{ID: selfID, Role: selfRole})
	}
	return out
}

// validateConsensusRaftIDs rejects two peers pinned to the same non-zero raft_id.
func validateConsensusRaftIDs(peers []ConsensusPeerConfig) error {
	seen := make(map[uint64]string, len(peers))
	for i, p := range peers {
		if p.RaftID == 0 {
			continue
		}
		if prev, dup := seen[p.RaftID]; dup && prev != p.ID {
			return fmt.Errorf("config: cluster.consensus.peers[%d].raft_id %d is also used by peer %q", i, p.RaftID, prev)
		}
		seen[p.RaftID] = p.ID
	}
	return nil
}

func (c *Config) validateCluster() error {
	cl := c.Cluster
	if cl == nil {
		return nil
	}
	peers := map[string]bool{}
	nonWitnessPeers := 0
	for _, p := range c.Peers.List {
		peers[p.Name] = true
		if p.Role != "witness" {
			nonWitnessPeers++
		}
	}
	consensusOn := cl.Consensus != nil && cl.Consensus.Enabled
	effRole := cl.Role
	if effRole == "" && consensusOn {
		effRole = domain.ClusterAuto
	}
	canHead := effRole == domain.ClusterHead || effRole == domain.ClusterAuto
	switch {
	case cl.Role == "" && !consensusOn && len(cl.Taints) == 0 && !cl.Ephemeral:
		return errors.New("config: cluster.role: head, member or auto")
	case cl.Role != "" && cl.Role != domain.ClusterHead && cl.Role != domain.ClusterMember && cl.Role != domain.ClusterAuto:
		return errors.New("config: cluster.role: head, member or auto")
	case cl.PollS < 0 || cl.PollS > 300:
		return errors.New("config: cluster.poll_s: seconds from 1 to 300 (default 5)")
	case cl.AgedMin != nil && (*cl.AgedMin < 0 || *cl.AgedMin > 1440):
		return errors.New("config: cluster.aged_min: minutes from 0 (never) to 1440 (default 10)")
	case cl.DrainMaxMin < 0 || cl.DrainMaxMin > 10080:
		return errors.New("config: cluster.drain_max_min: minutes from 1 to 10080 (default 120)")
	case !canHead && (cl.DrainMaxMin != 0 || cl.PreemptBuilds):
		return errors.New("config: cluster.drain_max_min and preempt_builds: only a head runs cluster jobs")
	case !canHead && cl.AgedMin != nil:
		return errors.New("config: cluster.aged_min: only a head places jobs")
	case effRole == domain.ClusterHead && !consensusOn && len(cl.Members) == 0:
		return errors.New("config: cluster.members: a head names at least one member (a name of peers.list; its own entry to place on itself)")
	case !canHead && len(cl.Members) > 0:
		return errors.New("config: cluster.members: only a head names members")
	case !canHead && cl.PlaceBuilds:
		return errors.New("config: cluster.place_builds: only a head places jobs")
	case effRole == domain.ClusterMember && len(c.Peers.AcceptWorkersFrom) == 0:
		return errors.New("config: cluster: a member takes placements only from the addresses of peers.accept_workers_from, and it is empty")
	case canHead && consensusOn && len(cl.Members) == 0 && nonWitnessPeers == 0 && len(cl.Consensus.Peers) == 0:
		// Allowed during single-node bootstrap; no placement members yet.
	}
	for i, tc := range cl.Taints {
		if strings.TrimSpace(tc.Key) == "" {
			return fmt.Errorf("config: cluster.taints[%d].key is required", i)
		}
		switch domain.TaintEffect(tc.Effect) {
		case domain.EffectNoSchedule, domain.EffectPreferNoSchedule, domain.EffectNoExecute:
		default:
			return fmt.Errorf("config: cluster.taints[%d].effect must be NoSchedule, PreferNoSchedule or NoExecute", i)
		}
	}
	if cl.Consensus != nil && cl.Consensus.Enabled {
		if strings.TrimSpace(cl.Consensus.NodeID) == "" && strings.TrimSpace(c.Machine.Name) == "" {
			return errors.New("config: cluster.consensus.node_id (or machine.name) is required when consensus is enabled")
		}
		switch cl.Consensus.Role {
		case "", "voter", "witness", "non_voter":
		default:
			return errors.New("config: cluster.consensus.role must be voter, witness or non_voter")
		}
		if cl.Ephemeral && (cl.Consensus.Role == "" || cl.Consensus.Role == "voter") {
			return errors.New("config: ephemeral node cannot have voter consensus role; use non_voter")
		}
		if cl.Consensus.TickMS < 0 || cl.Consensus.TickMS > 10000 {
			return errors.New("config: cluster.consensus.tick_ms must be between 1 and 10000")
		}
		for i, p := range cl.Consensus.Peers {
			if strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.Address) == "" {
				return fmt.Errorf("config: cluster.consensus.peers[%d] requires id and address", i)
			}
			for j, fb := range p.FallbackAddresses {
				if strings.TrimSpace(fb) == "" {
					return fmt.Errorf("config: cluster.consensus.peers[%d].fallback_addresses[%d] cannot be empty", i, j)
				}
			}
			switch p.Role {
			case "", "voter", "witness", "non_voter":
			default:
				return fmt.Errorf("config: cluster.consensus.peers[%d].role must be voter, witness or non_voter", i)
			}
		}
		if err := validateConsensusRaftIDs(cl.Consensus.Peers); err != nil {
			return err
		}
		if cl.Consensus.Join {
			self := strings.TrimSpace(cl.Consensus.NodeID)
			if self == "" {
				self = strings.TrimSpace(c.Machine.Name)
			}
			hasID := false
			for _, p := range cl.Consensus.Peers {
				if strings.TrimSpace(p.ID) == self && p.RaftID != 0 {
					hasID = true
				}
			}
			if !hasID {
				return errors.New("config: cluster.consensus.join needs this node's raft_id in cluster.consensus.peers")
			}
		}
		if cl.Consensus.VIP != nil && cl.Consensus.VIP.Enabled {
			if cl.Ephemeral || cl.Consensus.Role == "witness" || cl.Consensus.Role == "non_voter" {
				return errors.New("config: cluster.consensus.vip cannot be enabled on ephemeral, witness, or non_voter nodes")
			}
			if _, _, err := net.ParseCIDR(cl.Consensus.VIP.CIDR); err != nil {
				if net.ParseIP(strings.TrimSpace(cl.Consensus.VIP.CIDR)) == nil {
					return errors.New("config: cluster.consensus.vip.cidr must be a valid IP or CIDR")
				}
			}
			if strings.TrimSpace(cl.Consensus.VIP.Interface) == "" {
				return errors.New("config: cluster.consensus.vip.interface is required when vip is enabled")
			}
		}
	}
	if cl.LinkFailover != nil && cl.LinkFailover.Enabled {
		if cl.LinkFailover.PollMS != 0 && (cl.LinkFailover.PollMS < 100 || cl.LinkFailover.PollMS > 30000) {
			return errors.New("config: cluster.link_failover.poll_ms must be between 100 and 30000")
		}
		if cl.LinkFailover.ProbeTimeoutMS != 0 && (cl.LinkFailover.ProbeTimeoutMS < 100 || cl.LinkFailover.ProbeTimeoutMS > 15000) {
			return errors.New("config: cluster.link_failover.probe_timeout_ms must be between 100 and 15000")
		}
	}
	seen := map[string]bool{}
	for _, m := range cl.Members {
		if !peers[m] {
			return errors.New("config: cluster.members: " + strconv.Quote(m) + " is not a name of peers.list")
		}
		if seen[m] {
			return errors.New("config: cluster.members: " + strconv.Quote(m) + " is listed twice")
		}
		seen[m] = true
	}
	return c.validateClusterLinks()
}

var linkNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$`)

// validateClusterLinks checks cluster.links: on a head only, between two machines of the cluster
// (its own machine.name and its members), each pair once, every link with an address for each
// end (a host or an address, no port), rails from 1 to 16 and numbers that are not negative.
func (c *Config) validateClusterLinks() error {
	cl := c.Cluster
	if len(cl.Links) == 0 {
		return nil
	}
	effRole := cl.Role
	if effRole == "" && cl.Consensus != nil && cl.Consensus.Enabled {
		effRole = domain.ClusterAuto
	}
	if effRole != domain.ClusterHead && effRole != domain.ClusterAuto {
		return errors.New("config: cluster.links: only a head places cluster jobs by their links")
	}
	known := map[string]bool{c.Machine.Name: true}
	members := cl.Members
	if len(members) == 0 {
		for _, p := range c.Peers.List {
			if p.Role != "witness" {
				members = append(members, p.Name)
			}
		}
	}
	for _, m := range members {
		known[m] = true
	}
	pairs := map[[2]string]bool{}
	for i, p := range cl.Links {
		at := fmt.Sprintf("config: cluster.links[%d]", i)
		if len(p.Machines) != 2 {
			return errors.New(at + ".machines: two names, the head's machine.name or a member's")
		}
		a, b := p.Machines[0], p.Machines[1]
		for _, m := range p.Machines {
			if !known[m] {
				return fmt.Errorf("%s.machines: %q is neither this head (machine.name %q) nor a member of cluster.members", at, m, c.Machine.Name)
			}
		}
		if a == b {
			return fmt.Errorf("%s.machines: a link joins two different machines; %q is named twice", at, a)
		}
		key := [2]string{min(a, b), max(a, b)}
		if pairs[key] {
			return fmt.Errorf("%s: %s and %s are listed twice (put every link of a pair in one entry)", at, a, b)
		}
		pairs[key] = true
		if len(p.Links) == 0 {
			return errors.New(at + ".links: at least one link")
		}
		names := map[string]bool{}
		for j, l := range p.Links {
			lat := fmt.Sprintf("%s.links[%d]", at, j)
			switch {
			case len(l.Addresses) != 2:
				return errors.New(lat + ".addresses: two, the address of each machine on the link in the order of machines")
			case !linkHostRE.MatchString(l.Addresses[0]) || !linkHostRE.MatchString(l.Addresses[1]):
				return errors.New(lat + ".addresses: a host or an address each, without a port")
			case l.Rails < 0 || l.Rails > 16:
				return errors.New(lat + ".rails: from 1 to 16 (default 1)")
			case l.RDMAGbps != nil && !(*l.RDMAGbps >= 0) || l.IPGbps != nil && !(*l.IPGbps >= 0):
				return errors.New(lat + ": rdma_gbps and ip_gbps are Gb/s, 0 or more")
			case l.Name != "" && !linkNameRE.MatchString(l.Name):
				return errors.New(lat + ".name: letters, digits, '.', '_' and '-', up to 40")
			case l.Name != "" && names[l.Name]:
				return fmt.Errorf("%s.name: %q is used twice for %s and %s", lat, l.Name, a, b)
			}
			names[l.Name] = l.Name != ""
			if _, ok := l.measuredAt(); !ok {
				return errors.New(lat + ".measured_at: a date (2026-12-06) or a time (2026-12-06T12:55:00Z)")
			}
			if l.Subnet != "" {
				if _, _, err := net.ParseCIDR(l.Subnet); err != nil {
					return fmt.Errorf("%s.subnet: %w", lat, err)
				}
			}
			for field, pairVals := range map[string][]string{
				"macs":            l.MACs,
				"rdma_pci_addrs":  l.RDMAPCIAddrs,
				"rdma_node_guids": l.RDMANodeGUIDs,
			} {
				if len(pairVals) > 0 && (len(pairVals) != 2 || strings.TrimSpace(pairVals[0]) == "" || strings.TrimSpace(pairVals[1]) == "") {
					return fmt.Errorf("%s.%s: must have 2 non-empty entries (one per machine)", lat, field)
				}
			}
			switch l.Health {
			case "", "healthy", "degraded", "down":
			default:
				return fmt.Errorf("%s.health: must be healthy, degraded, or down", lat)
			}
		}
	}
	return nil
}

// BuildsConfig is the builds block.
type BuildsConfig struct {
	WorkspaceRoot   string   `koanf:"workspace_root" json:"workspace_root,omitempty"`
	Slots           int      `koanf:"slots" json:"slots,omitempty"`
	KeepWorkspaces  *bool    `koanf:"keep_workspaces" json:"keep_workspaces,omitempty"`
	RetentionDays   int      `koanf:"retention_days" json:"retention_days,omitempty"`
	MaxArtifactsGiB float64  `koanf:"max_artifacts_gib" json:"max_artifacts_gib,omitempty"`
	ServeArtifacts  bool     `koanf:"serve_artifacts" json:"serve_artifacts,omitempty"`
	QuietLanes      []string `koanf:"quiet_lanes" json:"quiet_lanes,omitempty"`
	// CombineBundleURL: the Combine API root (".../api/v1") build jobs with a web-bundle
	// output sink upload to, with CombineBundleTLS's client certificate when set, else the
	// daemon's mTLS client identity. Empty: none.
	CombineBundleURL string `koanf:"combine_bundle_url" json:"combine_bundle_url,omitempty"`
	// CombineBundleTLS: the uploader's own client certificate. Absent: auth.mtls's.
	CombineBundleTLS *CombineBundleTLSConfig        `koanf:"combine_bundle_tls" json:"combine_bundle_tls,omitempty"`
	Profiles         map[string]*BuildProfileConfig `koanf:"profiles" json:"profiles,omitempty"`
	// Bootstrap-only (never stored in or read from /v1/config): the host folders build:profile
	// holders may mount (AllowedVolumes), and the isolation and runtime a build:profile write
	// may not go below (DefaultIsolation: none or sandbox; DefaultRuntime: "", containerd, kata).
	AllowedVolumes   []AllowedVolumeConfig `koanf:"allowed_volumes" json:"-"`
	DefaultIsolation string                `koanf:"default_isolation" json:"-"`
	DefaultRuntime   string                `koanf:"default_runtime" json:"-"`
	// ArtifactLinks (bootstrap-only): the signed-link delivery backend of delegated artifact
	// links. Absent: POST /v1/delegated/jobs/{id}/artifact answers 503.
	ArtifactLinks *ArtifactLinksConfig `koanf:"artifact_links" json:"-"`
}

// ArtifactLinksConfig is builds.artifact_links: Origin is this node's viewer-reachable base URL
// (scheme://host[:port][/prefix]) whose GET /v1/artifact-links/{token} reaches this daemon (or
// a proxy in front of it that passes only that route); links are built from it and never from
// a request's Host or forwarded headers. KeyFile holds the signing key (at least 32 bytes),
// the same on every node that serves a job's artifacts. TTLSeconds is a link's lifetime (60 to
// 3600, default 300).
type ArtifactLinksConfig struct {
	Origin     string `koanf:"origin" json:"-"`
	KeyFile    string `koanf:"key_file" json:"-"`
	TTLSeconds int    `koanf:"ttl_seconds" json:"-"`
}

// TTL is the links' lifetime.
func (a *ArtifactLinksConfig) TTL() time.Duration {
	if a == nil || a.TTLSeconds == 0 {
		return 5 * time.Minute
	}
	return time.Duration(a.TTLSeconds) * time.Second
}

// NormalizedOrigin is Origin without a trailing slash.
func (a *ArtifactLinksConfig) NormalizedOrigin() string {
	return strings.TrimRight(strings.TrimSpace(a.Origin), "/")
}

// LoadKey reads the signing key from KeyFile (one trailing newline is not part of it).
func (a *ArtifactLinksConfig) LoadKey() ([]byte, error) {
	b, err := os.ReadFile(Expand(a.KeyFile))
	if err != nil {
		return nil, fmt.Errorf("config: builds.artifact_links.key_file: %w", err)
	}
	b = []byte(strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"))
	if len(b) < 32 {
		return nil, errors.New("config: builds.artifact_links.key_file: the key must be at least 32 bytes")
	}
	return b, nil
}

func (a *ArtifactLinksConfig) validate() error {
	if a == nil {
		return nil
	}
	u, err := url.Parse(a.NormalizedOrigin())
	switch {
	case err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "":
		return errors.New("config: builds.artifact_links.origin: an absolute http(s) URL with a host and no query, user or fragment")
	case strings.TrimSpace(a.KeyFile) == "":
		return errors.New("config: builds.artifact_links.key_file: required (a file with a key of at least 32 bytes)")
	case a.TTLSeconds != 0 && (a.TTLSeconds < 60 || a.TTLSeconds > 3600):
		return errors.New("config: builds.artifact_links.ttl_seconds: 60 to 3600 (default 300)")
	}
	return nil
}

// CombineBundleTLSConfig is builds.combine_bundle_tls: the client certificate the web-bundle
// uploader presents to Combine, apart from the daemon's own server identity. CAFile verifies
// Combine's server certificate; empty: auth.mtls.ca_file when mTLS is on, else the system roots.
type CombineBundleTLSConfig struct {
	CertFile string `koanf:"cert_file" json:"cert_file,omitempty"`
	KeyFile  string `koanf:"key_file" json:"key_file,omitempty"`
	CAFile   string `koanf:"ca_file" json:"ca_file,omitempty"`
}

// CombineBundleTLSFiles returns builds.combine_bundle_tls's certificate, key and CA files
// (expanded; CA defaulted to auth.mtls.ca_file when mTLS is on, else ""), and ok false when
// the block is absent.
func (c *Config) CombineBundleTLSFiles() (certFile, keyFile, caFile string, ok bool) {
	if c == nil || c.Builds == nil || c.Builds.CombineBundleTLS == nil {
		return "", "", "", false
	}
	t := c.Builds.CombineBundleTLS
	caFile = strings.TrimSpace(t.CAFile)
	if caFile == "" && c.Auth != nil && c.Auth.MTLS != nil && c.Auth.MTLS.Enabled {
		caFile = strings.TrimSpace(c.Auth.MTLS.CAFile)
	}
	if caFile != "" {
		caFile = Expand(caFile)
	}
	return Expand(strings.TrimSpace(t.CertFile)), Expand(strings.TrimSpace(t.KeyFile)), caFile, true
}

func (c *Config) validateCombineBundleTLS() error {
	if c.Builds == nil || c.Builds.CombineBundleTLS == nil {
		return nil
	}
	t := c.Builds.CombineBundleTLS
	hasCert, hasKey := strings.TrimSpace(t.CertFile) != "", strings.TrimSpace(t.KeyFile) != ""
	switch {
	case !hasCert && !hasKey:
		return errors.New("config: builds.combine_bundle_tls: cert_file and key_file are required")
	case !hasCert:
		return errors.New("config: builds.combine_bundle_tls.cert_file: required with key_file")
	case !hasKey:
		return errors.New("config: builds.combine_bundle_tls.key_file: required with cert_file")
	}
	certFile, keyFile, caFile, _ := c.CombineBundleTLSFiles()
	if _, err := os.Stat(certFile); err != nil {
		return fmt.Errorf("config: builds.combine_bundle_tls.cert_file: %w", err)
	}
	if _, err := os.Stat(keyFile); err != nil {
		return fmt.Errorf("config: builds.combine_bundle_tls.key_file: %w", err)
	}
	if _, err := auth.NewClientCertSource(certFile, keyFile); err != nil {
		return fmt.Errorf("config: builds.combine_bundle_tls: cert_file and key_file: %w", err)
	}
	if caFile != "" {
		if _, err := auth.LoadCAPool(caFile); err != nil {
			return fmt.Errorf("config: builds.combine_bundle_tls.ca_file: %w", err)
		}
	}
	return nil
}

// BuildParamConfig is one entry of builds.profiles.<name>.params.
type BuildParamConfig struct {
	Pattern string   `koanf:"pattern" json:"pattern,omitempty"`
	Values  []string `koanf:"values" json:"values,omitempty"`
	Default *string  `koanf:"default" json:"default,omitempty"`
}

// BuildStepConfig is one entry of builds.profiles.<name>.steps.
type BuildStepConfig struct {
	Name string   `koanf:"name" json:"name"`
	Argv []string `koanf:"argv" json:"argv"`
}

// BuildProfileConfig is one entry of builds.profiles.
type BuildProfileConfig struct {
	Repos        map[string]string           `koanf:"repos" json:"repos,omitempty"`
	RepoPatterns []string                    `koanf:"repo_patterns" json:"repo_patterns,omitempty"`
	Refs         []string                    `koanf:"refs" json:"refs,omitempty"`
	Params       map[string]BuildParamConfig `koanf:"params" json:"params,omitempty"`
	Steps        []BuildStepConfig           `koanf:"steps" json:"steps"`
	Image        string                      `koanf:"image" json:"image,omitempty"`
	Runtime      string                      `koanf:"runtime" json:"runtime,omitempty"`
	Volumes      []string                    `koanf:"volumes" json:"volumes,omitempty"`
	Isolation    string                      `koanf:"isolation" json:"isolation,omitempty"`
	Allow        []string                    `koanf:"allow" json:"allow,omitempty"`
	// Devices: host device classes (gpu, npu, rdma) the build's container gets; Capabilities:
	// host capabilities a machine needs to run it (gpu.amd, gpu.nvidia, cuda, a module, ...);
	// Network: "" (default) or "none" (loopback only). All need image.
	Devices            []string          `koanf:"devices" json:"devices,omitempty"`
	Capabilities       []string          `koanf:"capabilities" json:"capabilities,omitempty"`
	Network            string            `koanf:"network" json:"network,omitempty"`
	Env                map[string]string `koanf:"env" json:"env,omitempty"`
	Wrapper            []string          `koanf:"wrapper" json:"wrapper,omitempty"`
	Artifacts          []string          `koanf:"artifacts" json:"artifacts"`
	MaxArtifactMiB     int               `koanf:"max_artifact_mib" json:"max_artifact_mib,omitempty"`
	MaxJobArtifactsMiB int               `koanf:"max_job_artifacts_mib" json:"max_job_artifacts_mib,omitempty"`
	MemoryGiB          int               `koanf:"memory_gib" json:"memory_gib,omitempty"`
	TimeoutMin         int               `koanf:"timeout_min" json:"timeout_min,omitempty"`
	// Retries: how often a cluster head places a build of the profile again after it failed
	// for its machine's sake (default 1; 0 to 5, 0 for none).
	Retries *int `koanf:"retries" json:"retries,omitempty"`
	// Preemptible: a cluster job's drain may pause a running build of the profile (with the
	// head's cluster.preempt_builds) and resume it after the job.
	Preemptible bool   `koanf:"preemptible" json:"preemptible,omitempty"`
	CPUWeight   string `koanf:"cpu_weight" json:"cpu_weight,omitempty"`
	IOWeight    int    `koanf:"io_weight" json:"io_weight,omitempty"`
	// Cloud-only keys (runtime cloud:<pool>): cpus is a provider sizing hint only (default
	// ceil(memory_gib/4)); disk_gib default 20; arch default amd64; secrets: env name to a
	// provider secret reference.
	CPUs    int               `koanf:"cpus" json:"cpus,omitempty"`
	DiskGiB int               `koanf:"disk_gib" json:"disk_gib,omitempty"`
	GPUs    int               `koanf:"gpus" json:"gpus,omitempty"`
	Arch    string            `koanf:"arch" json:"arch,omitempty"`
	Secrets map[string]string `koanf:"secrets" json:"secrets,omitempty"`
}

// MemoryPoolsConfig holds optional pool caps under memory.pools.
type MemoryPoolsConfig struct {
	Models float64 `koanf:"models" json:"models,omitempty"`
	Builds float64 `koanf:"builds" json:"builds,omitempty"`
}

// MemoryConfig is the memory block.
type MemoryConfig struct {
	CapacityGiB float64           `koanf:"capacity_gib" json:"capacity_gib"`
	ReservedGiB float64           `koanf:"reserved_gib" json:"reserved_gib,omitempty"`
	BaselineGiB float64           `koanf:"baseline_gib" json:"baseline_gib,omitempty"`
	Pools       MemoryPoolsConfig `koanf:"pools" json:"pools,omitempty"`
}

// BuildSettings is the builds block with its defaults, nil when builds are off.
func (c *Config) BuildSettings() *domain.BuildSettings {
	b := c.Builds
	if b == nil {
		return nil
	}
	out := &domain.BuildSettings{WorkspaceRoot: Expand(b.WorkspaceRoot), Slots: b.Slots, KeepWorkspaces: b.KeepWorkspaces == nil || *b.KeepWorkspaces,
		RetentionDays: b.RetentionDays, MaxArtifactsGiB: b.MaxArtifactsGiB, ServeArtifacts: b.ServeArtifacts, QuietLanes: b.QuietLanes,
		Profiles: map[string]*domain.BuildProfile{}}
	if out.Slots == 0 {
		out.Slots = 1
	}
	if out.RetentionDays == 0 {
		out.RetentionDays = 7
	}
	if out.MaxArtifactsGiB == 0 {
		out.MaxArtifactsGiB = 50
	}
	for name, pc := range b.Profiles {
		if pc == nil {
			pc = &BuildProfileConfig{}
		}
		p := &domain.BuildProfile{Name: name, Repos: pc.Repos, RepoPatterns: pc.RepoPatterns, Refs: pc.Refs, Image: pc.Image, Runtime: pc.Runtime, Volumes: append([]string(nil), pc.Volumes...), Isolation: strings.ToLower(strings.TrimSpace(pc.Isolation)), Allow: append([]string(nil), pc.Allow...), Env: pc.Env, Wrapper: pc.Wrapper,
			Artifacts: pc.Artifacts, MaxArtifactMiB: pc.MaxArtifactMiB, MaxJobArtifactsMiB: pc.MaxJobArtifactsMiB, MemoryGiB: pc.MemoryGiB,
			TimeoutMin: pc.TimeoutMin, CPUWeight: pc.CPUWeight, IOWeight: pc.IOWeight, Retries: 1,
			CPUs: pc.CPUs, DiskGiB: pc.DiskGiB, GPUs: pc.GPUs, Arch: strings.ToLower(strings.TrimSpace(pc.Arch)), Secrets: pc.Secrets}
		p.Preemptible = pc.Preemptible
		for _, d := range pc.Devices {
			p.Devices = append(p.Devices, rootdomain.DeviceClass(strings.ToLower(strings.TrimSpace(d))))
		}
		p.Capabilities = append([]string(nil), pc.Capabilities...)
		p.Network = strings.ToLower(strings.TrimSpace(pc.Network))
		if pc.Retries != nil {
			p.Retries = *pc.Retries
		}
		if p.MaxArtifactMiB == 0 {
			p.MaxArtifactMiB = 2048
		}
		if p.MaxJobArtifactsMiB == 0 {
			p.MaxJobArtifactsMiB = max(4096, p.MaxArtifactMiB)
		}
		if p.TimeoutMin == 0 {
			p.TimeoutMin = 120
		}
		if p.CPUWeight == "" {
			p.CPUWeight = "idle"
		}
		if p.IOWeight == 0 {
			p.IOWeight = 10
		}
		if len(pc.Params) > 0 {
			p.Params = map[string]domain.BuildParam{}
			for k, v := range pc.Params {
				p.Params[k] = domain.BuildParam{Pattern: v.Pattern, Values: v.Values, Default: v.Default}
			}
		}
		for _, st := range pc.Steps {
			p.Steps = append(p.Steps, domain.BuildStep{Name: st.Name, Argv: st.Argv})
		}
		out.Profiles[name] = p
	}
	return out
}

// MemorySettings is the memory block, nil when it is absent.
func (c *Config) MemorySettings() *domain.MemorySettings {
	m := c.Memory
	if m == nil {
		return nil
	}
	return &domain.MemorySettings{CapacityGiB: m.CapacityGiB, ReservedGiB: m.ReservedGiB, BaselineGiB: m.BaselineGiB, ModelsPool: m.Pools.Models, BuildsPool: m.Pools.Builds}
}

// MemoryWarnings lists what the memory block allows but probably does not mean: a
// baseline_gib larger than pools.models, so that every job on the baseline server claims
// more than the main lane may and runs as without claims. (A job's own engine memory_gib is
// checked when it is submitted: the answer warns.)
func (c *Config) MemoryWarnings() []string {
	m := c.MemorySettings()
	if m == nil || m.BaselineGiB <= 0 {
		return nil
	}
	if why := m.MainClaimUnenforced(m.BaselineGiB); why != "" {
		return []string{"memory.baseline_gib: " + why + ": not enforced for jobs on the baseline server, which run as without claims"}
	}
	return nil
}

func (c *Config) validateBuilds() error {
	if m := c.Memory; m != nil {
		switch {
		case m.CapacityGiB < 1 || m.CapacityGiB > 4096:
			return errors.New("config: memory.capacity_gib: what jobs may claim on this machine, 1 to 4096 GiB (required in a memory block)")
		case m.ReservedGiB < 0 || m.ReservedGiB >= m.CapacityGiB:
			return errors.New("config: memory.reserved_gib: 0 to less than capacity_gib")
		case m.BaselineGiB < 0 || m.BaselineGiB > m.CapacityGiB-m.ReservedGiB:
			return errors.New("config: memory.baseline_gib: 0 to capacity_gib less reserved_gib")
		case m.BaselineGiB > 0 && c.NoModelServer():
			return errors.New("config: memory.baseline_gib: this machine runs no model server (baseline.manage is false and no engine is configured), so nothing claims it: leave it out")
		case m.Pools.Models < 0 || m.Pools.Models > m.CapacityGiB-m.ReservedGiB:
			return errors.New("config: memory.pools.models: 0 (no pool) to capacity_gib less reserved_gib")
		case m.Pools.Builds < 0 || m.Pools.Builds > m.CapacityGiB-m.ReservedGiB:
			return errors.New("config: memory.pools.builds: 0 (no pool) to capacity_gib less reserved_gib")
		}
	}
	b := c.Builds
	if b == nil {
		return nil
	}
	switch {
	case c.Memory == nil:
		return errors.New("config: builds: a memory block (memory.capacity_gib) is needed, so builds are admitted by what they claim")
	case c.IsStateless() && b.WorkspaceRoot == "": // nothing is built here
	case b.WorkspaceRoot == "" || !filepath.IsAbs(Expand(b.WorkspaceRoot)) || filepath.Clean(Expand(b.WorkspaceRoot)) == "/":
		return errors.New("config: builds.workspace_root: an absolute directory on a RAM disk (tmpfs), such as /dev/shm/nexus-builds")
	case b.Slots < 0 || b.Slots > 8:
		return errors.New("config: builds.slots: 1 to 8 (default 1)")
	case b.RetentionDays < 0 || b.RetentionDays > 365:
		return errors.New("config: builds.retention_days: 1 to 365 (default 7)")
	case b.MaxArtifactsGiB < 0 || b.MaxArtifactsGiB > 10240:
		return errors.New("config: builds.max_artifacts_gib: up to 10240 (default 50)")
	case len(b.Profiles) == 0:
		return errors.New("config: builds.profiles: at least one build profile")
	}
	for _, l := range b.QuietLanes {
		if l != domain.LaneMain && l != domain.LaneBackground {
			return errors.New(`config: builds.quiet_lanes: "main" and "background" only`)
		}
	}
	if err := c.validateAllowedVolumes(); err != nil {
		return err
	}
	if err := b.ArtifactLinks.validate(); err != nil {
		return err
	}
	set := c.BuildSettings()
	names := make([]string, 0, len(set.Profiles))
	for n := range set.Profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if !domain.ValidBuildName(n) {
			return errors.New("config: builds.profiles." + n + ": a profile name is lower case letters, digits, '_' and '-', starting with a letter, at most 32")
		}
		if err := set.Profiles[n].Check(); err != nil {
			return errors.New("config: builds.profiles." + n + "." + err.Error())
		}
		if r := set.Profiles[n].Retries; r < 0 || r > 5 {
			return errors.New("config: builds.profiles." + n + ".retries: 0 to 5 (default 1)")
		}
		if pool, ok := domain.CloudPoolOfRuntime(set.Profiles[n].Runtime); ok {
			if err := domain.ValidateCloudProfile(set.Profiles[n], pool, c.CloudPools[pool]); err != nil {
				return errors.New("config: builds.profiles." + n + "." + err.Error())
			}
		} else if m := c.MemorySettings(); float64(set.Profiles[n].MemoryGiB) > m.Usable() || (m.BuildsPool > 0 && float64(set.Profiles[n].MemoryGiB) > m.BuildsPool) {
			return errors.New("config: builds.profiles." + n + ".memory_gib: more than the memory a build may claim here (memory.capacity_gib less reserved_gib, and pools.builds)")
		}
		iso := set.Profiles[n].Isolation
		switch iso {
		case "", "none", "sandbox":
		default:
			return errors.New("config: builds.profiles." + n + ".isolation: must be none or sandbox")
		}
		if iso == "sandbox" {
			if strings.TrimSpace(set.Profiles[n].Image) == "" {
				return errors.New("config: builds.profiles." + n + ".isolation: sandbox requires image")
			}
			if len(set.Profiles[n].Wrapper) > 0 {
				return errors.New("config: builds.profiles." + n + ".isolation: sandbox is not supported with wrapper")
			}
			if rt := strings.TrimSpace(set.Profiles[n].Runtime); rt != "" && !strings.EqualFold(rt, "podman") {
				return errors.New("config: builds.profiles." + n + ".isolation: sandbox is supported only with podman runtime")
			}
		}
		for _, a := range set.Profiles[n].Allow {
			if _, err := sandbox.ParseAllowEntry(a); err != nil {
				return fmt.Errorf("config: builds.profiles.%s.allow: %w", n, err)
			}
		}
		if err := set.Profiles[n].CheckStepLaunch(c.Runner.StepLaunch); err != nil {
			return errors.New("config: builds.profiles." + n + "." + err.Error())
		}
	}
	return nil
}

func xdg(envName, fallback string) string {
	if v := os.Getenv(envName); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, fallback)
}

// Dir is the configuration directory.
func Dir() string { return filepath.Join(xdg("XDG_CONFIG_HOME", ".config"), Name) }

// SystemPath is the system-wide configuration file used by a dedicated service account
// when it has no per-user file.
var SystemPath = "/etc/nexus/config.yaml"

// UserPath is the per-user configuration file (~/.config/nexus/config.yaml).
func UserPath() string { return filepath.Join(Dir(), "config.yaml") }

// Path is the configuration file when --config is not given: NEXUS_CONFIG when set, else the
// per-user file when it exists, else SystemPath when it is readable, else the per-user path.
func Path() string {
	if v := strings.TrimSpace(os.Getenv("NEXUS_CONFIG")); v != "" {
		return v
	}
	user := UserPath()
	if _, err := os.Stat(user); err == nil {
		return user
	}
	if f, err := os.Open(SystemPath); err == nil {
		_ = f.Close()
		return SystemPath
	}
	return user
}

// DataDir holds the database.
func DataDir() string { return filepath.Join(xdg("XDG_DATA_HOME", ".local/share"), Name) }

// InitDirs creates the data directory.
func InitDirs() error { return os.MkdirAll(DataDir(), 0o700) }

// Expand turns a leading "~/" into the home directory.
func Expand(p string) string {
	if strings.HasPrefix(p, "~/") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, p[2:])
	}
	return p
}

// EnvKey is the environment variable for a configuration key (a key of the scheduler: section).
func EnvKey(key string) string {
	return EnvPrefix + strings.ToUpper(strings.ReplaceAll(key, ".", "__"))
}

// sectionKeys are the top-level keys of the scheduler: section (Config's koanf tags).
func sectionKeys() map[string]bool {
	keys := map[string]bool{}
	t := reflect.TypeFor[Config]()
	for i := range t.NumField() {
		if tag := t.Field(i).Tag.Get("koanf"); tag != "" {
			keys[tag] = true
		}
	}
	return keys
}

// vmKeys are top-level keys the VM service reads that have the same name as a key of the
// scheduler: section: at the top level they are the VM service's.
var vmKeys = map[string]bool{"listen": true, "db": true, "metrics": true}

// misplaced names the top-level keys of the file that only the scheduler: section has: a
// scheduler key left at the top level would be read by no one.
func misplaced(top map[string]any) []string {
	keys := sectionKeys()
	var out []string
	for k := range top {
		if keys[k] && !vmKeys[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Load reads the configuration: the scheduler: section of the file (a missing file or section
// is fine), then the NEXUS_SCHEDULER__ environment variables. Defaults fill what neither sets.
// It does not check required keys: see Validate.
func Load(path string) (*Config, error) {
	if path == "" {
		path = Path()
	}
	whole := koanf.New(".")
	if err := whole.Load(file.Provider(path), yaml.Parser()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load %s: %w", path, err)
	}
	if bad := misplaced(whole.Raw()); len(bad) > 0 {
		return nil, fmt.Errorf("config: %s at the top level of %s: the scheduler's keys go under %s:", strings.Join(bad, ", "), path, Section)
	}
	if v := whole.Get(Section); v != nil {
		if _, ok := v.(map[string]any); !ok {
			return nil, fmt.Errorf("config: %s in %s must be a mapping of the scheduler's keys", Section, path)
		}
	}
	k := whole.Cut(Section)
	if err := k.Load(env.Provider(EnvPrefix, ".", func(s string) string {
		return strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(s, EnvPrefix)), "__", ".")
	}), nil); err != nil {
		return nil, fmt.Errorf("load env config: %w", err)
	}
	if err := renamedKeys(k); err != nil {
		return nil, err
	}
	var c Config
	if err := k.Unmarshal("", &c); err != nil {
		return nil, fmt.Errorf("read configuration: %w", err)
	}
	if err := c.loadInferenceEndpoints(); err != nil {
		return nil, err
	}
	if err := c.validateTrustedFixtureHarness(); err != nil {
		return nil, err
	}
	c.DeniedHostPaths = whole.Strings("denied_host_paths")
	setDeniedHostPaths(c.DeniedHostPaths)
	def := func(s *string, v string) {
		if *s == "" {
			*s = v
		}
	}
	dur := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	if c.Listen == nil || (len(c.Listen) == 1 && c.Listen[0] == "") { // an empty list stays empty: Validate refuses it
		c.Listen = []string{"127.0.0.1:8377"}
	}
	dur(&c.ListenWait, 3*time.Minute)
	def(&c.URL, "http://"+c.PrimaryListen())
	c.URL = strings.TrimRight(c.URL, "/")
	def(&c.Server.HealthPath, "/health")
	dur(&c.Server.HealthTimeout, 15*time.Minute)
	dur(&c.Server.HealthPoll, 10*time.Second)
	if c.Baseline.TotalSlots == 0 {
		c.Baseline.TotalSlots = 4
	}
	if c.Baseline.NCtx == 0 {
		c.Baseline.NCtx = 204800
	}
	def(&c.Machine.Kind, "local")
	if c.Machine.Name == "" {
		if h, err := os.Hostname(); err == nil && ValidMachineName(h) {
			c.Machine.Name = h
		} else {
			c.Machine.Name = "unknown"
		}
	}
	def(&c.Machine.Unit, ".config/containers/systemd/gufo.container")
	def(&c.Baseline.ContainerModels, "/models")
	def(&c.Machine.Backup, ".local/share/nexus/gufo.container.baseline")
	def(&c.Machine.Service, "gufo.service")
	dur(&c.Machine.CommandTimeout, time.Minute)
	if !k.Exists("limits.protected_flags") {
		c.Limits.ProtectedFlags = []string{"--host", "--port"}
	}
	if !k.Exists("limits.service_settings") {
		c.Limits.ServiceSettings = []string{"MemorySwapMax", "MemoryHigh", "MemoryMax", "TimeoutStartSec"}
	}
	if !k.Exists("limits.volume_host_prefixes") {
		c.Limits.VolumeHostPrefixes = []string{".local/share/gufo/"}
	}
	def(&c.Ntfy.Topic, Name)
	dur(&c.Webhooks.Retention, 7*24*time.Hour)
	dur(&c.Runner.GuardPoll, 20*time.Second)
	dur(&c.Runner.IdlePoll, 15*time.Second)
	dur(&c.Runner.UnitCheck, 30*time.Second)
	def(&c.Runner.StepLaunch, "auto")
	def(&c.States.SeedDir, filepath.Join(Dir(), "states.d"))
	c.States.SeedDir = Expand(c.States.SeedDir)
	dur(&c.Runner.ShutdownTimeout, 20*time.Minute)
	if c.Runner.GuardMaxReadFailures <= 0 {
		c.Runner.GuardMaxReadFailures = 6
	}
	if !k.Exists("runner.max_resumes") {
		c.Runner.MaxResumes = 2
	}
	if !k.Exists("limits.background_tools") {
		c.Limits.BackgroundTools = []string{"model_fetch", "model_store"}
	}
	if c.Limits.BackgroundSlots == 0 {
		c.Limits.BackgroundSlots = 1
	}
	def(&c.GPUClocks.Driver, "none")
	def(&c.GPUClocks.External.Sudo, "sudo")
	if !k.Exists("gpu_clocks.settle_seconds") {
		c.GPUClocks.SettleSeconds = 2
	}
	if !k.Exists("gpu_clocks.verify_seconds") {
		c.GPUClocks.VerifySeconds = 10
	}
	if !k.Exists("limits.max_tool_yields") {
		c.Limits.MaxToolYields = 3
	} else if c.Limits.MaxToolYields == 0 {
		c.Limits.MaxToolYields = -1 // written as 0: Validate refuses it (a struct that leaves it 0 means the default)
	}
	if !k.Exists("server_journal.enabled") {
		c.ServerJournal.Enabled = true
	}
	if !k.Exists("limits.server_journal_max_mib") {
		c.Limits.ServerJournalMaxMiB = 256
	} else if c.Limits.ServerJournalMaxMiB == 0 {
		c.Limits.ServerJournalMaxMiB = -1 // written as 0: Validate refuses it
	}
	for key, v := range map[string]*int{"outputs.max_read_bytes": &c.Outputs.MaxReadBytes, "outputs.max_tail_lines": &c.Outputs.MaxTailLines,
		"outputs.max_followers": &c.Outputs.MaxFollowers, "outputs.follow_idle_seconds": &c.Outputs.FollowIdleSeconds} {
		if k.Exists(key) && *v == 0 {
			*v = -1 // written as 0: Validate refuses it (a struct that leaves it 0 means the default)
		}
	}
	if !k.Exists("disk.scan_minutes") {
		c.Disk.ScanMinutes = domain.DefaultScanMin
	} else if c.Disk.ScanMinutes == 0 {
		c.Disk.ScanMinutes = -1 // written as 0: Validate refuses it
	}
	if !k.Exists("limits.stall_minutes") {
		c.Limits.StallMinutes = 15
	}
	def(&c.Usage.Timezone, "UTC")
	if !k.Exists("usage.idle_alert_minutes") {
		c.Usage.IdleAlertMinutes = 60
	}
	if !k.Exists("usage.heartbeat_seconds") {
		c.Usage.HeartbeatSeconds = 15
	} else if c.Usage.HeartbeatSeconds == 0 {
		c.Usage.HeartbeatSeconds = -1 // written as 0: Validate refuses it
	}
	if !k.Exists("usage.energy_sample_minutes") {
		c.Usage.EnergySampleMinutes = 10
	} else if c.Usage.EnergySampleMinutes == 0 {
		c.Usage.EnergySampleMinutes = -1
	}
	if !k.Exists("usage.energy_probe_timeout_s") {
		c.Usage.EnergyProbeTimeoutS = 10
	} else if c.Usage.EnergyProbeTimeoutS == 0 {
		c.Usage.EnergyProbeTimeoutS = -1
	}
	if !k.Exists("guards.min_mem_available_gib") {
		c.Guards.MinMemAvailableGiB = 6
	}
	if c.Guards.StepTimeoutMin <= 0 {
		c.Guards.StepTimeoutMin = 180
	}
	if c.Guards.JobTimeoutMin <= 0 {
		c.Guards.JobTimeoutMin = 720
	}
	for key, e := range c.Engines {
		if e == nil {
			e = &EngineConfig{}
			c.Engines[key] = e
		}
		applyEngineDefaults(key, e, k.Exists("engines."+key+".stop_timeout_s"), k.Exists("engines."+key+".health_timeout_min"), k.Exists("engines."+key+".health_path"))
	}
	for name, r := range c.Resources {
		if r == nil {
			r = &ResourceConfig{}
			c.Resources[name] = r
		}
		// a value written as 0 is not "absent": Validate refuses it (-1 stands for it)
		defInt := func(field *int, key string, v int) {
			switch {
			case !k.Exists("resources." + name + "." + key):
				*field = v
			case *field == 0:
				*field = -1
			}
		}
		defInt(&r.PollSeconds, "poll_seconds", domain.DefaultResourcePollS)
		defInt(&r.CommandTimeoutS, "command_timeout_s", domain.DefaultResourceCommandS)
		defInt(&r.WakeTimeoutS, "wake_timeout_s", domain.DefaultResourceWakeS)
		defInt(&r.KeepaliveMinutes, "keepalive_minutes", domain.DefaultResourceKeepaliveM)
		if k.Exists("resources."+name+".ready_timeout_min") && r.ReadyTimeoutMin == 0 {
			r.ReadyTimeoutMin = -1
		}
	}
	def(&c.DB, filepath.Join(DataDir(), Name+".db"))
	def(&c.LogLevel, "info")
	for _, p := range []*string{&c.Machine.SSHWrapper, &c.Machine.FakeRoot, &c.ResultsRoot, &c.Ntfy.URLFile, &c.Ntfy.SinkFile, &c.DB} {
		*p = Expand(*p)
	}
	return &c, nil
}

var (
	gpuDeviceID = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	helperPath  = regexp.MustCompile(`^/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)
	sudoCommand = regexp.MustCompile(`^(/[A-Za-z0-9_.-]+)+$|^[A-Za-z0-9_.-]+$`)
	clockName   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,15}$`)
)

// LeaseConfig is the timing of a lease on a peer's main lane (peers.lease); 0 is the default.
type LeaseConfig struct {
	TTLS           int     `koanf:"ttl_s" json:"ttl_s,omitempty"`
	HeartbeatS     int     `koanf:"heartbeat_s" json:"heartbeat_s,omitempty"`
	GrantWaitMin   float64 `koanf:"grant_wait_min" json:"grant_wait_min,omitempty"`
	RetryWindowMin float64 `koanf:"retry_window_min" json:"retry_window_min,omitempty"`
	LinkTimeoutS   int     `koanf:"link_timeout_s" json:"link_timeout_s,omitempty"`
}

// TTL and the other durations, with their defaults.
func (l LeaseConfig) TTL() time.Duration { return secs(l.TTLS, domain.DefaultLeaseTTL) }
func (l LeaseConfig) Heartbeat() time.Duration {
	return secs(l.HeartbeatS, domain.DefaultLeaseBeat)
}
func (l LeaseConfig) GrantWait() time.Duration {
	return mins(l.GrantWaitMin, domain.DefaultGrantWait)
}
func (l LeaseConfig) RetryWindow() time.Duration {
	return mins(l.RetryWindowMin, domain.DefaultRetryWindow)
}
func (l LeaseConfig) LinkTimeout() time.Duration {
	return secs(l.LinkTimeoutS, domain.DefaultLinkTimeout)
}

func secs(n int, def time.Duration) time.Duration {
	if n <= 0 {
		return def
	}
	return time.Duration(n) * time.Second
}

func mins(n float64, def time.Duration) time.Duration {
	if n <= 0 {
		return def
	}
	return time.Duration(n * float64(time.Minute))
}

// PeerConfig is one peer daemon. URL is where this daemon reaches the peer's daemon (the
// control path: the proxy, a lease, its heartbeat); Link is the peer's address on the private
// link, a host or an address without port, where a worker engine is reached (the data path).
type PeerConfig struct {
	Name         string            `koanf:"name" json:"name"`
	URL          string            `koanf:"url" json:"url"`
	FallbackURLs []string          `koanf:"fallback_urls" json:"fallback_urls,omitempty"`
	Link         string            `koanf:"link" json:"link,omitempty"`
	Role         string            `koanf:"role" json:"role,omitempty"` // optional Raft role: voter, witness, non_voter
	WorkerPort   int               `koanf:"worker_port" json:"worker_port,omitempty"`
	Labels       map[string]string `koanf:"labels" json:"labels,omitempty"`
}

var linkHostRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$|^[0-9a-fA-F:]+$`)

var peerNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// validatePeers checks the peers block: names, URLs, no duplicates.
func (c *Config) validatePeers() error {
	seen := map[string]bool{}
	for i := range c.Peers.List {
		p := &c.Peers.List[i]
		p.URL = strings.TrimRight(p.URL, "/")
		switch {
		case !peerNameRE.MatchString(p.Name) || p.Name == "all":
			return fmt.Errorf("config: peers.list[%d].name %q: lowercase letters, digits and -, up to 40 characters, and not \"all\"", i, p.Name)
		case seen[p.Name]:
			return fmt.Errorf("config: peers.list: %q is listed twice", p.Name)
		case !baseURLRE.MatchString(p.URL):
			return fmt.Errorf("config: peers.list[%d].url must look like http://host:port", i)
		}
		for j := range p.FallbackURLs {
			p.FallbackURLs[j] = strings.TrimRight(strings.TrimSpace(p.FallbackURLs[j]), "/")
			if !baseURLRE.MatchString(p.FallbackURLs[j]) {
				return fmt.Errorf("config: peers.list[%d].fallback_urls[%d] must look like http://host:port", i, j)
			}
		}
		switch {
		case p.Link != "" && !linkHostRE.MatchString(p.Link):
			return fmt.Errorf("config: peers.list[%d].link must be a host or an address, without a port", i)
		case p.WorkerPort < 0 || p.WorkerPort > 65535:
			return fmt.Errorf("config: peers.list[%d].worker_port: a port from 1 to 65535", i)
		case p.Role != "" && p.Role != "voter" && p.Role != "witness" && p.Role != "non_voter":
			return fmt.Errorf("config: peers.list[%d].role must be voter, witness or non_voter", i)
		}
		if err := labels.Set(p.Labels).Validate(); err != nil {
			return fmt.Errorf("config: peers.list[%d].labels: %w", i, err)
		}
		seen[p.Name] = true
	}
	for _, a := range c.Peers.AcceptWorkersFrom {
		if _, _, err := domain.ParseAllowEntry(a); err != nil {
			return fmt.Errorf("config: peers.accept_workers_from: %w", err)
		}
	}
	l := c.Peers.Lease
	switch {
	case l.TTLS < 0 || (l.TTLS > 0 && (l.TTL() < domain.MinLeaseTTL || l.TTL() > domain.MaxLeaseTTL)):
		return fmt.Errorf("config: peers.lease.ttl_s: seconds from %d to %d", int(domain.MinLeaseTTL/time.Second), int(domain.MaxLeaseTTL/time.Second))
	case l.HeartbeatS < 0 || l.Heartbeat() < time.Second || l.Heartbeat()*2 > l.TTL():
		return errors.New("config: peers.lease.heartbeat_s: at least 1 second and at most half of ttl_s, so that one missed heartbeat does not end a lease")
	case l.GrantWaitMin < 0 || l.GrantWaitMin > 10080:
		return errors.New("config: peers.lease.grant_wait_min: minutes from 1 to 10080")
	case l.RetryWindowMin < 0 || l.RetryWindowMin > 1440:
		return errors.New("config: peers.lease.retry_window_min: minutes from 1 to 1440")
	case l.LinkTimeoutS < 0 || l.LinkTimeoutS > 600:
		return errors.New("config: peers.lease.link_timeout_s: seconds from 1 to 600")
	}
	return c.validateWorkers()
}

// validateWorkers checks the engines that have a worker: the peer is one of peers.list and has
// a link address. An engine with role worker needs the addresses it takes leases from.
func (c *Config) validateWorkers() error {
	byName := map[string]PeerConfig{}
	for _, p := range c.Peers.List {
		byName[p.Name] = p
	}
	keys := make([]string, 0, len(c.Engines))
	for key := range c.Engines {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		e := c.Engines[key]
		if e == nil {
			continue
		}
		at := "config: engines." + key + "."
		if e.Worker != nil && e.Worker.PeerSelector != "" {
			if e.Worker.Peer != "" {
				return errors.New(at + "worker: peer and peer_selector are two ways to name the machine; give one")
			}
			if _, err := labels.Parse(e.Worker.PeerSelector); err != nil {
				return errors.New(at + "worker.peer_selector: " + err.Error())
			}
		} else if e.Worker != nil {
			p, ok := byName[e.Worker.Peer]
			switch {
			case !ok:
				return errors.New(at + "worker.peer: " + e.Worker.Peer + " is not a machine of peers.list")
			case p.Link == "":
				return errors.New(at + "worker.peer: peers.list " + p.Name + " has no link (its address on the private link, where the worker is reached)")
			}
		}
		if e.Role == domain.EngineRoleWorker && len(c.Peers.AcceptWorkersFrom) == 0 {
			return errors.New(at + "role: a worker engine takes leases only from the addresses of peers.accept_workers_from, and it is empty")
		}
	}
	return nil
}

var engineKeyRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,38}$`)

var baseURLRE = regexp.MustCompile(`^https?://[A-Za-z0-9.\[\]:-]+$`)

func missing(key, path string) error {
	return fmt.Errorf("config: %s is not set (set it under %s: in %s, or as %s)", key, Section, path, EnvKey(key))
}

// PrimaryListen is the first listen address: the one url defaults from. Empty when there is none.
func (c *Config) PrimaryListen() string {
	if len(c.Listen) == 0 {
		return ""
	}
	return c.Listen[0]
}

// ValidateListen checks that there is at least one listen address, that each is host:port
// and that none is given twice.
func (c *Config) ValidateListen() error {
	if len(c.Listen) == 0 {
		return errors.New("config: listen is an empty list: give at least one host:port")
	}
	seen := make(map[string]bool, len(c.Listen))
	for _, a := range c.Listen {
		if _, _, err := net.SplitHostPort(a); err != nil {
			return fmt.Errorf("config: listen %q must be host:port: %w", a, err)
		}
		if seen[a] {
			return fmt.Errorf("config: listen names %s twice", a)
		}
		seen[a] = true
	}
	if len(c.MTLSListen) > 0 && (c.Auth == nil || c.Auth.MTLS == nil || !c.Auth.MTLS.Enabled) {
		return errors.New("config: mtls_listen needs auth.mtls enabled with ca_file, cert_file, and key_file")
	}
	for _, a := range c.MTLSListen {
		if _, _, err := net.SplitHostPort(a); err != nil {
			return fmt.Errorf("config: mtls_listen %q must be host:port: %w", a, err)
		}
		if seen[a] {
			return fmt.Errorf("config: listen and mtls_listen name %s twice", a)
		}
		seen[a] = true
	}
	return c.validateAdvertiseAddress()
}

// AdvertisedTarget returns advertise_address joined with the port of the first mtls_listen
// address, or of the first listen address when there is no mtls_listen. It is empty when
// advertise_address is unset.
func (c *Config) AdvertisedTarget() string {
	host := strings.Trim(strings.TrimSpace(c.AdvertiseAddress), "[]")
	if host == "" {
		return ""
	}
	addr := c.PrimaryListen()
	if len(c.MTLSListen) > 0 {
		addr = c.MTLSListen[0]
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return ""
	}
	return net.JoinHostPort(host, port)
}

// validateAdvertiseAddress checks that advertise_address, when set, is a host name or an IP
// address, without a port.
func (c *Config) validateAdvertiseAddress() error {
	a := strings.TrimSpace(c.AdvertiseAddress)
	if a == "" {
		return nil
	}
	h := strings.Trim(a, "[]")
	if net.ParseIP(h) != nil {
		return nil
	}
	if strings.ContainsAny(h, ":/[] \t") {
		return fmt.Errorf("config: advertise_address %q must be a host name or IP address without a port", a)
	}
	return nil
}

// Validate checks everything the daemon needs and names the first missing or bad key.
func (c *Config) Validate(path string) error {
	if c.Machine.Name != "" && !ValidMachineName(c.Machine.Name) {
		return errors.New("config: machine.name: a short name, letters, digits, dots, dashes and underscores, at most 63 characters, starting with a letter or digit")
	}
	if err := labels.Set(c.Machine.Labels).Validate(); err != nil {
		return errors.New("config: machine.labels: " + err.Error())
	}
	if path == "" {
		path = Path()
	}
	if err := c.ValidateListen(); err != nil {
		return err
	}
	if err := c.CheckStateless(); err != nil {
		return err
	}
	if err := c.CloudLogs.validate(); err != nil {
		return err
	}
	if err := c.Blobs.validate(); err != nil {
		return err
	}
	if !c.AllowsLocalWorkloads() {
		switch {
		case c.Baseline.Manage != nil && *c.Baseline.Manage:
			return errors.New("config: baseline.manage is true but scheduler.local_workloads is false: a node without local workloads runs no model server")
		case c.RDMA != nil && c.RDMA.Enabled:
			return errors.New("config: rdma.enabled is true but scheduler.local_workloads is false: a node without local workloads runs no RDMA gang ranks")
		}
	}
	switch {
	case c.Server.BaseURL == "" && !c.NoModelServer():
		return missing("server.base_url", path)
	case c.Server.BaseURL != "" && !baseURLRE.MatchString(c.Server.BaseURL):
		return errors.New("config: server.base_url must look like http://host:port")
	case c.Baseline.UnitSHA256 == "" && !c.NoModelServer():
		return missing("baseline.unit_sha256", path)
	case c.Baseline.UnitSHA256 != "" && !domain.ValidSHA256(c.Baseline.UnitSHA256):
		return errors.New("config: baseline.unit_sha256 must be 64 hexadecimal digits")
	case c.Baseline.ModelsRootHost != "" && !strings.HasPrefix(Expand(c.Baseline.ModelsRootHost), "/"):
		return errors.New("config: baseline.models_root_host must be an absolute path (or start with ~/)")
	case c.Baseline.ModelsRootHost != "" && (!strings.HasPrefix(c.Baseline.ContainerModels, "/") || filepath.Clean(c.Baseline.ContainerModels) != c.Baseline.ContainerModels || c.Baseline.ContainerModels == "/"):
		return errors.New("config: baseline.container_models must be a clean absolute container path such as /models")
	case c.ResultsRoot == "" && !c.IsStateless():
		return missing("results_root", path)
	case !filepath.IsAbs(c.ResultsRoot) && !c.IsStateless():
		return errors.New("config: results_root must be an absolute path (or start with ~/)")
	case !domain.ValidTopic(c.Ntfy.Topic):
		return errors.New("config: ntfy.topic must be a plain topic name")
	case !validPublicURL(c.PublicURL):
		return errors.New("config: public_url must be an absolute http:// or https:// URL without a query or fragment")
	case c.Webhooks.Retention != 0 && c.Webhooks.Retention < time.Hour:
		return errors.New("config: webhooks.retention must be at least 1h")
	case len(c.Tools) == 0 && c.ManagesBaseline():
		return missing("tools", path)
	}
	known := domain.KnownServiceSettings()
	for _, key := range c.Limits.ServiceSettings {
		if !slices.Contains(known, key) {
			return errors.New("config: limits.service_settings: " + strconv.Quote(key) + " has no rule in this program; it knows " + strings.Join(known, ", "))
		}
	}
	for _, name := range c.Limits.Companions {
		if !domain.ValidUnitName(name) || name == c.Machine.Service {
			return errors.New("config: limits.companions: each must be a service unit name other than the model server's own")
		}
	}
	for name, t := range c.Tools {
		if strings.HasPrefix(name, "@") {
			return errors.New("config: tools." + name + ": a tool's name may not start with '@' (the names of build steps)")
		}
		switch t.Pause {
		case "", domain.PauseByProgress:
		case domain.PauseByFile:
			if !t.Resumable {
				return errors.New("config: tools." + name + ".pause: file needs resumable: true (the step runs again after the pause)")
			}
		default:
			return errors.New("config: tools." + name + ".pause must be progress or file")
		}
		if t.PauseWait < 0 {
			return errors.New("config: tools." + name + ".pause_wait must not be negative")
		}
		if m := t.StallMinutes; m != nil && (*m < 0 || (*m > 0 && *m < 1) || *m > 1440) {
			return errors.New("config: tools." + name + ".stall_minutes: a number of minutes from 1 to 1440, or 0 (the stall check is off for this tool); absent: limits.stall_minutes")
		}
		if len(t.YieldExits) > 8 {
			return errors.New("config: tools." + name + ".yield_exits: at most 8 exit statuses")
		}
		seen := map[int]bool{}
		for _, code := range t.YieldExits {
			if code < 1 || code > 255 {
				return errors.New("config: tools." + name + ".yield_exits: each must be an exit status from 1 to 255")
			}
			if seen[code] {
				return errors.New("config: tools." + name + ".yield_exits: a status is listed twice")
			}
			seen[code] = true
		}
	}
	engineNames, units := map[string]string{}, map[string]string{}
	engineKeys := make([]string, 0, len(c.Engines))
	for key := range c.Engines {
		engineKeys = append(engineKeys, key)
	}
	sort.Strings(engineKeys)
	for _, key := range engineKeys {
		e, at := c.Engines[key], "config: engines."+key+"."
		set := e.Settings()
		if !engineKeyRE.MatchString(key) {
			return errors.New("config: engines." + key + ": the key is lower case letters, digits, '_' and '-'")
		}
		if e.HealthTimeoutMin < 1 || e.HealthTimeoutMin > 120 {
			return errors.New(at + "health_timeout_min: a number of minutes from 1 to 120")
		}
		if e.StopTimeoutS < 1 || e.StopTimeoutS > 600 {
			return errors.New(at + "stop_timeout_s: seconds from 1 to 600")
		}
		if !domain.ValidContainerPrefix(e.ContainerPrefix) {
			return errors.New(at + "container_prefix: lower case letters, digits and dashes, starting with a letter")
		}
		for f, r := range e.FlagRanges {
			if len(r) != 2 {
				return errors.New(at + "flag_ranges: " + f + " takes [low, high]")
			}
		}
		for name := range e.AllowedEnv {
			if set.AllowedEnv[name].Kind == "" {
				return errors.New(at + "allowed_env." + name + ": exactly one of pattern, range ([low, high]), positive_number or enum ([values])")
			}
		}
		for pat := range e.AllowedConfig {
			if set.AllowedConfig[pat].Kind == "" {
				return errors.New(at + "allowed_config." + pat + ": exactly one of pattern, range ([low, high]), positive_number or enum ([values])")
			}
		}
		if _, ok := domain.NormalizeConfigMap(e.ConfigBase); !ok {
			return errors.New(at + "config_base: keys are strings and values are strings, numbers, true/false, lists or nested objects")
		}
		if err := set.Validate(); err != nil {
			return errors.New(at + err.Error())
		}
		if other, dup := engineNames[set.Name]; dup {
			return errors.New(at + "name: " + set.Name + " is also the name of engines." + other)
		}
		engineNames[set.Name] = key
		if other, dup := units[set.UnitName()]; dup {
			return errors.New(at + "unit: " + set.UnitName() + " is also the unit of engines." + other + " (every engine has a unit of its own)")
		}
		units[set.UnitName()] = key
		if set.UnitName() == c.Machine.Service || slices.Contains(c.Limits.Companions, set.UnitName()) {
			return errors.New(at + "unit: must be a unit of its own, not the model server's service or a companion")
		}
	}
	if err := c.validateUsage(); err != nil {
		return err
	}
	if err := c.validateCluster(); err != nil {
		return err
	}
	if err := c.validateBuilds(); err != nil {
		return err
	}
	if err := c.validateCombineBundleTLS(); err != nil {
		return err
	}
	if err := c.validateResources(); err != nil {
		return err
	}
	if err := c.DiskSettings().Validate(); err != nil {
		return errors.New("config: " + err.Error())
	}
	if err := c.validateTierPeers(); err != nil {
		return err
	}
	if c.Limits.MaxToolYields < 0 || c.Limits.MaxToolYields > 20 {
		return errors.New("config: limits.max_tool_yields: a number from 1 to 20")
	}
	if c.Limits.ServerJournalMaxMiB < 0 || c.Limits.ServerJournalMaxMiB > 4096 {
		return errors.New("config: limits.server_journal_max_mib: a number from 1 to 4096")
	}
	if err := c.validateOutputs(); err != nil {
		return err
	}
	if err := c.validateExpressions(); err != nil {
		return err
	}
	if err := c.validatePeers(); err != nil {
		return err
	}
	if err := c.validateAuth(); err != nil {
		return err
	}
	if err := c.validateRemoteDevicePeers(); err != nil {
		return err
	}
	for _, pat := range c.Limits.EnvironmentNames {
		if !domain.ValidEnvironmentPattern(pat) {
			return errors.New("config: limits.environment_names: each must be a regular expression (it is anchored with ^(?: and )$)")
		}
	}
	if c.Limits.LocalImageName != "" && !domain.ValidImageName(c.Limits.LocalImageName) {
		return errors.New("config: limits.local_image_name: a repository name such as localhost/gufo-runtime, without a tag")
	}
	for _, pat := range c.Limits.LocalImageTags {
		if !domain.ValidLocalTagPattern(pat) {
			return errors.New("config: limits.local_image_tags: each must be a regular expression anchored with ^ and $")
		}
	}
	if len(c.Limits.LocalImageTags) > 0 && c.Limits.LocalImageName == "" {
		return errors.New("config: limits.local_image_tags needs limits.local_image_name")
	}
	if c.Limits.BackgroundSlots != 0 && (c.Limits.BackgroundSlots < 1 || c.Limits.BackgroundSlots > 8) {
		return errors.New("config: limits.background_slots: a number from 1 to 8")
	}
	if c.Limits.StallMinutes < 0 || c.Limits.StallMinutes > 1440 {
		return errors.New("config: limits.stall_minutes: a number of minutes from 0 (off) to 1440")
	}
	for _, name := range c.Limits.BackgroundTools {
		if !domain.ValidID(name) {
			return errors.New("config: limits.background_tools: each must be a plain tool name (a tool of the allowlist)")
		}
	}
	if c.GPUClocks.SettleSeconds < 0 || c.GPUClocks.SettleSeconds > domain.GPUSettleMax {
		return fmt.Errorf("config: gpu_clocks.settle_seconds: a number of seconds from 0 to %d", domain.GPUSettleMax)
	}
	if c.GPUClocks.VerifySeconds < 1 || c.GPUClocks.VerifySeconds > domain.GPUVerifyMax {
		return fmt.Errorf("config: gpu_clocks.verify_seconds: a number of seconds from 1 to %d", domain.GPUVerifyMax)
	}
	switch c.GPUClocks.Driver {
	case "", "none", "external":
	case "fake":
		if c.Machine.Kind != "fake" {
			return errors.New("config: gpu_clocks.driver fake needs machine.kind fake")
		}
	default:
		return errors.New("config: gpu_clocks.driver: none, external or fake")
	}
	if c.GPUClocks.Driver == "external" && c.Machine.Kind == "fake" {
		return errors.New("config: gpu_clocks.driver external reaches the GPU through the machine's command channel; machine.kind fake has none (use the fake driver)")
	}
	if c.GPUClocks.Driver == "external" && c.GPUClocks.External.Helper == "" {
		return errors.New("config: gpu_clocks.external.helper is required when gpu_clocks.driver is external")
	}
	if c.GPUClocks.External.Device != "" && !gpuDeviceID.MatchString(c.GPUClocks.External.Device) {
		return errors.New("config: gpu_clocks.external.device: an opaque device id (letters, digits, '.', '_', ':', '-', up to 64 chars)")
	}
	if c.GPUClocks.External.Helper != "" && !helperPath.MatchString(c.GPUClocks.External.Helper) {
		return errors.New("config: gpu_clocks.external.helper: an absolute path of letters, digits, '.', '_', '-' and '/'")
	}
	if c.GPUClocks.External.Sudo != "" && c.GPUClocks.External.Sudo != "none" && !sudoCommand.MatchString(c.GPUClocks.External.Sudo) {
		return errors.New("config: gpu_clocks.external.sudo: a command name, an absolute path, or \"none\"")
	}
	for _, name := range c.GPUClocks.External.FixedDomains {
		if !clockName.MatchString(name) {
			return errors.New("config: gpu_clocks.external.fixed_domains: a list of clock names as the device lists them, such as [sclk, mclk] (short lower-case ids)")
		}
	}
	switch c.Runner.StepLaunch {
	case "auto", "systemd", "detached", "child":
	case "container":
		if strings.TrimSpace(c.Runner.DefaultImage) == "" {
			return missing("runner.default_image", path)
		}
	default:
		return errors.New("config: runner.step_launch must be auto, systemd, detached, child or container")
	}
	if err := c.validatePhase62(); err != nil {
		return err
	}
	if err := c.validateCloud(); err != nil {
		return err
	}
	switch c.Machine.Kind {
	case "local":
	case "ssh":
		if c.Machine.SSHWrapper == "" {
			return missing("machine.ssh_wrapper", path)
		}
	case "fake":
		if c.Machine.FakeRoot == "" {
			return missing("machine.fake_root", path)
		}
	default:
		return errors.New("config: machine.kind must be local, ssh or fake")
	}
	names := make([]string, 0, len(c.Tools))
	for name := range c.Tools {
		names = append(names, name)
	}
	sort.Strings(names)
	kinds := map[string]bool{domain.InjectOut: true, domain.InjectJobDir: true, domain.InjectJobID: true, domain.InjectServerFlags: true, domain.InjectBaseURL: true}
	for _, name := range names {
		t := c.Tools[name]
		if !domain.ValidID(name) {
			return fmt.Errorf("config: tools.%s: not a plain tool name", name)
		}
		if len(t.Argv) == 0 {
			return missing("tools."+name+".argv", path)
		}
		for flag, kind := range t.Inject {
			if !strings.HasPrefix(flag, "--") || !kinds[kind] {
				return fmt.Errorf("config: tools.%s.inject: %s: %s is not a flag and an inject kind (out, job_dir, job_id, server_flags, base_url)", name, flag, kind)
			}
		}
	}
	if err := c.CheckCloudBrokerWorkloads(c.IsCloudBroker()); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

// peerDataHost is the host to reach a peer's files at: its link when it has one, else the host of
// its url ("" for a name that is not a peer).
// validateTierPeers checks the peers that tiering names: each is a peer of peers.list, and every
// address of accept_into's from is one of peers.accept_workers_from.
func (c *Config) validateTierPeers() error {
	t := c.DiskSettings().Tiering
	type named struct {
		at  string
		cfg domain.TierSourceCfg
	}
	var all []named
	for i, s := range t.Sources {
		all = append(all, named{fmt.Sprintf("disk.tiering.sources[%d]", i), s})
	}
	if t.ColdPeer.Peer != "" {
		all = append(all, named{"disk.tiering.cold", t.ColdPeer})
	}
	for i, a := range t.AcceptInto {
		all = append(all, named{fmt.Sprintf("disk.tiering.accept_into[%d]", i), a.TierSourceCfg})
	}
	for _, n := range all {
		if _, ok := c.peer(n.cfg.Peer); !ok {
			return fmt.Errorf("config: %s.peer: %q is not a peer of peers.list", n.at, n.cfg.Peer)
		}
	}
	accept := map[string]bool{}
	for _, a := range c.Peers.AcceptWorkersFrom {
		if k, err := domain.AllowKey(a); err == nil {
			accept[k] = true
		}
	}
	for i, a := range t.AcceptInto {
		for _, f := range a.From {
			if k, err := domain.AllowKey(f); err == nil && !accept[k] {
				return fmt.Errorf("config: disk.tiering.accept_into[%d].from: %s is not in peers.accept_workers_from (the tiering calls are answered only to those addresses)", i, f)
			}
		}
	}
	return nil
}

// peer returns the peer of peers.list with that name.
func (c *Config) peer(name string) (PeerConfig, bool) {
	for _, p := range c.Peers.List {
		if p.Name == name {
			return p, true
		}
	}
	return PeerConfig{}, false
}

func (c *Config) peerDataHost(name string) string {
	for _, p := range c.Peers.List {
		if p.Name != name {
			continue
		}
		if p.Link != "" {
			return p.Link
		}
		if u, err := url.Parse(p.URL); err == nil {
			return u.Hostname()
		}
	}
	return ""
}

// DiskSettings is the disk block as the domain takes it.
func (c *Config) DiskSettings() domain.DiskSettings {
	t := c.Disk.Tiering
	d := domain.DiskSettings{ScanMinutes: c.Disk.ScanMinutes, Tiering: domain.DiskTiering{Enabled: t.Enabled, FastRoot: t.FastRoot, ColdRoot: t.ColdRoot, SettleMin: t.SettleMin, StallMin: t.StallMin, MinMiBs: t.MinMiBs, MountCommand: t.MountCommand, Keep: t.Keep, Serve: t.Serve}, BaselineModels: domain.ModelsMount{Host: Expand(c.Baseline.ModelsRootHost), Container: c.Baseline.ContainerModels}}
	if cp := t.Cold; cp.Peer != "" {
		d.Tiering.ColdPeer = domain.TierSourceCfg{Peer: cp.Peer, Root: "cold", Host: c.peerDataHost(cp.Peer), Copy: cp.Copy, TimeoutMin: cp.TimeoutMin, StallMin: cp.StallMin}
	}
	for _, a := range t.AcceptInto {
		d.Tiering.AcceptInto = append(d.Tiering.AcceptInto, domain.TierIntakeCfg{
			TierSourceCfg: domain.TierSourceCfg{Peer: a.Peer, Root: "fast", Host: c.peerDataHost(a.Peer), Copy: a.Copy, TimeoutMin: a.TimeoutMin, StallMin: a.StallMin},
			From:          a.From})
	}
	for _, src := range t.Sources {
		d.Tiering.Sources = append(d.Tiering.Sources, domain.TierSourceCfg{Peer: src.Peer, Root: src.Root, Host: c.peerDataHost(src.Peer), Copy: src.Copy, TimeoutMin: src.TimeoutMin, StallMin: src.StallMin})
	}
	for _, v := range c.Disk.Volumes {
		d.Volumes = append(d.Volumes, domain.DiskVolume{Name: v.Name, Path: v.Path, MinFreeGiB: v.MinFreeGiB})
	}
	for _, r := range c.Disk.ModelRoots {
		d.Roots = append(d.Roots, domain.DiskRoot{Name: r.Name, Path: r.Path, Volume: r.Volume})
	}
	return d
}

// Policy builds the rules jobs are checked against.
func (c *Config) Policy() *domain.Policy {
	tools := make(map[string]domain.Tool, len(c.Tools))
	for name, t := range c.Tools {
		reentrant := name == "model_fetch"
		if t.Reentrant != nil {
			reentrant = *t.Reentrant
		}
		resumable := t.Resumable || reentrant
		tools[name] = domain.Tool{Argv: t.Argv, Cwd: Expand(t.Cwd), Env: t.Env, Subcommands: t.Subcommands, Inject: t.Inject, Forbid: t.Forbid,
			Restrict: t.Restrict, RestrictOptional: t.RestrictOptional, Resumable: resumable, Reentrant: reentrant, Flags: t.Flags, Allow: t.Allow,
			NoServer: t.NeedsServer != nil && !*t.NeedsServer, BuildsImages: t.BuildsImages,
			Pause: t.Pause, PauseWaitSeconds: int(t.PauseWait / time.Second), StallMinutes: t.StallMinutes, YieldExits: t.YieldExits,
			Requires: t.Requires}
	}
	return &domain.Policy{
		Tools: tools, ProtectedFlags: c.Limits.ProtectedFlags, VolumeHostPrefixes: c.Limits.VolumeHostPrefixes,
		ServiceSettings: c.Limits.ServiceSettings, Companions: c.Limits.Companions, EnvironmentNames: c.Limits.EnvironmentNames,
		LocalImageTags: c.Limits.LocalImageTags, LocalImageName: c.Limits.LocalImageName,
		BackgroundTools: c.Limits.BackgroundTools, BackgroundSlots: c.Limits.BackgroundSlots, StallMinutes: c.Limits.StallMinutes,
		JobKinds:      c.UsageKindNames(),
		GPUClocks:     c.GPUClocks.Driver != "" && c.GPUClocks.Driver != "none",
		Disk:          c.DiskSettings(),
		Engines:       c.engineSettings(),
		Resources:     c.resourceSettings(),
		Rules:         c.Rules(),
		Builds:        c.BuildSettings(),
		Memory:        c.MemorySettings(),
		Cluster:       c.ClusterSettings(),
		ServerBaseURL: strings.TrimRight(c.Server.BaseURL, "/"), DefaultTopic: c.Ntfy.Topic,
		DefaultGuards: domain.Guards{MinMemAvailableGiB: c.Guards.MinMemAvailableGiB, StepTimeoutMin: c.Guards.StepTimeoutMin, JobTimeoutMin: c.Guards.JobTimeoutMin},
	}
}

func (c *Config) engineSettings() map[string]*domain.EngineSettings {
	if len(c.Engines) == 0 {
		return nil
	}
	out := map[string]*domain.EngineSettings{}
	for _, e := range c.Engines {
		set := e.Settings()
		out[set.Name] = set
	}
	return out
}

// NtfyURL returns the ntfy base URL from ntfy.url or the file ntfy.url_file names.
func (c *Config) NtfyURL() string {
	if c.Ntfy.URL != "" {
		return strings.TrimSpace(c.Ntfy.URL)
	}
	if c.Ntfy.URLFile != "" {
		if b, err := os.ReadFile(c.Ntfy.URLFile); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return ""
}

// MetricsEnabled reports whether /metrics is served: yes unless the configuration says no.
// ResolvedPaths are the filesystem paths the daemon uses, as Load resolves them: defaults
// filled in, ~/ expanded (for PostgreSQL db is its URL without credentials). The database's -wal and -shm files are SQLite's siblings of the
// database (WAL mode). The baseline backup is relative to the home directory of the machine
// the model server runs on, so it is shown as ~/...
func (c *Config) ResolvedPaths() map[string]string {
	paths := map[string]string{
		"results_root":    c.ResultsRoot,
		"baseline_backup": "~/" + c.Machine.Backup,
		"states_seed_dir": c.States.SeedDir,
	}
	if c.IsStateless() { // it has neither
		delete(paths, "results_root")
		delete(paths, "baseline_backup")
	}
	if c.PostgresDB() {
		paths["db"] = redactDSN(c.DB)
	} else {
		paths["db"], paths["db_wal"], paths["db_shm"] = c.DB, c.DB+"-wal", c.DB+"-shm"
	}
	return paths
}

// PostgresDB reports whether db names a PostgreSQL database instead of a SQLite file.
func (c *Config) PostgresDB() bool {
	return strings.HasPrefix(c.DB, "postgres://") || strings.HasPrefix(c.DB, "postgresql://")
}

// redactDSN leaves the server and the database of a postgres:// URL: its user, password and
// parameters are not shown.
func redactDSN(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return "postgres://"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

// StateDir is the directory for files beside the database: the SQLite file's, or the data
// directory when the database is PostgreSQL. Nothing creates it before a file is written.
func (c *Config) StateDir() string {
	if c.PostgresDB() {
		return DataDir()
	}
	return filepath.Dir(c.DB)
}

// NoModelServer reports whether the machine runs no model server at all: baseline.manage is
// false and no engine is configured. Such a machine (storage, builds, a cluster member that only
// takes builds and holds) needs no server block, unit hash or tool.
// A node without local workloads (local_workloads: false) never runs one.
func (c *Config) NoModelServer() bool {
	return !c.AllowsLocalWorkloads() || (!c.ManagesBaseline() && len(c.Engines) == 0)
}

// ManagesBaseline reports whether the daemon owns the baseline server and its unit.
// Unset, it is true unless the node runs no local workloads (local_workloads: false).
func (c *Config) ManagesBaseline() bool {
	if c.Baseline.Manage == nil {
		return c.AllowsLocalWorkloads()
	}
	return *c.Baseline.Manage
}

// AdoptsUnlabeled reports whether containers without an instance label may be this daemon's.
func (c *Config) AdoptsUnlabeled() bool {
	return c.Machine.AdoptUnlabeled == nil || *c.Machine.AdoptUnlabeled
}

func (c *Config) MetricsEnabled() bool { return c.Metrics.Enabled == nil || *c.Metrics.Enabled }

var machineName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// ValidMachineName reports whether s is a usable machine.name.
func ValidMachineName(s string) bool { return machineName.MatchString(s) }

// resourceSettings is the resources block as the domain takes it.
func (c *Config) resourceSettings() map[string]*domain.ResourceSettings {
	if len(c.Resources) == 0 {
		return nil
	}
	out := make(map[string]*domain.ResourceSettings, len(c.Resources))
	for name, r := range c.Resources {
		out[name] = r.Settings(name)
	}
	return out
}

// ResourceWarnings lists what is allowed but probably not meant in the resources block: a
// wait that ends before its wake command may.
func (c *Config) ResourceWarnings() []string {
	var out []string
	names := make([]string, 0, len(c.Resources))
	for name := range c.Resources {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		r := c.Resources[name]
		if len(r.Wake) > 0 && r.ReadyTimeoutMin > 0 && r.ReadyTimeoutMin*60 < r.WakeTimeoutS {
			out = append(out, fmt.Sprintf("resources.%s: ready_timeout_min (%d min) is shorter than wake_timeout_s (%d s): a wait ends before the wake command may", name, r.ReadyTimeoutMin, r.WakeTimeoutS))
		}
	}
	return out
}

// BothRolesInfo says, for a daemon that is both a head (an engine with a worker part, a peer in
// peers.list) and a peripheral (a worker engine, accept_workers_from), which rule keeps the two
// machines from holding each other's lanes. It is information, not a warning: the setup is
// supported. Empty for a daemon with one role.
func (c *Config) BothRolesInfo() []string {
	if len(c.Peers.AcceptWorkersFrom) == 0 || len(c.Peers.List) == 0 {
		return nil
	}
	var worker, head bool
	for _, e := range c.Engines {
		worker = worker || e.Role == domain.EngineRoleWorker
		head = head || e.Role != domain.EngineRoleWorker && e.Worker != nil
	}
	if !worker || !head {
		return nil
	}
	return []string{"this daemon is both a head and a peripheral: a peer's lease that arrives after a two-machine job of its own asked for its worker waits for that job, and requests within 3 s of each other are ordered by machine.name (the first name waits), so the two machines never hold each other's lanes (README, \"Both roles on both machines\"); machine.name must differ between the two machines"}
}

// AuthWarnings lists what is allowed but probably not meant in the auth block: an OIDC
// subject_claim that users can choose at many identity providers. Such subjects are
// qualified as "oidc:<value>" so they never match an agent or peer, but a user could still
// take another person's name.
func (c *Config) AuthWarnings() []string {
	if c.Auth == nil || c.Auth.OIDC == nil || !c.Auth.OIDC.Enabled {
		return nil
	}
	claim := strings.TrimSpace(c.Auth.OIDC.SubjectClaim)
	if !slices.Contains(auth.UserChosenSubjectClaims, claim) {
		return nil
	}
	return []string{fmt.Sprintf("auth.oidc.subject_claim %q is a claim users can often choose or change: a user may take another person's name; prefer \"sub\" (the provider's own ID). Policy rules name these users as \"%s<%s>\"", claim, auth.OIDCIdentityPrefix, claim)}
}

// PeerWarnings lists what is allowed but probably not meant in peers.list.
func (c *Config) PeerWarnings() []string {
	return c.selectorWarnings()
}

// selectorWarnings: an engine whose worker.peer_selector matches no peer of peers.list that has
// a link, going by the labels of peers.list alone (a peer's own labels are read from its queue
// when the lease is asked for, so this is a warning and not an error).
func (c *Config) selectorWarnings() []string {
	keys := make([]string, 0, len(c.Engines))
	for key := range c.Engines {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out []string
	for _, key := range keys {
		e := c.Engines[key]
		if e == nil || e.Worker == nil || e.Worker.PeerSelector == "" {
			continue
		}
		sel, err := labels.Parse(e.Worker.PeerSelector)
		if err != nil {
			continue // Validate reports it
		}
		n := 0
		for _, p := range c.Peers.List {
			if p.Link != "" && sel.Matches(labels.Set(p.Labels)) {
				n++
			}
		}
		if n == 0 {
			out = append(out, fmt.Sprintf("engines.%s: worker.peer_selector %q matches no peer of peers.list that has a link, going by the labels in peers.list; a lease fails with worker_no_peer unless a peer reports labels that match", key, e.Worker.PeerSelector))
		}
	}
	return out
}

var kindNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// validateUsage checks the usage block: the zone, the kinds and their tools, the numbers
// and the energy probe.
func (c *Config) validateUsage() error {
	u := &c.Usage
	if _, err := time.LoadLocation(u.Timezone); err != nil || u.Timezone == "Local" { // "" is UTC
		return errors.New("config: usage.timezone: an IANA zone name such as UTC or Europe/Berlin")
	}
	names := make([]string, 0, len(u.Kinds))
	for name := range u.Kinds {
		names = append(names, name)
	}
	sort.Strings(names)
	owner := map[string]string{}
	for _, name := range names {
		switch {
		case name == domain.KindOther || name == domain.KindVerify:
			return errors.New("config: usage.kinds." + name + ": the name is reserved (a job may still set it as its kind)")
		case !kindNameRE.MatchString(name):
			return errors.New("config: usage.kinds." + name + ": the name is lower case letters, digits and '_', starting with a letter, at most 32 characters")
		}
		for _, tool := range u.Kinds[name] {
			if _, ok := c.Tools[tool]; !ok {
				return errors.New("config: usage.kinds." + name + ": " + strconv.Quote(tool) + " is not a tool of the allowlist")
			}
			if prev, dup := owner[tool]; dup {
				return errors.New("config: usage.kinds: the tool " + strconv.Quote(tool) + " is listed under both " + prev + " and " + name)
			}
			owner[tool] = name
		}
	}
	if u.IdleAlertMinutes < 0 || u.IdleAlertMinutes > 10080 {
		return errors.New("config: usage.idle_alert_minutes: a number of minutes from 1 to 10080, or 0 to turn the alert off")
	}
	// a struct that leaves a number 0 means its default; one written as 0 in the file is -1 here
	if u.HeartbeatSeconds < 0 || u.HeartbeatSeconds > 3600 {
		return errors.New("config: usage.heartbeat_seconds: a number of seconds from 1 to 3600")
	}
	if u.EnergyProbeTimeoutS < 0 || u.EnergyProbeTimeoutS > 120 {
		return errors.New("config: usage.energy_probe_timeout_s: a number of seconds from 1 to 120")
	}
	if u.EnergySampleMinutes < 0 || u.EnergySampleMinutes > 30 {
		return errors.New("config: usage.energy_sample_minutes: a number of minutes from 1 to 30")
	}
	if len(u.EnergyProbe) > 0 {
		if !filepath.IsAbs(u.EnergyProbe[0]) {
			return errors.New("config: usage.energy_probe: the program (the first element) must be an absolute path; there is no shell")
		}
		for _, a := range u.EnergyProbe {
			if a == "" {
				return errors.New("config: usage.energy_probe: no element may be empty")
			}
		}
	}
	return nil
}

// UsageToolKinds is the tool -> kind map the ledger labels job time with.
func (c *Config) UsageToolKinds() map[string]string {
	out := map[string]string{}
	for kind, tools := range c.Usage.Kinds {
		for _, t := range tools {
			out[t] = kind
		}
	}
	return out
}

// UsageKindNames lists the kind names the configuration defines, sorted.
func (c *Config) UsageKindNames() []string {
	out := make([]string, 0, len(c.Usage.Kinds))
	for k := range c.Usage.Kinds {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// validateResources checks the resources block and every tool's requires.
func (c *Config) validateResources() error {
	names := make([]string, 0, len(c.Resources))
	for name := range c.Resources {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !domain.ValidResourceName(name) {
			return errors.New("config: resources." + name + ": the name is lower case letters, digits, '_' and '-', starting with a letter, at most 32 characters")
		}
		if err := c.Resources[name].Settings(name).Validate(); err != nil {
			return errors.New("config: resources." + name + "." + err.Error())
		}
	}
	tools := make([]string, 0, len(c.Tools))
	for name := range c.Tools {
		tools = append(tools, name)
	}
	sort.Strings(tools)
	for _, name := range tools {
		seen := map[string]bool{}
		for _, r := range c.Tools[name].Requires {
			if _, ok := c.Resources[r]; !ok {
				return errors.New("config: tools." + name + ".requires: " + strconv.Quote(r) + " is not defined in resources")
			}
			if seen[r] {
				return errors.New("config: tools." + name + ".requires: " + strconv.Quote(r) + " is listed twice")
			}
			seen[r] = true
		}
	}
	return nil
}

// OutputLimits are the outputs block's numbers with the defaults filled in (a Config built
// in code and not loaded may leave them 0).
func (c *Config) OutputLimits() (maxBytes int64, tailLines, followers int, idle time.Duration) {
	pick := func(v, def int) int {
		if v == 0 {
			return def
		}
		return v
	}
	o := c.Outputs
	return int64(pick(o.MaxReadBytes, 1<<20)), pick(o.MaxTailLines, 2000), pick(o.MaxFollowers, 4), time.Duration(pick(o.FollowIdleSeconds, 60)) * time.Second
}

// validateOutputs checks the outputs block's numbers (0 is the default, see OutputLimits).
// ValidationRule is one entry of validation.rules.
type ValidationRule struct {
	Expr    string `koanf:"expr"`
	Message string `koanf:"message"`
}

// ExprLimits are the limits of expressions, with the defaults filled in.
func (c *Config) ExprLimits() domain.ExprLimits {
	return domain.ExprLimits{MaxLength: c.Expressions.MaxLength, Cost: c.Expressions.Cost}.WithDefaults()
}

// Rules returns validation.rules as the domain's rules.
func (c *Config) Rules() []domain.ValidationRule {
	out := make([]domain.ValidationRule, len(c.Validation.Rules))
	for i, r := range c.Validation.Rules {
		out[i] = domain.ValidationRule{Expr: r.Expr, Message: r.Message}
	}
	return out
}

func (c *Config) validateExpressions() error {
	if c.Expressions.MaxLength != 0 && (c.Expressions.MaxLength < 20 || c.Expressions.MaxLength > 10000) {
		return errors.New("config: expressions.max_length: a number from 20 to 10000")
	}
	if c.Expressions.Cost != 0 && (c.Expressions.Cost < 100 || c.Expressions.Cost > 10_000_000) {
		return errors.New("config: expressions.cost: a number from 100 to 10000000")
	}
	if len(c.Validation.Rules) > 50 {
		return errors.New("config: validation.rules: at most 50 rules")
	}
	for i, r := range c.Validation.Rules {
		switch {
		case strings.TrimSpace(r.Expr) == "":
			return fmt.Errorf("config: validation.rules[%d].expr: a CEL expression over job", i)
		case strings.TrimSpace(r.Message) == "" || len(r.Message) > 200:
			return fmt.Errorf("config: validation.rules[%d].message: the text a refused job is given, 1 to 200 characters", i)
		}
	}
	return nil
}

// CheckExpressions compiles every validation rule with x, which type-checks it; the error
// names the rule and the position in its text.
func (c *Config) CheckExpressions(x domain.Expressions) error {
	for i, r := range c.Validation.Rules {
		if err := x.Check(domain.ExprRule, r.Expr); err != nil {
			return fmt.Errorf("config: validation.rules[%d].expr: %w", i, err)
		}
	}
	return nil
}

func (c *Config) validateOutputs() error {
	o := c.Outputs
	switch {
	case o.MaxReadBytes < 0 || o.MaxReadBytes > 64<<20:
		return errors.New("config: outputs.max_read_bytes: a number from 1 to 67108864")
	case o.MaxTailLines < 0 || o.MaxTailLines > 100000:
		return errors.New("config: outputs.max_tail_lines: a number from 1 to 100000")
	case o.MaxFollowers < 0 || o.MaxFollowers > 32:
		return errors.New("config: outputs.max_followers: a number from 1 to 32")
	case o.FollowIdleSeconds < 0 || (o.FollowIdleSeconds != 0 && o.FollowIdleSeconds < 5) || o.FollowIdleSeconds > 3600:
		return errors.New("config: outputs.follow_idle_seconds: a number from 5 to 3600")
	}
	return nil
}

func (c *Config) validateAuth() error {
	if c.Auth == nil {
		return nil
	}
	if c.Auth.OIDC != nil && c.Auth.OIDC.Enabled {
		if strings.TrimSpace(c.Auth.OIDC.IssuerURL) == "" {
			return errors.New("config: auth.oidc.issuer_url is required when oidc is enabled")
		}
		if strings.TrimSpace(c.Auth.OIDC.Audience) == "" {
			return errors.New("config: auth.oidc.audience is required when oidc is enabled")
		}
	}
	if c.Auth.MTLS != nil && c.Auth.MTLS.Enabled {
		if strings.TrimSpace(c.Auth.MTLS.CAFile) == "" || strings.TrimSpace(c.Auth.MTLS.CertFile) == "" || strings.TrimSpace(c.Auth.MTLS.KeyFile) == "" {
			return errors.New("config: auth.mtls requires ca_file, cert_file, and key_file")
		}
	}
	if strings.TrimSpace(c.Auth.PolicyFile) != "" {
		if _, err := auth.LoadPolicyFile(c.Auth.PolicyFile); err != nil {
			return fmt.Errorf("config: auth.policy_file: %w", err)
		}
	}
	if strings.TrimSpace(c.Auth.PeerTokenFile) != "" {
		if _, err := c.ResolvePeerToken(); err != nil {
			return fmt.Errorf("config: auth.peer_token_file: %w", err)
		}
	}
	return nil
}

// ResolvePeerToken returns the shared daemon-to-daemon peer token from auth.peer_token_file,
// auth.peer_token, or the NEXUS_PEER_TOKEN environment variable.
func (c *Config) ResolvePeerToken() (string, error) {
	if c != nil && c.Auth != nil {
		if f := strings.TrimSpace(c.Auth.PeerTokenFile); f != "" {
			return auth.LoadPeerTokenFile(Expand(f))
		}
		if t := strings.TrimSpace(c.Auth.PeerToken); t != "" {
			return t, nil
		}
	}
	if env := strings.TrimSpace(os.Getenv("NEXUS_PEER_TOKEN")); env != "" {
		return env, nil
	}
	return "", nil
}

// validPublicURL: empty, or an absolute http(s) URL with no query, fragment or user part.
func validPublicURL(s string) bool {
	if s == "" {
		return true
	}
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.RawQuery == "" && u.Fragment == "" && u.User == nil
}

// renamed maps configuration keys that were renamed to their new names. Load refuses an old
// key rather than ignoring it, so a host upgraded without moving the setting fails loudly.
var renamed = map[string]string{
	"interactive.away_borrow_memory_gib": "interactive.lend_memory_gib",
}

// renamedKeys returns an error naming every renamed key set in k (file or environment) and
// the key that replaces it.
func renamedKeys(k *koanf.Koanf) error {
	var bad []string
	for old, repl := range renamed {
		if k.Exists(old) {
			bad = append(bad, fmt.Sprintf("%s.%s was renamed to %s.%s", Section, old, Section, repl))
		}
	}
	if len(bad) == 0 {
		return nil
	}
	sort.Strings(bad)
	return fmt.Errorf("config: %s: move the value to the new key", strings.Join(bad, "; "))
}
