// SPDX-License-Identifier: Apache-2.0
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/v2"
	"github.com/spf13/pflag"
)

const (
	EnvPrefix                   = "NEXUS"
	ConfigFileName              = "config"
	ConfigType                  = "yaml"
	DefaultListenAddr           = "127.0.0.1:8377"
	DefaultSocketPath           = "/run/containerd/containerd.sock"
	DefaultRuntime              = "io.containerd.runc.v2"
	DefaultNamespace            = "nexus"
	DefaultAgentImage           = "docker.io/library/alpine:latest"
	DefaultCNIBinDir            = "/opt/cni/bin"
	DefaultNetSubnet            = "172.16.0.0/12"
	DefaultBridgeName           = "nexus0"
	DefaultNetNSHelper          = "nexus-netns"
	DefaultCNIExecBin           = "nexus-cni-exec"
	DefaultDrivesDir            = "" // empty = auto-detect ($XDG_STATE_HOME/nexus/drives)
	DefaultQuotaHelper          = "nexus-quota"
	DefaultBtrfsHelper          = "nexus-btrfs"
	DefaultSecretsHelper        = "nexus-secrets"
	DefaultVMLogger             = "nexus-vm-logger"
	DefaultVMMKiller            = "nexus-vmm-kill"
	DefaultIsolatedNetNSHelper  = "nexus-isolated-netns"
	DefaultIsolatedVerifyHelper = "nexus-isolated-verify"
	DefaultSnapshotter          = "" // empty = overlayfs; root_size needs btrfs, see README "Snapshotter"
	DefaultCoreDNSBin           = "coredns"
	DefaultDNSHelper            = "nexus-dns"
	DefaultNFTHelper            = "nexus-nft"
	DefaultDNSLoopback          = "127.0.0.100"
	DefaultDNSDomains           = "nexus"
	DefaultNodeExporterPath     = "node_exporter" // resolved via PATH; install:local puts it in ~/.local/bin
	DefaultMetricsPort          = 9100
	DefaultKataKernelVersion    = "6.19.6"
	// DefaultMinShmFree is the free /dev/shm a Kata VM needs to be created or
	// started: auto = min(2 GiB, 10% of /dev/shm).
	DefaultMinShmFree = "auto"
	// DefaultImportMaxSize caps the body of an archive import over the API.
	DefaultImportMaxSize = "1Ti"
	// DefaultMinHostMemFree is the host's MemAvailable a VM needs to start.
	DefaultMinHostMemFree = "2Gi"
)

// Paths holds XDG-compliant directory paths.
type Paths struct {
	ConfigDir string
	StateDir  string
}

var GlobalPaths *Paths

var (
	cfgMu    sync.RWMutex
	kInst    = koanf.New(".")
	flagSets []*pflag.FlagSet
)

func init() {
	GlobalPaths = GetPaths()
	Init()
}

// GetPaths returns XDG-compliant directory paths.
func GetPaths() *Paths {
	configHome := os.Getenv("XDG_CONFIG_HOME")
	if configHome == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: failed to get home directory: %v\n", err)
			os.Exit(1)
		}
		configHome = filepath.Join(home, ".config")
	}

	stateHome := os.Getenv("XDG_STATE_HOME")
	if stateHome == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: failed to get home directory: %v\n", err)
			os.Exit(1)
		}
		stateHome = filepath.Join(home, ".local", "state")
	}

	return &Paths{
		ConfigDir: filepath.Join(configHome, "nexus"),
		StateDir:  filepath.Join(stateHome, "nexus"),
	}
}

// InitDirs creates all necessary directories.
func InitDirs() error {
	dirs := []string{
		GlobalPaths.ConfigDir,
		GlobalPaths.StateDir,
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("create directory %s: %w", dir, err)
		}
	}
	return nil
}

// Reset clears loaded configuration and bound flag sets (primarily for tests).
func Reset() {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	kInst = koanf.New(".")
	flagSets = nil
}

// Init initializes defaults and environment bindings via knadh/koanf/v2.
func Init() {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	kInst = koanf.New(".")
	applyDefaultsLocked(kInst)
	_ = loadEnvLocked(kInst)
}

func applyDefaultsLocked(k *koanf.Koanf) {
	defaults := map[string]any{
		"vm-enabled":              true,
		"listen":                  DefaultListenAddr,
		"log-level":               "debug",
		"containerd-socket":       DefaultSocketPath,
		"runtime":                 DefaultRuntime,
		"namespace":               DefaultNamespace,
		"agent-image":             DefaultAgentImage,
		"cni-bin-dir":             DefaultCNIBinDir,
		"network-subnet":          DefaultNetSubnet,
		"bridge-name":             DefaultBridgeName,
		"network-enabled":         true,
		"netns-helper":            DefaultNetNSHelper,
		"cni-exec-bin":            DefaultCNIExecBin,
		"snapshotter":             DefaultSnapshotter,
		"drives-dir":              DefaultDrivesDir,
		"quota-helper":            DefaultQuotaHelper,
		"btrfs-helper":            DefaultBtrfsHelper,
		"secrets-helper":          DefaultSecretsHelper,
		"secrets-allow-swap":      false,
		"vm-logger":               DefaultVMLogger,
		"vmm-killer":              DefaultVMMKiller,
		"isolated-netns-helper":   DefaultIsolatedNetNSHelper,
		"isolated-verify-helper":  DefaultIsolatedVerifyHelper,
		"isolated-netns-root":     "",
		"dns-enabled":             true,
		"coredns-bin":             DefaultCoreDNSBin,
		"dns-helper":              DefaultDNSHelper,
		"nft-helper":              DefaultNFTHelper,
		"vpn-provider":            "",
		"vpn-helper":              "",
		"vpn-socket":              "",
		"vpn-interface":           "",
		"vpn-control-url":         "",
		"dns-loopback":            DefaultDNSLoopback,
		"dns-domains":             DefaultDNSDomains,
		"node-exporter-path":      DefaultNodeExporterPath,
		"kata-kernel-version":     DefaultKataKernelVersion,
		"min-shm-free":            DefaultMinShmFree,
		"min-host-mem-free":       DefaultMinHostMemFree,
		"max-kata-shm-ratio":      0.0,
		"import-max-size":         DefaultImportMaxSize,
		"spool-dir":               "",
		"network-auto-migrate":    true,
		"vm-detach-on-shutdown":   true,
		"vm-root-check":           "warn",
		"host-share-start-check":  "warn",
		"devices-allow-dangerous": []string{},
		"cold-drives-dir":         "",
		"cold-drives-cooldown":    "24h",
		// Host-local drive credentials (drive_credential_api.proto).
		"enrollment.hive-url":        "",
		"enrollment.client-cert":     "",
		"enrollment.client-key":      "",
		"enrollment.ca-cert":         "",
		"enrollment.node-id":         "",
		"enrollment.shared-certs":    []string{},
		"enrollment.renew-interval":  "10m",
		"cold-drives-compress":       true,
		"cold-drives-offload":        true,
		"cold-drives-scan-interval":  "5m",
		"cold-drives-max-concurrent": 1,
		"metrics.listen-port":        DefaultMetricsPort,
		"metrics.collectors": []string{
			"cpu", "meminfo", "diskstats", "filesystem", "loadavg", "netdev",
		},
	}
	for key, val := range defaults {
		_ = k.Set(key, val)
	}
}

func loadEnvLocked(k *koanf.Koanf) error {
	prefix := EnvPrefix + "_"
	return k.Load(env.Provider(prefix, ".", func(s string) string {
		if strings.HasPrefix(s, EnvPrefix+"_SCHEDULER__") || s == EnvPrefix+"_SCHEDULER" {
			return ""
		}
		trimmed := strings.ToLower(strings.TrimPrefix(s, prefix))
		trimmed = strings.ReplaceAll(trimmed, "__", ".")
		trimmed = strings.ReplaceAll(trimmed, "_", "-")
		return trimmed
	}), nil)
}

func setNestedMap(k *koanf.Koanf, prefix string, m map[string]any) {
	for key, val := range m {
		full := key
		if prefix != "" {
			full = prefix + "." + key
		}
		if sub, ok := val.(map[string]any); ok {
			setNestedMap(k, full, sub)
			continue
		}
		_ = k.Set(full, val)
	}
}

// LoadConfig reads the config file if present: path, or config.yaml in the config directory
// when path is empty. The file's scheduler: section is ignored so VM keys stay isolated.
func LoadConfig(path string) error {
	target := path
	if target == "" && GlobalPaths != nil {
		target = filepath.Join(GlobalPaths.ConfigDir, ConfigFileName+"."+ConfigType)
	}

	cfgMu.Lock()
	defer cfgMu.Unlock()

	kInst = koanf.New(".")
	applyDefaultsLocked(kInst)

	if target != "" {
		raw, err := os.ReadFile(target)
		if err != nil {
			if !os.IsNotExist(err) {
				return fmt.Errorf("read config: %w", err)
			}
		} else {
			parsed, err := yaml.Parser().Unmarshal(raw)
			if err != nil {
				return fmt.Errorf("read config: %w", err)
			}
			delete(parsed, "scheduler")
			setNestedMap(kInst, "", parsed)
		}
	}

	if err := loadEnvLocked(kInst); err != nil {
		return fmt.Errorf("read config env: %w", err)
	}
	return nil
}

// BindFlags registers a cobra/pflag FlagSet so explicitly changed CLI flags override config/env.
func BindFlags(flags *pflag.FlagSet) error {
	if flags == nil {
		return nil
	}
	cfgMu.Lock()
	defer cfgMu.Unlock()
	for _, existing := range flagSets {
		if existing == flags {
			return nil
		}
	}
	flagSets = append(flagSets, flags)
	return nil
}

// BindFlag preserves single-flag binding ergonomics (equivalent to registering its FlagSet).
func BindFlag(flag *pflag.Flag) error {
	if flag == nil {
		return nil
	}
	cfgMu.Lock()
	defer cfgMu.Unlock()
	fs := pflag.NewFlagSet("single", pflag.ContinueOnError)
	fs.AddFlag(flag)
	flagSets = append(flagSets, fs)
	return nil
}

func changedFlagLocked(key string) (*pflag.Flag, bool) {
	for i := len(flagSets) - 1; i >= 0; i-- {
		if f := flagSets[i].Lookup(key); f != nil && f.Changed {
			return f, true
		}
	}
	return nil, false
}

// GetString returns the effective string value for key.
func GetString(key string) string {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if f, ok := changedFlagLocked(key); ok {
		return f.Value.String()
	}
	return kInst.String(key)
}

// GetBool returns the effective bool value for key.
func GetBool(key string) bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if f, ok := changedFlagLocked(key); ok {
		v, err := strconv.ParseBool(f.Value.String())
		if err == nil {
			return v
		}
	}
	return kInst.Bool(key)
}

// GetInt returns the effective int value for key.
func GetInt(key string) int {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if f, ok := changedFlagLocked(key); ok {
		v, err := strconv.Atoi(f.Value.String())
		if err == nil {
			return v
		}
	}
	return kInst.Int(key)
}

// GetFloat64 returns the effective float64 value for key.
func GetFloat64(key string) float64 {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if f, ok := changedFlagLocked(key); ok {
		if v, err := strconv.ParseFloat(f.Value.String(), 64); err == nil {
			return v
		}
	}
	return kInst.Float64(key)
}

// GetDuration returns the effective time.Duration value for key.
func GetDuration(key string) time.Duration {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if f, ok := changedFlagLocked(key); ok {
		if d, err := time.ParseDuration(f.Value.String()); err == nil {
			return d
		}
	}
	return kInst.Duration(key)
}

// GetStringSlice returns the effective []string value for key.
func GetStringSlice(key string) []string {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if f, ok := changedFlagLocked(key); ok {
		raw := strings.Trim(f.Value.String(), "[]")
		if raw == "" {
			return nil
		}
		parts := strings.Split(raw, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		return parts
	}
	if s := kInst.Strings(key); len(s) > 0 {
		return s
	}
	if raw := strings.TrimSpace(kInst.String(key)); raw != "" {
		parts := strings.Split(raw, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		return parts
	}
	return nil
}

// HostShareConfig declares an operator-allowlisted host path exposed to VMs.
// ReadOnly defaults to true when nil; set read_only: false to allow rw sharing.
type HostShareConfig struct {
	Name          string
	HostPath      string
	ContainerPath string
	AutoAttach    bool
	ReadOnly      *bool
	AllowSubpaths bool // VMs may attach "<name>/<subpath>"
	SubpathsOnly  bool // implies AllowSubpaths; the share's root can't be attached
	Restricted    bool // only callers granted host-share:attach may attach it; not with AutoAttach
}

// DNSForwardConfig declares a split-DNS domain forwarding rule for CoreDNS.
type DNSForwardConfig struct {
	Domain  string
	Servers []string
}

// GetDNSUpstreams returns configured fallback upstream resolvers from dns.upstreams,
// dns_upstreams, dns-upstreams, or the --dns-upstreams CLI flag.
func GetDNSUpstreams() ([]string, error) {
	cfgMu.RLock()
	defer cfgMu.RUnlock()

	var rawValues []string
	seen := make(map[string]struct{})
	appendNormalized := func(items []string) {
		for _, item := range items {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" {
				continue
			}
			if _, ok := seen[trimmed]; ok {
				continue
			}
			seen[trimmed] = struct{}{}
			rawValues = append(rawValues, trimmed)
		}
	}

	if f, ok := changedFlagLocked("dns-upstreams"); ok {
		raw := strings.TrimSpace(strings.Trim(f.Value.String(), "[]"))
		if raw != "" {
			appendNormalized(strings.Split(raw, ","))
		}
		return rawValues, nil
	}

	for _, key := range []string{"dns.upstreams", "dns_upstreams", "dns-upstreams"} {
		if !kInst.Exists(key) {
			continue
		}
		parsed, err := decodeStringList(key, kInst.Get(key))
		if err != nil {
			return nil, err
		}
		appendNormalized(parsed)
	}
	return rawValues, nil
}

// GetDNSForwards returns split-DNS forwarding rules from dns.forwards, dns_forwards, or dns-forwards.
func GetDNSForwards() ([]DNSForwardConfig, error) {
	cfgMu.RLock()
	defer cfgMu.RUnlock()

	var out []DNSForwardConfig
	for _, key := range []string{"dns.forwards", "dns_forwards", "dns-forwards"} {
		if !kInst.Exists(key) {
			continue
		}
		parsed, err := decodeDNSForwards(key, kInst.Get(key))
		if err != nil {
			return nil, err
		}
		out = append(out, parsed...)
	}
	return out, nil
}

func decodeStringList(key string, raw any) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	switch v := raw.(type) {
	case []string:
		out := make([]string, len(v))
		copy(out, v)
		return out, nil
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return nil, nil
		}
		return strings.Split(trimmed, ","), nil
	case []any:
		out := make([]string, 0, len(v))
		for i, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("config %s[%d] must be a string", key, i)
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("config %s must be a list of strings", key)
	}
}

func decodeDNSForwards(key string, raw any) ([]DNSForwardConfig, error) {
	if raw == nil {
		return nil, nil
	}
	if typed, ok := raw.([]DNSForwardConfig); ok {
		return append([]DNSForwardConfig(nil), typed...), nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("config %s must be a list of mappings", key)
	}
	out := make([]DNSForwardConfig, 0, len(items))
	for i, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("config %s[%d] must be a mapping", key, i)
		}
		var fw DNSForwardConfig
		if err := assignShareString(m, "domain", &fw.Domain, key, i); err != nil {
			return nil, err
		}
		field := ""
		if _, exists := m["servers"]; exists {
			field = "servers"
		} else if _, exists := m["upstreams"]; exists {
			field = "upstreams"
		}
		if field != "" {
			servers, err := decodeStringList(fmt.Sprintf("%s[%d].%s", key, i, field), m[field])
			if err != nil {
				return nil, err
			}
			for _, s := range servers {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					fw.Servers = append(fw.Servers, trimmed)
				}
			}
		}
		out = append(out, fw)
	}
	return out, nil
}

// GetHostShares returns all configured operator-allowlisted host shares from host_shares / host-shares.
func GetHostShares() ([]HostShareConfig, error) {
	cfgMu.RLock()
	defer cfgMu.RUnlock()

	var out []HostShareConfig
	for _, key := range []string{"host_shares", "host-shares"} {
		if !kInst.Exists(key) {
			continue
		}
		parsed, err := decodeHostShares(key, kInst.Get(key))
		if err != nil {
			return nil, err
		}
		out = append(out, parsed...)
	}
	return out, nil
}

func decodeHostShares(key string, raw any) ([]HostShareConfig, error) {
	if raw == nil {
		return nil, nil
	}
	if typed, ok := raw.([]HostShareConfig); ok {
		return append([]HostShareConfig(nil), typed...), nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("config %s must be a list of mappings", key)
	}
	out := make([]HostShareConfig, 0, len(items))
	for i, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("config %s[%d] must be a mapping", key, i)
		}
		var sh HostShareConfig
		if err := assignShareString(m, "name", &sh.Name, key, i); err != nil {
			return nil, err
		}
		if err := assignShareStringAlias(m, "host_path", "host-path", &sh.HostPath, key, i); err != nil {
			return nil, err
		}
		if err := assignShareStringAlias(m, "container_path", "container-path", &sh.ContainerPath, key, i); err != nil {
			return nil, err
		}
		if err := assignShareBoolAlias(m, "auto_attach", "auto-attach", &sh.AutoAttach, key, i); err != nil {
			return nil, err
		}
		if err := assignShareBoolPtrAlias(m, "read_only", "read-only", &sh.ReadOnly, key, i); err != nil {
			return nil, err
		}
		if err := assignShareBoolAlias(m, "allow_subpaths", "allow-subpaths", &sh.AllowSubpaths, key, i); err != nil {
			return nil, err
		}
		if err := assignShareBoolAlias(m, "subpaths_only", "subpaths-only", &sh.SubpathsOnly, key, i); err != nil {
			return nil, err
		}
		// "restricted" is one word, so its snake and kebab spellings are the same.
		if err := assignShareBoolAlias(m, "restricted", "restricted", &sh.Restricted, key, i); err != nil {
			return nil, err
		}
		out = append(out, sh)
	}
	return out, nil
}

func assignShareString(m map[string]any, field string, dst *string, root string, idx int) error {
	val, exists := m[field]
	if !exists || val == nil {
		return nil
	}
	s, ok := val.(string)
	if !ok {
		return fmt.Errorf("config %s[%d].%s must be a string", root, idx, field)
	}
	*dst = s
	return nil
}

func assignShareStringAlias(m map[string]any, snake, kebab string, dst *string, root string, idx int) error {
	if err := assignShareString(m, snake, dst, root, idx); err != nil {
		return err
	}
	return assignShareString(m, kebab, dst, root, idx)
}

func assignShareBoolAlias(m map[string]any, snake, kebab string, dst *bool, root string, idx int) error {
	for _, field := range []string{snake, kebab} {
		val, exists := m[field]
		if !exists || val == nil {
			continue
		}
		b, ok := val.(bool)
		if !ok {
			return fmt.Errorf("config %s[%d].%s must be a boolean", root, idx, field)
		}
		*dst = b
	}
	return nil
}

func assignShareBoolPtrAlias(m map[string]any, snake, kebab string, dst **bool, root string, idx int) error {
	for _, field := range []string{snake, kebab} {
		val, exists := m[field]
		if !exists || val == nil {
			continue
		}
		b, ok := val.(bool)
		if !ok {
			return fmt.Errorf("config %s[%d].%s must be a boolean", root, idx, field)
		}
		v := b
		*dst = &v
	}
	return nil
}

// AuthzConfig is the optional external authorization service consulted
// before a remote device lease is granted (the authz: section).
type AuthzConfig struct {
	HiveURL   string
	CAFile    string
	CertFile  string
	KeyFile   string
	TokenFile string
	// InvalidationStreamOff turns off following Hive's authorization feed
	// (authz.invalidation_stream: false). With the feed on (the default when
	// HiveURL is set), leases fail closed whenever the feed is lost.
	InvalidationStreamOff bool
}

// GetAuthzConfig reads the authz: section. Keys may be spelled with '_' (as
// in the config file) or '-' (as environment variables map them, e.g.
// NEXUS_AUTHZ__HIVE_URL). An empty HiveURL means the local trusted mode.
func GetAuthzConfig() AuthzConfig {
	get := sectionGetter("authz")
	return AuthzConfig{
		HiveURL:               get("hive_url"),
		CAFile:                get("ca_file"),
		CertFile:              get("cert_file"),
		KeyFile:               get("key_file"),
		TokenFile:             get("token_file"),
		InvalidationStreamOff: strings.EqualFold(get("invalidation_stream"), "false"),
	}
}

// sectionGetter reads the string keys of a section, spelled with '_' or '-'.
func sectionGetter(section string) func(key string) string {
	return func(key string) string {
		if v := strings.TrimSpace(GetString(section + "." + key)); v != "" {
			return v
		}
		return strings.TrimSpace(GetString(section + "." + strings.ReplaceAll(key, "_", "-")))
	}
}

// FlowConfig is the optional Flow service told when a remote device is shared
// with an agent (the flow: section).
type FlowConfig struct {
	URL       string
	CAFile    string
	CertFile  string
	KeyFile   string
	TokenFile string
}

// GetFlowConfig reads the flow: section, with keys spelled as in
// GetAuthzConfig. An empty URL means that nobody is told.
func GetFlowConfig() FlowConfig {
	get := sectionGetter("flow")
	return FlowConfig{URL: get("url"), CAFile: get("ca_file"), CertFile: get("cert_file"), KeyFile: get("key_file"), TokenFile: get("token_file")}
}

// CredentialIssuerProfileConfig is one operator-configured named issuer
// profile for drive credentials (enrollment.issuer-profiles.<name>).
type CredentialIssuerProfileConfig struct {
	Name string
	// Type of issuer. Only "starport" is supported.
	Type        string
	URL         string
	ClientCert  string
	ClientKey   string
	CACert      string
	TrustBundle string
}

// GetCredentialIssuerProfiles returns the named issuer profiles of
// enrollment.issuer-profiles, sorted by name. The default (Hive) issuer is not
// one of them.
func GetCredentialIssuerProfiles() ([]CredentialIssuerProfileConfig, error) {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	const root = "enrollment.issuer-profiles"
	if !kInst.Exists(root) {
		return nil, nil
	}
	names := kInst.MapKeys(root)
	sort.Strings(names)
	out := make([]CredentialIssuerProfileConfig, 0, len(names))
	str := func(name string, keys ...string) string {
		for _, k := range keys {
			if v := kInst.String(root + "." + name + "." + k); v != "" {
				return v
			}
		}
		return ""
	}
	for _, name := range names {
		if strings.TrimSpace(name) != name || name == "" || strings.ContainsAny(name, " \t/") {
			return nil, fmt.Errorf("config %s: invalid profile name %q", root, name)
		}
		p := CredentialIssuerProfileConfig{
			Name: name, Type: str(name, "type"), URL: str(name, "url"),
			ClientCert: str(name, "client-cert", "client_cert"), ClientKey: str(name, "client-key", "client_key"),
			CACert: str(name, "ca-cert", "ca_cert"), TrustBundle: str(name, "trust-bundle", "trust_bundle"),
		}
		if p.Type != "starport" {
			return nil, fmt.Errorf("config %s.%s.type: %q is not supported (want \"starport\")", root, name, p.Type)
		}
		out = append(out, p)
	}
	return out, nil
}
