// SPDX-License-Identifier: Apache-2.0
package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/v2"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func defStr(s *string, v string) {
	if *s == "" {
		*s = v
	}
}

func applyEngineDefaults(key string, e *EngineConfig, explicitStop, explicitHealth, explicitHealthPath bool) {
	defStr(&e.Name, strings.ReplaceAll(key, "_", "-"))
	defStr(&e.Unit, "nexus-"+e.Name)
	defStr(&e.Params, domain.ParamsFlags)
	defStr(&e.ModelsMount, domain.MountRoot)
	defStr(&e.ContainerModels, "/models")
	if e.Role != domain.EngineRoleWorker {
		if explicitHealthPath && e.HealthPath == "" && e.HealthCheck == "" {
			e.HealthCheck = domain.HealthCheckTCP
		}
		if !explicitHealthPath && e.HealthCheck != domain.HealthCheckTCP {
			defStr(&e.HealthPath, "/health")
		}
	}
	defStr(&e.ContainerPrefix, domain.DefaultContainerPrefix)
	if !explicitStop && e.StopTimeoutS == 0 {
		e.StopTimeoutS = domain.DefaultStopTimeoutS
	}
	if e.ContainerPort == 0 {
		e.ContainerPort = 8080
	}
	if !explicitHealth && e.HealthTimeoutMin == 0 {
		e.HealthTimeoutMin = 20
	}
}

func applyGPUClocksDefaults(g *GPUClocksConfig, raw map[string]any) {
	defStr(&g.Driver, "none")
	defStr(&g.External.Sudo, "sudo")
	if _, ok := raw["settle_seconds"]; !ok {
		g.SettleSeconds = 2
	}
	if _, ok := raw["verify_seconds"]; !ok {
		g.VerifySeconds = 10
	}
}

// ValidateBootstrap validates the minimal bootstrap fields required before opening
// SQLite and reconciling DB-backed configuration sections.
func (c *Config) ValidateBootstrap(path string) error {
	if c.Machine.Name != "" && !ValidMachineName(c.Machine.Name) {
		return errors.New("config: machine.name: a short name, letters, digits, dots, dashes and underscores, at most 63 characters, starting with a letter or digit")
	}
	if err := c.ValidateListen(); err != nil {
		return err
	}
	if err := c.CheckStateless(); err != nil {
		return err
	}
	if err := c.Blobs.validate(); err != nil {
		return err
	}
	if path == "" {
		path = Path()
	}
	switch {
	case c.ResultsRoot == "" && !c.IsStateless():
		return missing("results_root", path)
	case !filepath.IsAbs(c.ResultsRoot) && !c.IsStateless():
		return errors.New("config: results_root must be an absolute path (or start with ~/)")
	case !domain.ValidTopic(c.Ntfy.Topic):
		return errors.New("config: ntfy.topic must be a plain topic name")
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
	return nil
}

// ParseToolJSON decodes a DB-stored tool JSON object, accepting both integer nanoseconds
// and duration strings (e.g. "5s") for pause_wait.
func ParseToolJSON(raw json.RawMessage) (Tool, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return Tool{}, fmt.Errorf("tool payload: %w", err)
	}
	var pauseStr string
	if pw, ok := m["pause_wait"].(string); ok {
		pauseStr = pw
		delete(m, "pause_wait")
	}
	norm, err := json.Marshal(m)
	if err != nil {
		return Tool{}, fmt.Errorf("tool payload: %w", err)
	}
	var t Tool
	if err := json.Unmarshal(norm, &t); err != nil {
		return Tool{}, fmt.Errorf("tool payload: %w", err)
	}
	if pauseStr != "" {
		d, err := time.ParseDuration(pauseStr)
		if err != nil {
			return Tool{}, fmt.Errorf("tool pause_wait %q: %w", pauseStr, err)
		}
		t.PauseWait = d
	}
	return t, nil
}

// ParseEngineJSON decodes a DB-stored engine JSON object and fills omitted defaults.
func ParseEngineJSON(key string, raw json.RawMessage) (*EngineConfig, error) {
	var rawMap map[string]any
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		return nil, fmt.Errorf("engine %s payload: %w", key, err)
	}
	var e EngineConfig
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, fmt.Errorf("engine %s payload: %w", key, err)
	}
	_, hasStop := rawMap["stop_timeout_s"]
	_, hasHealth := rawMap["health_timeout_min"]
	_, hasHealthPath := rawMap["health_path"]
	applyEngineDefaults(key, &e, hasStop, hasHealth, hasHealthPath)
	return &e, nil
}

// ParseGPUClocksJSON decodes a DB-stored gpu_clocks JSON object and fills omitted defaults.
func ParseGPUClocksJSON(raw json.RawMessage) (GPUClocksConfig, error) {
	var rawMap map[string]any
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		return GPUClocksConfig{}, fmt.Errorf("gpu_clocks payload: %w", err)
	}
	var g GPUClocksConfig
	if err := json.Unmarshal(raw, &g); err != nil {
		return GPUClocksConfig{}, fmt.Errorf("gpu_clocks payload: %w", err)
	}
	applyGPUClocksDefaults(&g, rawMap)
	return g, nil
}

func applyBaselineDefaults(b *BaselineConfig) {
	if b.TotalSlots == 0 {
		b.TotalSlots = 4
	}
	if b.NCtx == 0 {
		b.NCtx = 204800
	}
	defStr(&b.ContainerModels, "/models")
}

func hasNonEmptyBaseline(b BaselineConfig) bool {
	return b.UnitSHA256 != "" || b.Manage != nil ||
		(b.TotalSlots != 0 && b.TotalSlots != 4) ||
		(b.NCtx != 0 && b.NCtx != 204800) ||
		b.ModelsRootHost != "" ||
		(b.ContainerModels != "" && b.ContainerModels != "/models")
}

// OverlayDB reads dynamic configuration sections already present in store and overlays them
// onto cfg without creating or mutating any database entries.
func OverlayDB(ctx context.Context, store domain.ConfigStore, cfg *Config) (overlaid []string, err error) {
	if store == nil || cfg == nil {
		return nil, nil
	}
	overlaid, _, _, err = overlayDBSections(ctx, store, cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Baseline.Manage == nil && cfg.Baseline.UnitSHA256 == "" && cfg.Server.BaseURL == "" {
		managed := false
		cfg.Baseline.Manage = &managed
	}
	return overlaid, nil
}

func overlayDBSections(ctx context.Context, store domain.ConfigStore, cfg *Config) (overlaid []string, hasDBTools, hasDBEngines bool, err error) {
	if dbTools, err := store.ListConfigTools(ctx); err != nil {
		return nil, false, false, err
	} else if len(dbTools) > 0 {
		tools := make(map[string]Tool, len(dbTools))
		for name, raw := range dbTools {
			t, err := ParseToolJSON(raw)
			if err != nil {
				return nil, false, false, fmt.Errorf("config db tool %s: %w", name, err)
			}
			tools[name] = t
		}
		cfg.Tools = tools
		overlaid = append(overlaid, "tools")
		hasDBTools = true
	}

	if dbEngines, err := store.ListConfigEngines(ctx); err != nil {
		return nil, false, false, err
	} else if len(dbEngines) > 0 {
		engines := make(map[string]*EngineConfig, len(dbEngines))
		for key, raw := range dbEngines {
			e, err := ParseEngineJSON(key, raw)
			if err != nil {
				return nil, false, false, fmt.Errorf("config db engine %s: %w", key, err)
			}
			engines[key] = e
		}
		cfg.Engines = engines
		overlaid = append(overlaid, "engines")
		hasDBEngines = true
	}

	if raw, ok, err := store.GetConfigSection(ctx, domain.ConfigSectionCluster); err != nil {
		return nil, false, false, err
	} else if ok {
		var cl ClusterConfig
		if err := json.Unmarshal(raw, &cl); err != nil {
			return nil, false, false, fmt.Errorf("config db cluster: %w", err)
		}
		if len(cl.Links) == 0 && cfg.Cluster != nil && len(cfg.Cluster.Links) > 0 {
			cl.Links = cfg.Cluster.Links
		}
		cfg.Cluster = &cl
		overlaid = append(overlaid, domain.ConfigSectionCluster)
	}

	if raw, ok, err := store.GetConfigSection(ctx, domain.ConfigSectionClusterLinks); err != nil {
		return nil, false, false, err
	} else if ok {
		var links []ClusterPairConfig
		if err := json.Unmarshal(raw, &links); err != nil {
			return nil, false, false, fmt.Errorf("config db cluster_links: %w", err)
		}
		if cfg.Cluster == nil {
			cfg.Cluster = &ClusterConfig{}
		}
		cfg.Cluster.Links = links
		overlaid = append(overlaid, domain.ConfigSectionClusterLinks)
	}

	if raw, ok, err := store.GetConfigSection(ctx, domain.ConfigSectionBaseline); err != nil {
		return nil, false, false, err
	} else if ok {
		var base BaselineConfig
		if err := json.Unmarshal(raw, &base); err != nil {
			return nil, false, false, fmt.Errorf("config db baseline: %w", err)
		}
		applyBaselineDefaults(&base)
		cfg.Baseline = base
		overlaid = append(overlaid, domain.ConfigSectionBaseline)
	}

	if raw, ok, err := store.GetConfigSection(ctx, domain.ConfigSectionGPUClocks); err != nil {
		return nil, false, false, err
	} else if ok {
		gpuCfg, err := ParseGPUClocksJSON(raw)
		if err != nil {
			return nil, false, false, fmt.Errorf("config db gpu_clocks: %w", err)
		}
		cfg.GPUClocks = gpuCfg
		overlaid = append(overlaid, domain.ConfigSectionGPUClocks)
	}

	if raw, ok, err := store.GetConfigSection(ctx, domain.ConfigSectionPeers); err != nil {
		return nil, false, false, err
	} else if ok {
		if err := json.Unmarshal(raw, &cfg.Peers); err != nil {
			return nil, false, false, fmt.Errorf("config db peers: %w", err)
		}
		overlaid = append(overlaid, domain.ConfigSectionPeers)
	}

	if raw, ok, err := store.GetConfigSection(ctx, domain.ConfigSectionListen); err != nil {
		return nil, false, false, err
	} else if ok {
		var listen []string
		if err := json.Unmarshal(raw, &listen); err != nil {
			return nil, false, false, fmt.Errorf("config db listen: %w", err)
		}
		if len(listen) > 0 {
			cfg.Listen = listen
		}
		overlaid = append(overlaid, domain.ConfigSectionListen)
	}

	if raw, ok, err := store.GetConfigSection(ctx, domain.ConfigSectionMemory); err != nil {
		return nil, false, false, err
	} else if ok {
		var mem MemoryConfig
		if err := json.Unmarshal(raw, &mem); err != nil {
			return nil, false, false, fmt.Errorf("config db memory: %w", err)
		}
		cfg.Memory = &mem
		overlaid = append(overlaid, domain.ConfigSectionMemory)
	}

	if raw, ok, err := store.GetConfigSection(ctx, domain.ConfigSectionCloudPools); err != nil {
		return nil, false, false, err
	} else if ok {
		if err := parseCloudPoolsInto(cfg, raw); err != nil {
			return nil, false, false, fmt.Errorf("config db %w", err)
		}
		overlaid = append(overlaid, domain.ConfigSectionCloudPools)
	}

	if raw, ok, err := store.GetConfigSection(ctx, domain.ConfigSectionBuilds); err != nil {
		return nil, false, false, err
	} else if ok {
		var builds BuildsConfig
		if err := json.Unmarshal(raw, &builds); err != nil {
			return nil, false, false, fmt.Errorf("config db builds: %w", err)
		}
		if cfg.Builds != nil { // bootstrap-only keys stay the config file's
			builds.AllowedVolumes = cfg.Builds.AllowedVolumes
			builds.DefaultIsolation = cfg.Builds.DefaultIsolation
			builds.DefaultRuntime = cfg.Builds.DefaultRuntime
		}
		cfg.Builds = &builds
		overlaid = append(overlaid, domain.ConfigSectionBuilds)
	}

	return overlaid, hasDBTools, hasDBEngines, nil
}

// ReconcileDB reconciles config.yaml with SQLite-backed dynamic configuration:
// DB entries win on restart when present, while YAML entries seed empty DB tables
// automatically on first boot so existing configs migrate seamlessly.
func ReconcileDB(ctx context.Context, store domain.ConfigStore, cfg *Config, log *slog.Logger) (seeded, overlaid []string, err error) {
	if store == nil || cfg == nil {
		return nil, nil, nil
	}

	overlaid, hasDBTools, hasDBEngines, err := overlayDBSections(ctx, store, cfg)
	if err != nil {
		return nil, nil, err
	}

	if !hasDBTools && len(cfg.Tools) > 0 {
		for name, t := range cfg.Tools {
			raw, err := json.Marshal(t)
			if err != nil {
				return nil, nil, err
			}
			if err := store.PutConfigTool(ctx, name, raw); err != nil {
				return nil, nil, err
			}
		}
		seeded = append(seeded, "tools")
	}

	if !hasDBEngines && len(cfg.Engines) > 0 {
		for key, e := range cfg.Engines {
			raw, err := json.Marshal(e)
			if err != nil {
				return nil, nil, err
			}
			if err := store.PutConfigEngine(ctx, key, raw); err != nil {
				return nil, nil, err
			}
		}
		seeded = append(seeded, "engines")
	}

	hasDBLinks := false
	hasDBBaseline := false
	hasDBGpu := false
	hasDBMemory := false
	hasDBBuilds := false
	for _, s := range overlaid {
		switch s {
		case domain.ConfigSectionClusterLinks:
			hasDBLinks = true
		case domain.ConfigSectionBaseline:
			hasDBBaseline = true
		case domain.ConfigSectionGPUClocks:
			hasDBGpu = true
		case domain.ConfigSectionMemory:
			hasDBMemory = true
		case domain.ConfigSectionBuilds:
			hasDBBuilds = true
		}
	}

	if !hasDBMemory && cfg.Memory != nil {
		b, err := json.Marshal(cfg.Memory)
		if err != nil {
			return nil, nil, err
		}
		if err := store.PutConfigSection(ctx, domain.ConfigSectionMemory, b); err != nil {
			return nil, nil, err
		}
		seeded = append(seeded, domain.ConfigSectionMemory)
	}

	if !hasDBBuilds && cfg.Builds != nil {
		b, err := json.Marshal(cfg.Builds)
		if err != nil {
			return nil, nil, err
		}
		if err := store.PutConfigSection(ctx, domain.ConfigSectionBuilds, b); err != nil {
			return nil, nil, err
		}
		seeded = append(seeded, domain.ConfigSectionBuilds)
	}

	if !hasDBLinks && cfg.Cluster != nil && len(cfg.Cluster.Links) > 0 {
		b, err := json.Marshal(cfg.Cluster.Links)
		if err != nil {
			return nil, nil, err
		}
		if err := store.PutConfigSection(ctx, domain.ConfigSectionClusterLinks, b); err != nil {
			return nil, nil, err
		}
		seeded = append(seeded, domain.ConfigSectionClusterLinks)
	}

	if !hasDBBaseline && hasNonEmptyBaseline(cfg.Baseline) {
		b, err := json.Marshal(cfg.Baseline)
		if err != nil {
			return nil, nil, err
		}
		if err := store.PutConfigSection(ctx, domain.ConfigSectionBaseline, b); err != nil {
			return nil, nil, err
		}
		seeded = append(seeded, domain.ConfigSectionBaseline)
	}

	if !hasDBGpu && cfg.GPUClocks.Driver != "" && cfg.GPUClocks.Driver != "none" {
		b, err := json.Marshal(cfg.GPUClocks)
		if err != nil {
			return nil, nil, err
		}
		if err := store.PutConfigSection(ctx, domain.ConfigSectionGPUClocks, b); err != nil {
			return nil, nil, err
		}
		seeded = append(seeded, domain.ConfigSectionGPUClocks)
	}

	if cfg.Baseline.Manage == nil && cfg.Baseline.UnitSHA256 == "" && cfg.Server.BaseURL == "" {
		managed := false
		cfg.Baseline.Manage = &managed
		if log != nil {
			log.Info("starting in minimal DB-backed bootstrap mode; configure tools/engines/baseline via /v1/config")
		}
	}
	return seeded, overlaid, nil
}

// ValidateSnapshot merges snap onto a shallow copy of bootstrap and runs Config.Validate.
func ValidateSnapshot(bootstrap *Config, snap domain.DBConfigSnapshot) error {
	if bootstrap == nil {
		return nil
	}
	copyCfg := *bootstrap
	if bootstrap.Cluster != nil {
		cl := *bootstrap.Cluster
		copyCfg.Cluster = &cl
	}
	copyCfg.Tools = make(map[string]Tool, len(snap.Tools))
	for k, raw := range snap.Tools {
		t, err := ParseToolJSON(raw)
		if err != nil {
			return err
		}
		copyCfg.Tools[k] = t
	}
	copyCfg.Engines = make(map[string]*EngineConfig, len(snap.Engines))
	for k, raw := range snap.Engines {
		e, err := ParseEngineJSON(k, raw)
		if err != nil {
			return err
		}
		copyCfg.Engines[k] = e
	}
	if len(snap.Cluster) > 0 {
		var cl ClusterConfig
		if err := json.Unmarshal(snap.Cluster, &cl); err != nil {
			return fmt.Errorf("cluster: %w", err)
		}
		if len(cl.Links) == 0 && copyCfg.Cluster != nil && len(copyCfg.Cluster.Links) > 0 {
			cl.Links = copyCfg.Cluster.Links
		}
		copyCfg.Cluster = &cl
	}
	if len(snap.ClusterLinks) > 0 {
		var links []ClusterPairConfig
		if err := json.Unmarshal(snap.ClusterLinks, &links); err != nil {
			return fmt.Errorf("cluster_links: %w", err)
		}
		if copyCfg.Cluster == nil {
			copyCfg.Cluster = &ClusterConfig{}
		}
		copyCfg.Cluster.Links = links
	}
	if len(snap.Baseline) > 0 {
		var base BaselineConfig
		if err := json.Unmarshal(snap.Baseline, &base); err != nil {
			return fmt.Errorf("baseline: %w", err)
		}
		applyBaselineDefaults(&base)
		copyCfg.Baseline = base
	}
	if len(snap.GPUClocks) > 0 {
		g, err := ParseGPUClocksJSON(snap.GPUClocks)
		if err != nil {
			return fmt.Errorf("gpu_clocks: %w", err)
		}
		copyCfg.GPUClocks = g
	}
	if len(snap.Peers) > 0 {
		if err := json.Unmarshal(snap.Peers, &copyCfg.Peers); err != nil {
			return fmt.Errorf("peers: %w", err)
		}
	}
	if len(snap.Listen) > 0 {
		var listen []string
		if err := json.Unmarshal(snap.Listen, &listen); err != nil {
			return fmt.Errorf("listen: %w", err)
		}
		if len(listen) > 0 {
			copyCfg.Listen = listen
		}
	}
	if len(snap.Memory) > 0 {
		var mem MemoryConfig
		if err := json.Unmarshal(snap.Memory, &mem); err != nil {
			return fmt.Errorf("memory: %w", err)
		}
		copyCfg.Memory = &mem
	}
	if len(snap.CloudPools) > 0 {
		if err := parseCloudPoolsInto(&copyCfg, snap.CloudPools); err != nil {
			return err
		}
	}
	if len(snap.Builds) > 0 {
		var builds BuildsConfig
		if err := json.Unmarshal(snap.Builds, &builds); err != nil {
			return fmt.Errorf("builds: %w", err)
		}
		if bootstrap.Builds != nil {
			builds.AllowedVolumes = bootstrap.Builds.AllowedVolumes
			builds.DefaultIsolation = bootstrap.Builds.DefaultIsolation
			builds.DefaultRuntime = bootstrap.Builds.DefaultRuntime
		}
		copyCfg.Builds = &builds
	}
	if copyCfg.Baseline.Manage == nil && copyCfg.Baseline.UnitSHA256 == "" && copyCfg.Server.BaseURL == "" {
		managed := false
		copyCfg.Baseline.Manage = &managed
	}
	return copyCfg.Validate("")
}

type yamlBytesProvider []byte

func (p yamlBytesProvider) ReadBytes() ([]byte, error) { return p, nil }
func (p yamlBytesProvider) Read() (map[string]any, error) {
	return nil, errors.New("raw bytes provider requires a parser")
}

// SnapshotFromYAML extracts DB-backed sections (tools, engines, cluster.links, baseline,
// gpu_clocks) from a full Nexus YAML file or a bare scheduler YAML fragment.
func SnapshotFromYAML(data []byte) (domain.DBConfigSnapshot, error) {
	k := koanf.New(".")
	if err := k.Load(yamlBytesProvider(data), yaml.Parser()); err != nil {
		return domain.DBConfigSnapshot{}, fmt.Errorf("parse yaml: %w", err)
	}
	if k.Exists(Section) {
		k = k.Cut(Section)
	}
	var loaded Config
	if err := k.UnmarshalWithConf("", &loaded, koanf.UnmarshalConf{Tag: "koanf"}); err != nil {
		return domain.DBConfigSnapshot{}, fmt.Errorf("decode config: %w", err)
	}
	snap := domain.DBConfigSnapshot{
		Tools:   map[string]json.RawMessage{},
		Engines: map[string]json.RawMessage{},
	}
	for name, t := range loaded.Tools {
		b, err := json.Marshal(t)
		if err != nil {
			return domain.DBConfigSnapshot{}, err
		}
		snap.Tools[name] = b
	}
	for key, e := range loaded.Engines {
		b, err := json.Marshal(e)
		if err != nil {
			return domain.DBConfigSnapshot{}, err
		}
		snap.Engines[key] = b
	}
	if loaded.Cluster != nil {
		if len(loaded.Cluster.Links) > 0 {
			b, err := json.Marshal(loaded.Cluster.Links)
			if err != nil {
				return domain.DBConfigSnapshot{}, err
			}
			snap.ClusterLinks = b
		}
		if loaded.Cluster.Role != "" || loaded.Cluster.Consensus != nil || len(loaded.Cluster.Members) > 0 || loaded.Cluster.Ephemeral || len(loaded.Cluster.Taints) > 0 || loaded.Cluster.LinkFailover != nil {
			b, err := json.Marshal(loaded.Cluster)
			if err != nil {
				return domain.DBConfigSnapshot{}, err
			}
			snap.Cluster = b
		}
	}
	if len(loaded.Peers.List) > 0 || len(loaded.Peers.AcceptWorkersFrom) > 0 || loaded.Peers.AllowWrite {
		b, err := json.Marshal(loaded.Peers)
		if err != nil {
			return domain.DBConfigSnapshot{}, err
		}
		snap.Peers = b
	}
	if len(loaded.Listen) > 0 && k.Exists("listen") {
		b, err := json.Marshal(loaded.Listen)
		if err != nil {
			return domain.DBConfigSnapshot{}, err
		}
		snap.Listen = b
	}
	if hasNonEmptyBaseline(loaded.Baseline) {
		b, err := json.Marshal(loaded.Baseline)
		if err != nil {
			return domain.DBConfigSnapshot{}, err
		}
		snap.Baseline = b
	}
	if loaded.GPUClocks.Driver != "" && loaded.GPUClocks.Driver != "none" ||
		k.Exists("gpu_clocks.driver") || k.Exists("gpu_clocks.external") {
		b, err := json.Marshal(loaded.GPUClocks)
		if err != nil {
			return domain.DBConfigSnapshot{}, err
		}
		snap.GPUClocks = b
	}
	if loaded.Memory != nil {
		b, err := json.Marshal(loaded.Memory)
		if err != nil {
			return domain.DBConfigSnapshot{}, err
		}
		snap.Memory = b
	}
	if loaded.Builds != nil {
		b, err := json.Marshal(loaded.Builds)
		if err != nil {
			return domain.DBConfigSnapshot{}, err
		}
		snap.Builds = b
	}
	return snap, nil
}
