package config

import (
	"os"
	"strings"
	"testing"
)

const buildDoc = `
tools:
  some_tool:
    argv: [python3]
memory:
  capacity_gib: 120
  reserved_gib: 8
  baseline_gib: 40
  pools: {builds: 48}
builds:
  workspace_root: /dev/shm/nexus-builds
  slots: 2
  serve_artifacts: true
  quiet_lanes: [main]
  profiles:
    rust-release:
      repos: {tool-a: "https://git.example.org/team/tool-a.git"}
      repo_patterns: ['^https://git\.example\.org/team/[a-z0-9-]+\.git$']
      refs: ['^main$']
      params:
        package: {values: [cli, server], default: cli}
        features: {pattern: '^[a-z0-9_,-]{0,200}$', default: ""}
      steps:
        - {name: compile, argv: [cargo, build, --release, --locked, "--features={features}", -p, "{package}"]}
      env: {CARGO_TARGET_DIR: "{workspace}/target"}
      artifacts: ["target/release/{package}"]
      memory_gib: 24
      cpu_weight: 20
`

// The builds and memory blocks: the defaults, the policy, and a valid configuration.
func TestBuildsLoadAndPolicy(t *testing.T) {
	c := validCfg(load(t, buildDoc))
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatalf("a valid configuration: %v", err)
	}
	p := c.Policy()
	b := p.Builds
	if b == nil || b.Slots != 2 || !b.KeepWorkspaces || b.RetentionDays != 7 || b.MaxArtifactsGiB != 50 || !b.ServeArtifacts || b.WorkspaceRoot != "/dev/shm/nexus-builds" {
		t.Fatalf("builds: %+v", b)
	}
	prof := b.Profiles["rust-release"]
	if prof.MemoryGiB != 24 || prof.TimeoutMin != 120 || prof.CPUWeight != "20" || prof.IOWeight != 10 || prof.MaxArtifactMiB != 2048 ||
		prof.MaxJobArtifactsMiB != 4096 || *prof.Params["features"].Default != "" || prof.Steps[0].Argv[4] != "--features={features}" {
		t.Errorf("profile: %+v", prof)
	}
	if prof.Preemptible {
		t.Error("a profile is preemptible by default")
	}
	if pr := validCfg(load(t, strings.Replace(buildDoc, "memory_gib: 24", "memory_gib: 24\n      preemptible: true", 1))).Policy().Builds.Profiles["rust-release"]; !pr.Preemptible {
		t.Error("preemptible: true")
	}
	m := p.Memory
	if m.Usable() != 112 || m.BaselineGiB != 40 || m.BuildsPool != 48 || m.ModelsPool != 0 {
		t.Errorf("memory: %+v", m)
	}
	// without the blocks nothing is on
	plain := validCfg(load(t, "tools:\n  some_tool:\n    argv: [python3]\n"))
	if pp := plain.Policy(); pp.Builds != nil || pp.Memory != nil {
		t.Error("builds or memory on without their blocks")
	}
}

// What config check refuses in the builds and memory blocks.
func TestBuildsValidate(t *testing.T) {
	cases := map[string]struct{ from, to, want string }{
		"no memory block":    {"memory:\n  capacity_gib: 120\n  reserved_gib: 8\n  baseline_gib: 40\n  pools: {builds: 48}\n", "", "a memory block"},
		"relative root":      {"/dev/shm/nexus-builds", "shm/builds", "builds.workspace_root"},
		"slots":              {"slots: 2", "slots: 9", "builds.slots"},
		"quiet lane":         {"quiet_lanes: [main]", "quiet_lanes: [build]", "builds.quiet_lanes"},
		"reserved":           {"reserved_gib: 8", "reserved_gib: 120", "memory.reserved_gib"},
		"pool":               {"pools: {builds: 48}", "pools: {builds: 200}", "memory.pools.builds"},
		"claim over pool":    {"memory_gib: 24", "memory_gib: 64", "memory_gib"},
		"profile name":       {"rust-release:", "Rust:", "builds.profiles.Rust"},
		"placeholder":        {`"{package}"]}`, `"{target}"]}`, "{target}"},
		"tool name with @":   {"some_tool:", "\"@build\":", "may not start with '@'"},
		"no profiles":        {"  profiles:\n", "  profiles: {}\n  old:\n", "at least one build profile"},
		"unanchored pattern": {`'^main$'`, `'main'`, "anchored"},
		"retries":            {"memory_gib: 24", "memory_gib: 24\n      retries: 9", "retries: 0 to 5"},
	}
	for name, c := range cases {
		doc := strings.Replace(buildDoc, c.from, c.to, 1)
		if name == "no profiles" {
			doc = buildDoc[:strings.Index(buildDoc, "  profiles:")] + "  profiles: {}\n"
		}
		err := validCfg(load(t, doc)).Validate("config.yaml")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// config check warns when the baseline server claims more than the models pool: jobs on it
// would run as without claims. Without the pool, or with a baseline that fits, it says nothing.
func TestMemoryWarnings(t *testing.T) {
	c := validCfg(load(t, strings.Replace(buildDoc, "pools: {builds: 48}", "pools: {models: 32, builds: 48}", 1)))
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatal(err)
	}
	w := c.MemoryWarnings()
	if len(w) != 1 || w[0] != "memory.baseline_gib: claim 40 GiB exceeds the models pool of 32 GiB (memory.pools.models): not enforced for jobs on the baseline server, which run as without claims" {
		t.Errorf("baseline over the models pool: %q", w)
	}
	if w := validCfg(load(t, buildDoc)).MemoryWarnings(); len(w) != 0 {
		t.Errorf("a baseline that fits: %q", w)
	}
	if w := validCfg(load(t, strings.Replace(buildDoc, "pools: {builds: 48}", "pools: {models: 64, builds: 48}", 1))).MemoryWarnings(); len(w) != 0 {
		t.Errorf("a baseline within the models pool: %q", w)
	}
}

func TestBuildsValidate_SandboxAndAllow(t *testing.T) {
	validSandbox := strings.Replace(buildDoc, "memory_gib: 24",
		"memory_gib: 24\n      image: localhost/android-builder:1\n      runtime: podman\n      isolation: sandbox\n      allow: [\"192.168.241.2:8781\"]", 1)
	if err := validCfg(load(t, validSandbox)).Validate("config.yaml"); err != nil {
		t.Fatalf("valid sandbox profile rejected: %v", err)
	}

	cases := map[string]struct{ from, to, want string }{
		"bad isolation":         {"isolation: sandbox", "isolation: magic", "must be none or sandbox"},
		"sandbox needs image":   {"image: localhost/android-builder:1\n      runtime: podman\n      ", "", "sandbox requires image"},
		"sandbox no hostname":   {`allow: ["192.168.241.2:8781"]`, `allow: ["cache.internal:8781"]`, "hostnames disallowed"},
		"sandbox wrong runtime": {"runtime: podman", "runtime: kata", "supported only with podman"},
	}
	for name, tc := range cases {
		doc := strings.Replace(validSandbox, tc.from, tc.to, 1)
		err := validCfg(load(t, doc)).Validate("config.yaml")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got err=%v want substring %q", name, err, tc.want)
		}
	}
}

// devices, capabilities and network of a container profile: read into the policy, and what
// config check refuses.
func TestBuildsDevicesCapabilitiesNetwork(t *testing.T) {
	gpu := strings.Replace(buildDoc, "memory_gib: 24",
		"memory_gib: 24\n      image: localhost/render:1\n      devices: [GPU]\n      capabilities: [gpu.nvidia, \"cdi:nvidia.com/gpu\"]\n      network: none", 1)
	c := validCfg(load(t, gpu))
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatalf("a valid GPU profile: %v", err)
	}
	prof := c.Policy().Builds.Profiles["rust-release"]
	if len(prof.Devices) != 1 || prof.Devices[0] != "gpu" || len(prof.Capabilities) != 2 || prof.Capabilities[1] != "cdi:nvidia.com/gpu" || prof.Network != "none" {
		t.Errorf("profile: devices %v capabilities %v network %q", prof.Devices, prof.Capabilities, prof.Network)
	}
	if p := validCfg(load(t, buildDoc)).Policy().Builds.Profiles["rust-release"]; len(p.Devices) != 0 || len(p.Capabilities) != 0 || p.Network != "" {
		t.Errorf("an existing profile gained settings: %+v", p)
	}

	cases := map[string]struct{ from, to, want string }{
		"devices need image":   {"image: localhost/render:1\n      ", "", "image is required when devices"},
		"unknown device":       {"devices: [GPU]", "devices: [tpu]", "devices[0]"},
		"unknown network":      {"network: none", "network: host", "network:"},
		"bad capability":       {"gpu.nvidia,", "\"bad cap\",", "capabilities[0]"},
		"kata devices":         {"image: localhost/render:1", "image: localhost/render:1\n      runtime: kata", "not supported with runtime kata"},
		"none with sandbox":    {"devices: [GPU]", "devices: [GPU]\n      isolation: sandbox", "mutually exclusive"},
		"kata network nothing": {"devices: [GPU]\n", "runtime: kata\n", "network: none is not supported with runtime kata"},
	}
	for name, tc := range cases {
		doc := strings.Replace(gpu, tc.from, tc.to, 1)
		err := validCfg(load(t, doc)).Validate("config.yaml")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got err=%v want substring %q", name, err, tc.want)
		}
	}
}

// An image profile under containerd or kata needs runner.step_launch: container, so its step
// never runs on the host; podman profiles run with any step launch; config check refuses an
// unknown runtime.
func TestBuildsImageRuntimeNeedsContainerSteps(t *testing.T) {
	withRuntime := func(rt string) string {
		return strings.Replace(buildDoc, "memory_gib: 24", "memory_gib: 24\n      image: localhost/builder:1\n      runtime: "+rt, 1)
	}
	for _, rt := range []string{"containerd", "kata"} {
		for _, launch := range []string{"auto", "systemd", "detached", "child"} {
			c := validCfg(load(t, withRuntime(rt)))
			c.Runner.StepLaunch = launch
			err := c.Validate("config.yaml")
			if err == nil || !strings.Contains(err.Error(), "builds.profiles.rust-release.runtime") ||
				!strings.Contains(err.Error(), "runner.step_launch: container") || !strings.Contains(err.Error(), `"`+launch+`"`) {
				t.Errorf("%s with step_launch %s: %v", rt, launch, err)
			}
		}
		c := validCfg(load(t, withRuntime(rt)))
		c.Runner.StepLaunch = "container"
		c.Runner.DefaultImage = "localhost/default:1"
		if err := c.Validate("config.yaml"); err != nil {
			t.Errorf("%s with step_launch container: %v", rt, err)
		}
	}
	for _, launch := range []string{"auto", "systemd", "detached", "child"} {
		c := validCfg(load(t, withRuntime("podman")))
		c.Runner.StepLaunch = launch
		if err := c.Validate("config.yaml"); err != nil {
			t.Errorf("podman with step_launch %s: %v", launch, err)
		}
	}
	err := validCfg(load(t, withRuntime("firecracker"))).Validate("config.yaml")
	if err == nil || !strings.Contains(err.Error(), "builds.profiles.rust-release.runtime") || !strings.Contains(err.Error(), `"firecracker"`) {
		t.Errorf("unknown runtime: %v", err)
	}
}

// builds.artifact_links: an absolute http(s) origin, a key file, and a bounded TTL.
func TestBuildsArtifactLinks(t *testing.T) {
	ok := "quiet_lanes: [main]\n  artifact_links: {origin: \"https://node-a.example:8378/\", key_file: /etc/nexus/link.key, ttl_seconds: 120}"
	c := validCfg(load(t, strings.Replace(buildDoc, "quiet_lanes: [main]", ok, 1)))
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatal(err)
	}
	a := c.Builds.ArtifactLinks
	if a.NormalizedOrigin() != "https://node-a.example:8378" || a.TTL().Seconds() != 120 {
		t.Errorf("artifact links: %+v", a)
	}
	if (&ArtifactLinksConfig{}).TTL().Seconds() != 300 {
		t.Error("default TTL")
	}
	for name, c := range map[string]struct{ block, want string }{
		"relative origin": {`{origin: "/links", key_file: /k}`, "artifact_links.origin"},
		"other scheme":    {`{origin: "ftp://a.example", key_file: /k}`, "artifact_links.origin"},
		"query":           {`{origin: "https://a.example/?x=1", key_file: /k}`, "artifact_links.origin"},
		"user":            {`{origin: "https://u:p@a.example", key_file: /k}`, "artifact_links.origin"},
		"no key":          {`{origin: "https://a.example"}`, "artifact_links.key_file"},
		"ttl":             {`{origin: "https://a.example", key_file: /k, ttl_seconds: 7200}`, "artifact_links.ttl_seconds"},
	} {
		doc := strings.Replace(buildDoc, "quiet_lanes: [main]", "quiet_lanes: [main]\n  artifact_links: "+c.block, 1)
		if err := validCfg(load(t, doc)).Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestArtifactLinksLoadKey(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/k"
	if err := os.WriteFile(p, []byte(strings.Repeat("s", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if k, err := (&ArtifactLinksConfig{KeyFile: p}).LoadKey(); err != nil || len(k) != 32 {
		t.Errorf("key: %d %v", len(k), err)
	}
	if err := os.WriteFile(p, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (&ArtifactLinksConfig{KeyFile: p}).LoadKey(); err == nil {
		t.Error("a short key loads")
	}
}
