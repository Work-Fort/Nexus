package domain_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

const commitA = "0123456789abcdef0123456789abcdef01234567"

// buildPolicy is the test policy with builds on: the test profile "app" claiming 8 GiB, on a
// machine of 64 GiB with 4 reserved.
func buildPolicy() *domain.Policy {
	p := testkit.Policy(8080)
	p.Builds = &domain.BuildSettings{WorkspaceRoot: "/dev/shm/lsb", Slots: 2, QuietLanes: []string{domain.LaneMain},
		Profiles: map[string]*domain.BuildProfile{"app": testkit.BuildProfile("/srv/git/demo.git", 8)}}
	p.Memory = &domain.MemorySettings{CapacityGiB: 64, ReservedGiB: 4, BaselineGiB: 20}
	return p
}

func parseBuild(t *testing.T, p *domain.Policy, doc string) (*domain.JobSpec, []string) {
	t.Helper()
	spec, err := domain.ParseJob([]byte(doc), p)
	if err == nil {
		return spec, nil
	}
	var ve *domain.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("not a validation error: %v", err)
	}
	return nil, ve.Problems
}

// A build job: the lane, the kind, the steps from the profile, the parameters' defaults, the
// claim and the time limit from the profile.
func TestBuildJobParses(t *testing.T) {
	p := buildPolicy()
	spec, problems := parseBuild(t, p, `{"owner":"agent","build":{"profile":"app","repo":"demo","ref":"`+commitA+`","params":{"package":"server"}}}`)
	if problems != nil {
		t.Fatal(problems)
	}
	eq(t, "lane", spec.LaneName(), domain.LaneBuild)
	eq(t, "kind", spec.Kind, domain.KindBuild)
	eq(t, "url", spec.Build.URL, "/srv/git/demo.git")
	eq(t, "params", spec.Build.Params["package"]+"/"+spec.Build.Params["features"], "server/")
	eq(t, "claim", spec.Build.MemoryGiB, 8)
	eq(t, "timeout", spec.Guards.StepTimeoutMin, 10.0)
	var names []string
	for i, st := range spec.Steps {
		names = append(names, domain.StepName(i, st))
	}
	eq(t, "steps", strings.Join(names, " "), "01-fetch 02-compile 03-check")
	eq(t, "server", spec.Server.Any, true)
	eq(t, "quiet", spec.Quiet, false)
	eq(t, "repo key", spec.Build.RepoKey(), "demo")

	// a URL the patterns allow, a ref name the refs allow, a shorter time limit
	spec, problems = parseBuild(t, p, `{"owner":"agent","lane":"build","build":{"profile":"app","url":"https://git.example.org/team/tool-a.git","ref":"release/1.2","timeout_min":5}}`)
	if problems != nil {
		t.Fatal(problems)
	}
	eq(t, "timeout", spec.Guards.JobTimeoutMin, 5.0)
	if !strings.HasPrefix(spec.Build.RepoKey(), "u-") || spec.Build.FromRepos() {
		t.Errorf("a URL's repo key: %q", spec.Build.RepoKey())
	}
}

// What a build job cannot give, and what is not a build job's: every attempt to reach git or
// the commands with something unchecked is refused.
func TestBuildJobRefusals(t *testing.T) {
	p := buildPolicy()
	doc := func(build string) string { return `{"owner":"agent","build":` + build + `}` }
	cases := map[string]string{
		"no builds block":        "", // with a policy without builds
		"unknown profile":        doc(`{"profile":"other","repo":"demo","ref":"main"}`),
		"repo and url":           doc(`{"profile":"app","repo":"demo","url":"https://git.example.org/team/a.git","ref":"main"}`),
		"neither repo nor url":   doc(`{"profile":"app","ref":"main"}`),
		"unknown repo":           doc(`{"profile":"app","repo":"other","ref":"main"}`),
		"url not allowed":        doc(`{"profile":"app","url":"https://git.example.com/team/a.git","ref":"main"}`),
		"url ext transport":      doc(`{"profile":"app","url":"ext::sh -c touch% /tmp/x","ref":"main"}`),
		"url file":               doc(`{"profile":"app","url":"file:///srv/git/demo.git","ref":"main"}`),
		"url local path":         doc(`{"profile":"app","url":"/srv/git/demo.git","ref":"main"}`),
		"url option":             doc(`{"profile":"app","url":"--upload-pack=touch /tmp/x","ref":"main"}`),
		"url dotdot":             doc(`{"profile":"app","url":"https://git.example.org/team/../x.git","ref":"main"}`),
		"url space":              doc(`{"profile":"app","url":"https://git.example.org/team/a b.git","ref":"main"}`),
		"url scp form":           doc(`{"profile":"app","url":"git@git.example.org:team/a.git","ref":"main"}`),
		"ref option":             doc(`{"profile":"app","repo":"demo","ref":"--upload-pack=x"}`),
		"ref not allowed":        doc(`{"profile":"app","repo":"demo","ref":"feature/x"}`),
		"ref dotdot":             doc(`{"profile":"app","repo":"demo","ref":"release/1..2"}`),
		"ref space":              doc(`{"profile":"app","repo":"demo","ref":"main extra"}`),
		"ref url":                doc(`{"profile":"app","repo":"demo","ref":"https://example.org/x"}`),
		"ref short commit":       doc(`{"profile":"app","repo":"demo","ref":"0123456"}`),
		"param unknown":          doc(`{"profile":"app","repo":"demo","ref":"main","params":{"target":"x"}}`),
		"param value not listed": doc(`{"profile":"app","repo":"demo","ref":"main","params":{"package":"daemon"}}`),
		"param option":           doc(`{"profile":"app","repo":"demo","ref":"main","params":{"features":"-Zunstable"}}`),
		"param space":            doc(`{"profile":"app","repo":"demo","ref":"main","params":{"features":"a b"}}`),
		"param semicolon":        doc(`{"profile":"app","repo":"demo","ref":"main","params":{"features":"a;rm"}}`),
		"param placeholder":      doc(`{"profile":"app","repo":"demo","ref":"main","params":{"features":"{workspace}"}}`),
		"timeout over profile":   doc(`{"profile":"app","repo":"demo","ref":"main","timeout_min":11}`),
		"unknown build key":      doc(`{"profile":"app","repo":"demo","ref":"main","argv":["sh"]}`),
		"steps":                  `{"owner":"agent","steps":[{"tool":"fake","args":["exp1"]}],"build":{"profile":"app","repo":"demo","ref":"main"}}`,
		"server":                 `{"owner":"agent","server":"baseline","build":{"profile":"app","repo":"demo","ref":"main"}}`,
		"guards":                 `{"owner":"agent","guards":{"min_mem_available_gib":1},"build":{"profile":"app","repo":"demo","ref":"main"}}`,
		"quiet build":            `{"owner":"agent","quiet":true,"build":{"profile":"app","repo":"demo","ref":"main"}}`,
		"lane build, no block":   `{"owner":"agent","lane":"build","steps":[{"tool":"fake","args":["exp1"]}]}`,
	}
	for name, d := range cases {
		pol := p
		if name == "no builds block" {
			pol = testkit.Policy(8080)
			d = doc(`{"profile":"app","repo":"demo","ref":"main"}`)
		}
		if spec, problems := parseBuild(t, pol, d); spec != nil || len(problems) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	// a claim over the machine's memory or the builds pool
	p.Memory.BuildsPool = 6
	if _, problems := parseBuild(t, p, doc(`{"profile":"app","repo":"demo","ref":"main"}`)); len(problems) != 1 || !strings.Contains(problems[0], "builds pool") {
		t.Errorf("over the builds pool: %v", problems)
	}
}

// quiet: given, or the default of the lane from builds.quiet_lanes.
func TestQuietField(t *testing.T) {
	p := buildPolicy()
	main := `{"owner":"o","steps":[{"tool":"fake","args":["exp1"]}]`
	for doc, want := range map[string]bool{
		main + `}`:               true, // main is in quiet_lanes
		main + `,"quiet":false}`: false,
		`{"owner":"o","lane":"background","steps":[{"tool":"fetch","args":["exp1"]}]}`:              false,
		`{"owner":"o","lane":"background","quiet":true,"steps":[{"tool":"fetch","args":["exp1"]}]}`: true,
	} {
		spec, problems := parseBuild(t, p, doc)
		if problems != nil {
			t.Fatalf("%s: %v", doc, problems)
		}
		eq(t, doc, spec.Quiet, want)
	}
	if _, problems := parseBuild(t, p, main+`,"quiet":"yes"}`); len(problems) == 0 {
		t.Error("quiet: a string was accepted")
	}
	// without builds a job is not quiet unless it says so
	spec, _ := parseBuild(t, testkit.Policy(8080), main+`}`)
	eq(t, "no builds: quiet", spec.Quiet, false)
}

// A profile's own checks: placeholders, names, patterns, globs, numbers.
func TestBuildProfileCheck(t *testing.T) {
	if err := testkit.BuildProfile("/srv/git/demo.git", 8).Check(); err != nil {
		t.Fatalf("the test profile: %v", err)
	}
	bad := map[string]func(p *domain.BuildProfile){
		"no repos":            func(p *domain.BuildProfile) { p.Repos, p.RepoPatterns = nil, nil },
		"unanchored pattern":  func(p *domain.BuildProfile) { p.RepoPatterns = []string{`git\.example\.org`} },
		"unknown placeholder": func(p *domain.BuildProfile) { p.Steps[0].Argv = append(p.Steps[0].Argv, "{target}") },
		"placeholder command": func(p *domain.BuildProfile) { p.Steps[0].Argv[0] = "{workspace}/run" },
		"step named fetch":    func(p *domain.BuildProfile) { p.Steps[0].Name = "fetch" },
		"duplicate step":      func(p *domain.BuildProfile) { p.Steps[1].Name = p.Steps[0].Name },
		"absolute glob":       func(p *domain.BuildProfile) { p.Artifacts = []string{"/etc/passwd"} },
		"dotdot glob":         func(p *domain.BuildProfile) { p.Artifacts = []string{"target/../../x"} },
		"no claim":            func(p *domain.BuildProfile) { p.MemoryGiB = 0 },
		"relative wrapper":    func(p *domain.BuildProfile) { p.Wrapper = []string{"bwrap"} },
		"cpu weight":          func(p *domain.BuildProfile) { p.CPUWeight = "low" },
		"param both": func(p *domain.BuildProfile) {
			p.Params["package"] = domain.BuildParam{Pattern: "^a$", Values: []string{"a"}}
		},
		"param reserved name": func(p *domain.BuildProfile) { p.Params["workspace"] = domain.BuildParam{Pattern: "^a$"} },
		"bad default": func(p *domain.BuildProfile) {
			d := "daemon"
			p.Params["package"] = domain.BuildParam{Values: []string{"cli"}, Default: &d}
		},
		"value with option":          func(p *domain.BuildProfile) { p.Params["package"] = domain.BuildParam{Values: []string{"--all"}} },
		"env placeholder":            func(p *domain.BuildProfile) { p.Env["X"] = "{nope}" },
		"repo url with option":       func(p *domain.BuildProfile) { p.Repos["demo"] = "--upload-pack=x" },
		"devices without image":      func(p *domain.BuildProfile) { p.Devices = []rootdomain.DeviceClass{rootdomain.DeviceClassGPU} },
		"capabilities without image": func(p *domain.BuildProfile) { p.Capabilities = []string{"gpu.amd"} },
		"network without image":      func(p *domain.BuildProfile) { p.Network = "none" },
		"unknown device class": func(p *domain.BuildProfile) {
			p.Wrapper, p.Image, p.Devices = nil, "img", []rootdomain.DeviceClass{"tpu"}
		},
		"unknown network": func(p *domain.BuildProfile) { p.Wrapper, p.Image, p.Network = nil, "img", "host" },
		"none and sandbox": func(p *domain.BuildProfile) {
			p.Wrapper, p.Image, p.Network, p.Isolation = nil, "img", "none", "sandbox"
		},
		"kata devices": func(p *domain.BuildProfile) {
			p.Wrapper, p.Image, p.Runtime, p.Devices = nil, "img", "kata", []rootdomain.DeviceClass{rootdomain.DeviceClassGPU}
		},
		"kata none": func(p *domain.BuildProfile) { p.Wrapper, p.Image, p.Runtime, p.Network = nil, "img", "kata", "none" },
	}
	for name, edit := range bad {
		p := testkit.BuildProfile("/srv/git/demo.git", 8)
		edit(p)
		if p.Check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A profile's devices and capabilities join the job's own (once each), so placement and a
// member's refusal see them.
func TestBuildJobTakesTheProfilesHardware(t *testing.T) {
	p := buildPolicy()
	prof := p.Builds.Profiles["app"]
	prof.Wrapper, prof.Image = nil, "localhost/render:1"
	prof.Devices = []rootdomain.DeviceClass{rootdomain.DeviceClassGPU}
	prof.Capabilities = []string{"gpu.nvidia", "cuda"}
	if err := prof.Check(); err != nil {
		t.Fatal(err)
	}
	spec, problems := parseBuild(t, p, `{"owner":"agent","capabilities":["cuda","nvenc"],"build":{"profile":"app","repo":"demo","ref":"`+commitA+`"}}`)
	if problems != nil {
		t.Fatal(problems)
	}
	if len(spec.DeviceClasses) != 1 || spec.DeviceClasses[0] != rootdomain.DeviceClassGPU {
		t.Errorf("device classes: %v", spec.DeviceClasses)
	}
	eq(t, "capabilities", strings.Join(spec.Capabilities, ","), "cuda,nvenc,gpu.nvidia")
}

// Placeholders are replaced inside one argument; nothing else is split or interpreted.
func TestExpandBuild(t *testing.T) {
	b := &domain.BuildSpec{Ref: "main", Params: map[string]string{"package": "cli"}}
	vals := domain.BuildValues(b, "/ws/app", commitA, "/res/j/artifacts")
	eq(t, "word", domain.ExpandBuild("--features={package},x {workspace}", vals), "--features=cli,x /ws/app")
	eq(t, "unknown stays", domain.ExpandBuild("{nope}", vals), "{nope}")
	eq(t, "commit", domain.ExpandBuild("{commit}", vals), commitA)
}

// The job format lists the profiles without their commands, environment or wrapper.
func TestBuildFormat(t *testing.T) {
	p := buildPolicy()
	p.Builds.Profiles["app"].Wrapper = []string{"/usr/bin/bwrap"}
	b, _ := json.Marshal(domain.DescribeFormat(p))
	s := string(b)
	if !strings.Contains(s, `"builds":[{"name":"app"`) || strings.Contains(s, "fake_build.py") || strings.Contains(s, "bwrap") || strings.Contains(s, "CARGO_TARGET_DIR") {
		t.Errorf("format: %s", s[strings.Index(s, `"builds"`):])
	}
	b, _ = json.Marshal(domain.DescribeFormat(testkit.Policy(8080)))
	if strings.Contains(string(b), `"builds":`) {
		t.Error("builds listed without a builds block")
	}
}

func eq[T comparable](t *testing.T, what string, got, want T) {
	t.Helper()
	if got != want {
		t.Errorf("%s: got %v, want %v", what, got, want)
	}
}

// CheckStepLaunch refuses an image under containerd or kata unless steps are launched in
// containers, and leaves podman images and profiles without an image alone; Check refuses a
// runtime it does not know.
func TestBuildProfileCheckStepLaunch(t *testing.T) {
	for _, rt := range []string{"containerd", "kata"} {
		p := &domain.BuildProfile{Image: "localhost/builder:1", Runtime: rt}
		for _, launch := range []string{"auto", "systemd", "detached", "child", ""} {
			err := p.CheckStepLaunch(launch)
			if err == nil || !strings.Contains(err.Error(), "runner.step_launch: container") {
				t.Errorf("%s with %q: %v", rt, launch, err)
			}
		}
		if err := p.CheckStepLaunch(domain.StepLaunchContainer); err != nil {
			t.Errorf("%s with container: %v", rt, err)
		}
	}
	for _, p := range []*domain.BuildProfile{{Image: "localhost/builder:1"}, {Image: "localhost/builder:1", Runtime: "podman"}, {Wrapper: []string{"/usr/bin/env"}}} {
		if err := p.CheckStepLaunch("systemd"); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	p := &domain.BuildProfile{Repos: map[string]string{"demo": "https://git.example.org/demo.git"}, Image: "localhost/builder:1", Runtime: "firecracker",
		Steps: []domain.BuildStep{{Name: "compile", Argv: []string{"make"}}}}
	if err := p.Check(); err == nil || !strings.Contains(err.Error(), `runtime: must be one of podman, containerd, kata or cloud:<pool> (got "firecracker")`) {
		t.Errorf("unknown runtime: %v", err)
	}
}
