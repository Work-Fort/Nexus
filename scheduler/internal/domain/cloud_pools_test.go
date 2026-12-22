// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"encoding/json"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

const testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func testPoolJSON() string {
	return `{"burst":{"account":"main","provider":"aws-batch","max_concurrent":4,"max_job_minutes":120,
"limits":{"vcpus":16,"memory_gib":64,"gpus":0,"disk_gib":100},
"image_prefixes":["registry.example.com/team/"],"secret_ref_prefixes":["arn:aws:secretsmanager:"],
"stager_image":"registry.example.com/team/stager@` + testDigest + `",
"staging":{"kind":"s3","bucket":"b","prefix":"nexus/"},
"aws_batch":{"job_queue":"q","platform":"fargate"}}}`
}

func testPools(t *testing.T) CloudPools {
	t.Helper()
	ps, err := ParseCloudPools(json.RawMessage(testPoolJSON()))
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func TestParseCloudPoolsDefaultsAndValidate(t *testing.T) {
	ps := testPools(t)
	p := ps["burst"]
	if p.MaxQueueMinutes != 30 || p.Architectures[0] != "amd64" || p.PollSeconds != 10 || p.AdoptWaitSeconds != 180 || p.Staging.URLTTLMin != 240 {
		t.Fatalf("defaults not applied: %+v", p)
	}
	if err := p.Validate("burst"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCloudPools(json.RawMessage(`{"x":{"unknown":1}}`)); err == nil {
		t.Fatal("unknown key accepted")
	}
	if ps, err := ParseCloudPools(nil); err != nil || len(ps) != 0 {
		t.Fatal("empty section must parse to no pools")
	}
}

func TestCloudPoolValidateRefusals(t *testing.T) {
	cases := map[string]func(p *CloudPool){
		"provider":        func(p *CloudPool) { p.Provider = "gcp" },
		"concurrency":     func(p *CloudPool) { p.MaxConcurrent = 0 },
		"concurrency257":  func(p *CloudPool) { p.MaxConcurrent = 257 },
		"job minutes":     func(p *CloudPool) { p.MaxJobMinutes = 0 },
		"queue minutes":   func(p *CloudPool) { p.MaxQueueMinutes = 5 },
		"limits":          func(p *CloudPool) { p.Limits.VCPUs = 0 },
		"prefixes":        func(p *CloudPool) { p.ImagePrefixes = nil },
		"stager tag":      func(p *CloudPool) { p.StagerImage = "registry.example.com/team/stager:latest" },
		"budget no price": func(p *CloudPool) { p.DailyBudget = 10 },
		"gpus no class":   func(p *CloudPool) { p.Limits.GPUs = 1 },
		"device class":    func(p *CloudPool) { p.DeviceClasses = []string{"npu"} },
		"arch":            func(p *CloudPool) { p.Architectures = []string{"riscv"} },
		"no batch":        func(p *CloudPool) { p.AWSBatch = nil },
		"platform":        func(p *CloudPool) { p.AWSBatch.Platform = "lambda" },
		"account":         func(p *CloudPool) { p.Account = "Main!" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			p := testPools(t)["burst"]
			mut(p)
			if err := p.Validate("burst"); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if err := testPools(t)["burst"].Validate("Bad_Name"); err == nil {
		t.Fatal("bad pool name accepted")
	}
}

func cloudProfile() *BuildProfile {
	return &BuildProfile{Name: "shard", Repos: map[string]string{"r": "https://git.example.com/r.git"}, Runtime: "cloud:burst", Image: "registry.example.com/team/tool@" + testDigest,
		Steps: []BuildStep{{Name: "t", Argv: []string{"make"}}}, Artifacts: []string{"out/*"},
		MaxArtifactMiB: 2048, MaxJobArtifactsMiB: 4096, MemoryGiB: 8, TimeoutMin: 60, CPUWeight: "idle", IOWeight: 100}
}

func TestCloudProfileFitsPool(t *testing.T) {
	pool := testPools(t)["burst"]
	if err := cloudProfile().Check(); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCloudProfile(cloudProfile(), "burst", pool); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(p *BuildProfile){
		"tag":         func(p *BuildProfile) { p.Image = "registry.example.com/team/tool:1" },
		"prefix":      func(p *BuildProfile) { p.Image = "other.example.com/x@" + testDigest },
		"localhost":   func(p *BuildProfile) { p.Image = "localhost:5000/team/tool@" + testDigest },
		"loopback":    func(p *BuildProfile) { p.Image = "127.0.0.1:5000/team/tool@" + testDigest },
		"no registry": func(p *BuildProfile) { p.Image = "team/tool@" + testDigest },
		"memory":      func(p *BuildProfile) { p.MemoryGiB = 65 },
		"cpus":        func(p *BuildProfile) { p.CPUs = 17 },
		"disk":        func(p *BuildProfile) { p.DiskGiB = 101 },
		"gpus":        func(p *BuildProfile) { p.GPUs = 1 },
		"timeout":     func(p *BuildProfile) { p.TimeoutMin = 121 },
		"arch":        func(p *BuildProfile) { p.Arch = "arm64" },
		"artifacts":   func(p *BuildProfile) { p.MaxJobArtifactsMiB = 8192 },
		"secret":      func(p *BuildProfile) { p.Secrets = map[string]string{"TOKEN": "plain"} },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			p := cloudProfile()
			mut(p)
			if err := ValidateCloudProfile(p, "burst", pool); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if err := ValidateCloudProfile(cloudProfile(), "missing", nil); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing pool: %v", err)
	}
	ok := cloudProfile()
	ok.Secrets = map[string]string{"TOKEN": "arn:aws:secretsmanager:x"}
	if err := ValidateCloudProfile(ok, "burst", pool); err != nil {
		t.Fatal(err)
	}
}

func TestCloudProfileShapeRefusals(t *testing.T) {
	cases := map[string]func(p *BuildProfile){
		"volumes":     func(p *BuildProfile) { p.Volumes = []string{"/a:/b"} },
		"isolation":   func(p *BuildProfile) { p.Isolation = "sandbox" },
		"allow":       func(p *BuildProfile) { p.Allow = []string{"x"} },
		"caps":        func(p *BuildProfile) { p.Capabilities = []string{"vcan"} },
		"network":     func(p *BuildProfile) { p.Network = "none" },
		"rdma":        func(p *BuildProfile) { p.Devices = []rootdomain.DeviceClass{"rdma"} },
		"preemptible": func(p *BuildProfile) { p.Preemptible = true },
		"pool name":   func(p *BuildProfile) { p.Runtime = "cloud:Bad" },
		"arch":        func(p *BuildProfile) { p.Arch = "sparc" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			p := cloudProfile()
			mut(p)
			if err := p.Check(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	local := cloudProfile()
	local.Runtime = "podman"
	local.CPUs = 2
	if err := local.Check(); err == nil {
		t.Fatal("cloud key on a local runtime accepted")
	}
}

func TestCloudCPUsDerived(t *testing.T) {
	pool := &CloudPool{Limits: CloudPoolLimits{VCPUs: 4}}
	for _, c := range []struct{ mem, cpus, want int }{{1, 0, 1}, {8, 0, 2}, {9, 0, 3}, {64, 0, 4}, {8, 3, 3}} {
		if got := CloudCPUs(&BuildProfile{MemoryGiB: c.mem, CPUs: c.cpus}, pool); got != c.want {
			t.Errorf("mem %d cpus %d: got %d want %d", c.mem, c.cpus, got, c.want)
		}
	}
}
