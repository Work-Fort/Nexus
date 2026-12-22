// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// CloudRuntimePrefix prefixes a build profile runtime that names a cloud pool ("cloud:<pool>").
// It is the runtime port's prefix.
const CloudRuntimePrefix = rootdomain.CloudRuntimePrefix

// ValidCloudName reports whether name is a valid cloud account or pool name: 1 to 32
// characters of [a-z0-9-] (the runtime port's pool name rule).
func ValidCloudName(name string) bool { return rootdomain.ValidateCloudPoolName(name) == nil }

// CloudPoolOfRuntime returns the pool a build profile runtime names, and whether it is a
// cloud runtime at all.
func CloudPoolOfRuntime(runtime string) (string, bool) {
	if !strings.HasPrefix(runtime, CloudRuntimePrefix) {
		return "", false
	}
	return strings.TrimPrefix(runtime, CloudRuntimePrefix), true
}

// CloudPoolLimits are a pool's per-job limits.
type CloudPoolLimits struct {
	VCPUs     int `json:"vcpus"`
	MemoryGiB int `json:"memory_gib"`
	GPUs      int `json:"gpus"`
	DiskGiB   int `json:"disk_gib"`
}

// CloudPoolStaging is where a pool's tasks read their source and write their outputs.
type CloudPoolStaging struct {
	Kind      string `json:"kind"`
	Bucket    string `json:"bucket"`
	Prefix    string `json:"prefix,omitempty"`
	URLTTLMin int    `json:"url_ttl_min,omitempty"`
}

// CloudPoolPrice is an optional price list, for estimates only.
type CloudPoolPrice struct {
	Currency string  `json:"currency"`
	VCPUHour float64 `json:"vcpu_hour"`
	GiBHour  float64 `json:"gib_hour"`
	GPUHour  float64 `json:"gpu_hour"`
}

// CloudPoolAWSBatch holds the AWS Batch provider's settings.
type CloudPoolAWSBatch struct {
	JobQueue         string            `json:"job_queue"`
	Platform         string            `json:"platform"`
	ExecutionRoleARN string            `json:"execution_role_arn,omitempty"`
	JobRoleARN       string            `json:"job_role_arn,omitempty"`
	LogGroup         string            `json:"log_group,omitempty"`
	AssignPublicIP   bool              `json:"assign_public_ip,omitempty"`
	Tags             map[string]string `json:"tags,omitempty"`
}

// CloudPool is one entry of the cloud_pools config section. It holds no credential
// material: an account name, resource names and numbers.
type CloudPool struct {
	Account           string             `json:"account"`
	Provider          string             `json:"provider"`
	MaxConcurrent     int                `json:"max_concurrent"`
	MaxJobMinutes     int                `json:"max_job_minutes"`
	MaxQueueMinutes   int                `json:"max_queue_minutes,omitempty"`
	Limits            CloudPoolLimits    `json:"limits"`
	DeviceClasses     []string           `json:"device_classes,omitempty"`
	Architectures     []string           `json:"architectures,omitempty"`
	ImagePrefixes     []string           `json:"image_prefixes"`
	SecretRefPrefixes []string           `json:"secret_ref_prefixes,omitempty"`
	StagerImage       string             `json:"stager_image"`
	Staging           CloudPoolStaging   `json:"staging"`
	PollSeconds       int                `json:"poll_seconds,omitempty"`
	AdoptWaitSeconds  int                `json:"adopt_wait_seconds,omitempty"`
	Price             *CloudPoolPrice    `json:"price,omitempty"`
	DailyBudget       float64            `json:"daily_budget,omitempty"`
	AWSBatch          *CloudPoolAWSBatch `json:"aws_batch,omitempty"`
}

// CloudPools is the cloud_pools config section: pool name to definition.
type CloudPools map[string]*CloudPool

// ParseCloudPools decodes a cloud_pools section, refusing unknown keys, and applies defaults.
func ParseCloudPools(raw json.RawMessage) (CloudPools, error) {
	out := CloudPools{}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return out, nil
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("cloud_pools: %w", err)
	}
	for _, p := range out {
		if p != nil {
			p.applyDefaults()
		}
	}
	return out, nil
}

func (p *CloudPool) applyDefaults() {
	if p.MaxQueueMinutes == 0 {
		p.MaxQueueMinutes = 30
	}
	if len(p.Architectures) == 0 {
		p.Architectures = []string{"amd64"}
	}
	if p.PollSeconds == 0 {
		p.PollSeconds = 10
	}
	if p.AdoptWaitSeconds == 0 {
		p.AdoptWaitSeconds = 180
	}
	if p.Staging.URLTTLMin == 0 {
		p.Staging.URLTTLMin = 240
	}
}

// Names returns the pool names, sorted.
func (ps CloudPools) Names() []string {
	out := make([]string, 0, len(ps))
	for n := range ps {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Brokered reports whether this node brokers the pool: its account is in the node's bootstrap.
func (p *CloudPool) Brokered(accounts map[string]bool) bool { return accounts[p.Account] }

// DigestPinned reports whether an image reference is pinned by digest.
func DigestPinned(ref string) bool {
	i := strings.LastIndex(ref, "@sha256:")
	if i <= 0 {
		return false
	}
	d := ref[i+len("@sha256:"):]
	if len(d) != 64 {
		return false
	}
	for _, c := range d {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// imageRegistryLocal reports whether an image reference has no registry host, or a
// localhost or loopback one.
func imageRegistryLocal(ref string) bool {
	first, _, ok := strings.Cut(ref, "/")
	if !ok || !(strings.ContainsAny(first, ".:") || first == "localhost") {
		return true
	}
	host := first
	if h, _, err := net.SplitHostPort(first); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// Validate checks one pool definition. accounts names the accounts in this node's
// bootstrap; a pool whose account is not among them is accepted (it may be brokered by
// another node).
func (p *CloudPool) Validate(name string) error {
	if !ValidCloudName(name) {
		return fmt.Errorf("cloud_pools: pool name %q must be 1 to 32 characters of [a-z0-9-]", name)
	}
	pre := "cloud_pools." + name + ": "
	switch {
	case !ValidCloudName(p.Account):
		return fmt.Errorf("%saccount: names a bootstrap account (1 to 32 characters of [a-z0-9-])", pre)
	case p.Provider != "aws-batch":
		return fmt.Errorf("%sprovider: must be aws-batch (got %q)", pre, p.Provider)
	case p.MaxConcurrent < 1 || p.MaxConcurrent > 256:
		return fmt.Errorf("%smax_concurrent: 1 to 256 (required)", pre)
	case p.MaxJobMinutes < 1 || p.MaxJobMinutes > 2880:
		return fmt.Errorf("%smax_job_minutes: 1 to 2880 (required)", pre)
	case p.MaxQueueMinutes < 10 || p.MaxQueueMinutes > 1440:
		return fmt.Errorf("%smax_queue_minutes: 10 to 1440", pre)
	case p.Limits.VCPUs < 1 || p.Limits.MemoryGiB < 1 || p.Limits.GPUs < 0 || p.Limits.DiskGiB < 1:
		return fmt.Errorf("%slimits: vcpus, memory_gib and disk_gib at least 1, gpus at least 0 (required)", pre)
	case len(p.ImagePrefixes) == 0:
		return fmt.Errorf("%simage_prefixes: at least one (required)", pre)
	case !DigestPinned(p.StagerImage):
		return fmt.Errorf("%sstager_image: must be pinned by digest (@sha256:...)", pre)
	case p.Staging.Kind != "s3" || p.Staging.Bucket == "":
		return fmt.Errorf("%sstaging: kind s3 and a bucket (required)", pre)
	case p.Staging.URLTTLMin < 1 || p.Staging.URLTTLMin > 10080:
		return fmt.Errorf("%sstaging.url_ttl_min: 1 to 10080", pre)
	case p.PollSeconds < 1 || p.PollSeconds > 3600:
		return fmt.Errorf("%spoll_seconds: 1 to 3600", pre)
	case p.AdoptWaitSeconds < 1 || p.AdoptWaitSeconds > 3600:
		return fmt.Errorf("%sadopt_wait_seconds: 1 to 3600", pre)
	case p.DailyBudget < 0:
		return fmt.Errorf("%sdaily_budget: 0 (none) or more", pre)
	case p.DailyBudget > 0 && p.Price == nil:
		return fmt.Errorf("%sdaily_budget: needs price", pre)
	}
	for _, d := range p.DeviceClasses {
		if d != "gpu" {
			return fmt.Errorf("%sdevice_classes: only gpu (got %q)", pre, d)
		}
	}
	if p.Limits.GPUs > 0 && !p.hasGPU() {
		return fmt.Errorf("%slimits.gpus: needs device_classes: [gpu]", pre)
	}
	for _, a := range p.Architectures {
		if a != "amd64" && a != "arm64" {
			return fmt.Errorf("%sarchitectures: amd64 or arm64 (got %q)", pre, a)
		}
	}
	for _, ip := range p.ImagePrefixes {
		if strings.TrimSpace(ip) == "" {
			return fmt.Errorf("%simage_prefixes: empty prefix", pre)
		}
	}
	if p.Price != nil && (p.Price.Currency == "" || p.Price.VCPUHour < 0 || p.Price.GiBHour < 0 || p.Price.GPUHour < 0) {
		return fmt.Errorf("%sprice: a currency and non-negative rates", pre)
	}
	if p.AWSBatch == nil || p.AWSBatch.JobQueue == "" {
		return fmt.Errorf("%saws_batch.job_queue: required", pre)
	}
	switch p.AWSBatch.Platform {
	case "fargate", "ec2":
	default:
		return fmt.Errorf("%saws_batch.platform: fargate or ec2 (got %q)", pre, p.AWSBatch.Platform)
	}
	return nil
}

func (p *CloudPool) hasGPU() bool {
	for _, d := range p.DeviceClasses {
		if d == "gpu" {
			return true
		}
	}
	return false
}

// CloudCPUs returns a cloud profile's provider sizing hint: cpus when set, otherwise
// ceil(memory_gib / 4), at least 1, clamped to the pool's limits.vcpus. Nexus never
// schedules CPUs for a cloud job.
func CloudCPUs(p *BuildProfile, pool *CloudPool) int {
	c := p.CPUs
	if c == 0 {
		c = (p.MemoryGiB + 3) / 4
	}
	if c < 1 {
		c = 1
	}
	if pool != nil && pool.Limits.VCPUs > 0 && c > pool.Limits.VCPUs && p.CPUs == 0 {
		c = pool.Limits.VCPUs
	}
	return c
}

// cloudArtifactCapMiB is the most a cloud job may upload through pre-signed staging (7.5).
const cloudArtifactCapMiB = 4096

// ValidateCloudProfile checks a build profile whose runtime is cloud:<pool> against the
// pool's current definition (section 8.1: the pool wins). pool is nil when it does not exist.
func ValidateCloudProfile(p *BuildProfile, poolName string, pool *CloudPool) error {
	if pool == nil {
		return fmt.Errorf("runtime: cloud pool %q does not exist (define it in cloud_pools)", poolName)
	}
	switch {
	case p.Image == "":
		return fmt.Errorf("image: required for a cloud profile")
	case !DigestPinned(p.Image):
		return fmt.Errorf("image: must be pinned by digest (@sha256:...) for a cloud profile")
	case imageRegistryLocal(p.Image):
		return fmt.Errorf("image: a cloud task cannot pull from a local or missing registry host")
	}
	prefixOK := false
	for _, pre := range pool.ImagePrefixes {
		if strings.HasPrefix(p.Image, pre) {
			prefixOK = true
			break
		}
	}
	if !prefixOK {
		return fmt.Errorf("image: must start with one of pool %q's image_prefixes", poolName)
	}
	cpus := CloudCPUs(p, pool)
	switch {
	case cpus > pool.Limits.VCPUs:
		return fmt.Errorf("cpus: %d exceeds pool %q limits.vcpus %d", cpus, poolName, pool.Limits.VCPUs)
	case p.MemoryGiB > pool.Limits.MemoryGiB:
		return fmt.Errorf("memory_gib: %d exceeds pool %q limits.memory_gib %d", p.MemoryGiB, poolName, pool.Limits.MemoryGiB)
	case p.GPUs > pool.Limits.GPUs:
		return fmt.Errorf("gpus: %d exceeds pool %q limits.gpus %d", p.GPUs, poolName, pool.Limits.GPUs)
	case p.cloudDiskGiB() > pool.Limits.DiskGiB:
		return fmt.Errorf("disk_gib: %d exceeds pool %q limits.disk_gib %d", p.cloudDiskGiB(), poolName, pool.Limits.DiskGiB)
	case p.GPUs > 0 && !pool.hasGPU():
		return fmt.Errorf("gpus: pool %q has no device_classes: [gpu]", poolName)
	case p.TimeoutMin > pool.MaxJobMinutes:
		return fmt.Errorf("timeout_min: %d exceeds pool %q max_job_minutes %d", p.TimeoutMin, poolName, pool.MaxJobMinutes)
	case p.MaxArtifactMiB > cloudArtifactCapMiB || p.MaxJobArtifactsMiB > cloudArtifactCapMiB:
		return fmt.Errorf("max_artifact_mib and max_job_artifacts_mib: at most %d for a cloud profile", cloudArtifactCapMiB)
	}
	arch := p.cloudArch()
	archOK := false
	for _, a := range pool.Architectures {
		if a == arch {
			archOK = true
		}
	}
	if !archOK {
		return fmt.Errorf("arch: %q is not in pool %q's architectures", arch, poolName)
	}
	for k, v := range p.Secrets {
		ok := false
		for _, pre := range pool.SecretRefPrefixes {
			if pre != "" && strings.HasPrefix(v, pre) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("secrets.%s: must start with one of pool %q's secret_ref_prefixes", k, poolName)
		}
	}
	return nil
}

func (p *BuildProfile) cloudDiskGiB() int {
	if p.DiskGiB == 0 {
		return 20
	}
	return p.DiskGiB
}

func (p *BuildProfile) cloudArch() string {
	if p.Arch == "" {
		return "amd64"
	}
	return p.Arch
}

// validateCloudShape refuses what a cloud profile cannot carry, independent of any pool.
func (p *BuildProfile) validateCloudShape(pool string) error {
	if !ValidCloudName(pool) {
		return fmt.Errorf("runtime: cloud pool name %q must be 1 to 32 characters of [a-z0-9-]", pool)
	}
	switch {
	case len(p.Volumes) > 0:
		return fmt.Errorf("volumes: not supported with a cloud runtime")
	case len(p.Wrapper) > 0:
		return fmt.Errorf("wrapper: not supported with a cloud runtime")
	case p.Isolation != "":
		return fmt.Errorf("isolation: not supported with a cloud runtime")
	case len(p.Allow) > 0:
		return fmt.Errorf("allow: not supported with a cloud runtime")
	case len(p.Capabilities) > 0:
		return fmt.Errorf("capabilities: not supported with a cloud runtime")
	case p.Network != "":
		return fmt.Errorf("network: not supported with a cloud runtime")
	case p.Preemptible:
		return fmt.Errorf("preemptible: not supported with a cloud runtime")
	}
	for i, d := range p.Devices {
		if d != "gpu" {
			return fmt.Errorf("devices[%d]: only gpu with a cloud runtime (got %q)", i, d)
		}
	}
	return nil
}

// validateCloudKeys checks the keys used only by cloud profiles; they are refused on a
// local runtime.
func (p *BuildProfile) validateCloudKeys(cloud bool) error {
	if !cloud {
		if p.CPUs != 0 || p.DiskGiB != 0 || p.GPUs != 0 || p.Arch != "" || len(p.Secrets) > 0 {
			return fmt.Errorf("cpus, disk_gib, gpus, arch and secrets: only with a cloud:<pool> runtime")
		}
		return nil
	}
	switch {
	case p.CPUs < 0 || p.CPUs > 256:
		return fmt.Errorf("cpus: 0 (derived from memory_gib) to 256")
	case p.DiskGiB < 0 || p.DiskGiB > 16384:
		return fmt.Errorf("disk_gib: 0 (default 20) to 16384")
	case p.GPUs < 0 || p.GPUs > 64:
		return fmt.Errorf("gpus: 0 to 64")
	case p.Arch != "" && p.Arch != "amd64" && p.Arch != "arm64":
		return fmt.Errorf("arch: amd64 or arm64 (got %q)", p.Arch)
	}
	for k, v := range p.Secrets {
		if !envNameRE.MatchString(k) {
			return fmt.Errorf("secrets: %q is not a variable name", k)
		}
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("secrets.%s: a provider secret reference", k)
		}
	}
	return nil
}
