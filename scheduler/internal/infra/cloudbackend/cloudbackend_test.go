// SPDX-License-Identifier: Apache-2.0

package cloudbackend

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
)

const testDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

const credsDoc = `[nexus]
credential_process = /usr/local/bin/example-helper --profile nexus

[static]
aws_access_key_id = AKIAEXAMPLEEXAMPLE00
aws_secret_access_key = example
`

func writeCreds(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "credentials")
	if err := os.WriteFile(p, []byte(credsDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func pools(t *testing.T, provider string) domain.CloudPools {
	t.Helper()
	raw := `{"aws":{"account":"main","provider":"` + provider + `","max_concurrent":4,"max_job_minutes":120,
"limits":{"vcpus":16,"memory_gib":64,"gpus":0,"disk_gib":100},
"image_prefixes":["registry.example.com/team/"],
"stager_image":"registry.example.com/team/stager@` + testDigest + `",
"staging":{"kind":"s3","bucket":"b","prefix":"nexus/"},
"aws_batch":{"job_queue":"q","platform":"fargate","execution_role_arn":"arn:aws:iam::123456789012:role/exec","log_group":"/nexus/jobs"}}}`
	ps, err := domain.ParseCloudPools(json.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func factory(t *testing.T, profile string) *Factory {
	t.Helper()
	return &Factory{
		Accounts: map[string]*config.CloudAccountConfig{
			"main": {Provider: "aws", Region: "us-east-1", CredentialsFile: writeCreds(t), Profile: profile},
		},
		ClusterID: "node-a",
	}
}

func TestFactoryBuildsPool(t *testing.T) {
	f := factory(t, "nexus")
	ps := pools(t, ProviderAWSBatch)
	b, ok := f.Backend("aws", ps["aws"])
	if !ok {
		r, _ := f.Reason("aws")
		t.Fatalf("pool not built: %s", r)
	}
	if b.Runtime == nil || b.Store == nil {
		t.Fatalf("backend incomplete: %+v", b)
	}
	if got := b.Runtime.Kind(); got != "cloud:aws" {
		t.Errorf("runtime kind %q", got)
	}
	if ok, why := f.Brokered("aws", ps["aws"]); !ok || why != "" {
		t.Errorf("Brokered = %v %q", ok, why)
	}

	runners := steprun.RemoteRunners(ps, f.Backend, f.ClusterID)
	r := runners["aws"]
	if r == nil {
		t.Fatalf("RemoteRunners built no runner for aws: %v", runners)
	}
	if r.ClusterID != "node-a" || r.Prefix != "nexus/" {
		t.Errorf("runner cluster %q prefix %q", r.ClusterID, r.Prefix)
	}
	if _, err := b.Runtime.Run(t.Context(), rootdomain.WorkloadSpec{ID: "elsewhere-job", Runtime: b.Runtime.Kind(), Image: "registry.example.com/team/x@" + testDigest, Timeout: time.Minute}); err == nil || !strings.Contains(err.Error(), `"nexus-node-a-"`) {
		t.Errorf("runtime name prefix: %v", err)
	}
	mux := &steprun.Mux{Remote: runners}
	if mux.RemoteFor("cloud:aws") != r {
		t.Error("mux does not route cloud:aws to the remote runner")
	}
}

func TestFactoryRefuses(t *testing.T) {
	for _, tc := range []struct {
		name, provider, profile, account, want string
	}{
		{"unknown account", ProviderAWSBatch, "nexus", "other", "account other is not configured"},
		{"wrong provider", "gcp-batch", "nexus", "main", `provider "gcp-batch" has no adapter`},
		{"static keys profile", ProviderAWSBatch, "static", "main", "account main: credentials"},
		{"missing profile", ProviderAWSBatch, "nope", "main", "account main: credentials"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := factory(t, tc.profile)
			ps := pools(t, ProviderAWSBatch)
			p := ps["aws"]
			p.Provider = tc.provider
			p.Account = tc.account
			if _, ok := f.Backend("aws", p); ok {
				t.Fatal("pool built")
			}
			why, seen := f.Reason("aws")
			if !seen || !strings.Contains(why, tc.want) {
				t.Errorf("reason %q, want %q", why, tc.want)
			}
			if strings.Contains(why, f.Accounts["main"].CredentialsFile) {
				t.Errorf("reason shows the credentials path: %q", why)
			}
			if runners := steprun.RemoteRunners(domain.CloudPools{"aws": p}, f.Backend, f.ClusterID); len(runners) != 0 {
				t.Errorf("RemoteRunners built %v", runners)
			}
		})
	}
}

func TestClusterID(t *testing.T) {
	valid := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	long := "A.Very_Long.Host-Name.example.internal.lan"
	for in, want := range map[string]string{
		"node-a":   "node-a",
		"worker-1": "worker-1",
		"Node_A.1": "node-a-1",
		"":         "nexus",
		"--":       "nexus",
	} {
		if got := SanitizeClusterID(in); got != want {
			t.Errorf("SanitizeClusterID(%q) = %q, want %q", in, got, want)
		}
	}
	got := SanitizeClusterID(long)
	if len(got) > maxClusterID || !valid.MatchString(got) {
		t.Errorf("long id %q", got)
	}
	if got != SanitizeClusterID(long) || got == SanitizeClusterID(long+"x") {
		t.Error("long ids are not stable and distinct")
	}

	cfg := &config.Config{}
	cfg.Machine.Name = "Head-1"
	if id := ClusterID(cfg); id != "head-1" {
		t.Errorf("ClusterID from machine.name = %q", id)
	}
	cfg.Cluster = &config.ClusterConfig{Consensus: &config.ConsensusConfig{NodeID: "n1"}}
	if id := ClusterID(cfg); id != "n1" {
		t.Errorf("ClusterID from consensus node_id = %q", id)
	}
	// nexus-<id>- plus a job ID and step suffix fits the 128-character job name limit
	if n := len("nexus-"+got+"-") + 64; n > 128 {
		t.Errorf("name prefix too long: %d", n)
	}
}
