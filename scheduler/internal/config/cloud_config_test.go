// SPDX-License-Identifier: Apache-2.0
package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/cloud/credentials"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const cloudTestDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func cloudPoolJSON(memGiB int) string {
	return `{"burst":{"account":"main","provider":"aws-batch","max_concurrent":4,"max_job_minutes":120,
"limits":{"vcpus":16,"memory_gib":` + itoa(memGiB) + `,"gpus":0,"disk_gib":100},
"image_prefixes":["registry.example.com/team/"],"secret_ref_prefixes":["arn:aws:secretsmanager:"],
"stager_image":"registry.example.com/team/stager@` + cloudTestDigest + `",
"staging":{"kind":"s3","bucket":"b","prefix":"nexus/"},
"aws_batch":{"job_queue":"q","platform":"fargate"}}}`
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func cloudPools(t *testing.T, memGiB int) domain.CloudPools {
	t.Helper()
	ps, err := domain.ParseCloudPools(json.RawMessage(cloudPoolJSON(memGiB)))
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

// stubCloudCredentials swaps the credential check for one that returns err.
func stubCloudCredentials(t *testing.T, err error) {
	t.Helper()
	old := cloudCredentialsCheck
	cloudCredentialsCheck = func(string, string, int) (*credentials.Profile, error) {
		if err != nil {
			return nil, err
		}
		return &credentials.Profile{}, nil
	}
	t.Cleanup(func() { cloudCredentialsCheck = old })
}

const cloudAccountDoc = `tools:
  some_tool:
    argv: [python3]
cloud:
  accounts:
    main: {provider: aws, region: us-east-1, credentials_file: /etc/nexus-cloud/credentials, profile: nexus}
`

func cloudCfg(t *testing.T, doc string) *Config {
	t.Helper()
	c := validCfg(load(t, doc))
	c.Runner.StepLaunch = "container"
	c.Runner.DefaultImage = "registry.example.com/team/runner:1"
	return c
}

func wantCloudErr(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Fatalf("want error containing %q, got %v", sub, err)
	}
}

func TestCloudNoAccountsNoPoolsValid(t *testing.T) {
	stubCloudCredentials(t, errors.New("must not be called"))
	c := validCfg(load(t, "tools:\n  some_tool:\n    argv: [python3]\n"))
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatalf("no cloud config: %v", err)
	}
	if len(c.CloudAccountNames()) != 0 || len(c.CloudCheckLines(nil)) != 0 {
		t.Errorf("no cloud config yields names %v lines %v", c.CloudAccountNames(), c.CloudCheckLines(nil))
	}
}

func TestCloudAccountValid(t *testing.T) {
	stubCloudCredentials(t, nil)
	c := cloudCfg(t, cloudAccountDoc)
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatalf("valid account: %v", err)
	}
	a := c.Cloud.Accounts["main"]
	if a == nil || a.Provider != "aws" || a.Region != "us-east-1" || a.Profile != "nexus" {
		t.Fatalf("account not loaded: %+v", a)
	}
}

func TestCloudAccountRequiresContainerStepLaunch(t *testing.T) {
	stubCloudCredentials(t, nil)
	c := cloudCfg(t, cloudAccountDoc)
	c.Runner.StepLaunch = "auto"
	wantCloudErr(t, c.Validate("config.yaml"), "runner.step_launch")
}

func TestCloudAccountRefusals(t *testing.T) {
	stubCloudCredentials(t, nil)
	cases := map[string]struct {
		edit func(a *CloudAccountConfig)
		want string
	}{
		"provider":      {func(a *CloudAccountConfig) { a.Provider = "gcp" }, "cloud.accounts.main.provider"},
		"region":        {func(a *CloudAccountConfig) { a.Region = " " }, "cloud.accounts.main.region"},
		"relative file": {func(a *CloudAccountConfig) { a.CredentialsFile = "creds/credentials" }, "cloud.accounts.main.credentials_file"},
		"empty file":    {func(a *CloudAccountConfig) { a.CredentialsFile = "" }, "cloud.accounts.main.credentials_file"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := cloudCfg(t, cloudAccountDoc)
			tc.edit(c.Cloud.Accounts["main"])
			wantCloudErr(t, c.Validate("config.yaml"), tc.want)
		})
	}
	t.Run("name", func(t *testing.T) {
		c := cloudCfg(t, cloudAccountDoc)
		c.Cloud.Accounts["Bad_Name"] = c.Cloud.Accounts["main"]
		delete(c.Cloud.Accounts, "main")
		wantCloudErr(t, c.Validate("config.yaml"), "account name")
	})
	t.Run("nil", func(t *testing.T) {
		c := cloudCfg(t, cloudAccountDoc)
		c.Cloud.Accounts["main"] = nil
		wantCloudErr(t, c.Validate("config.yaml"), "required")
	})
}

func TestCloudCredentialsRefusalPropagates(t *testing.T) {
	stubCloudCredentials(t, errors.New("static keys refused"))
	wantCloudErr(t, cloudCfg(t, cloudAccountDoc).Validate("config.yaml"), "static keys refused")
}

func writeCloudCreds(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "credentials")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCloudRealCredentialsFile(t *testing.T) {
	ok := writeCloudCreds(t, "[nexus]\ncredential_process = /usr/local/bin/example-helper --profile nexus\n")
	c := cloudCfg(t, cloudAccountDoc)
	c.Cloud.Accounts["main"].CredentialsFile = ok
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatalf("credential_process profile: %v", err)
	}

	bad := writeCloudCreds(t, "[nexus]\naws_access_key_id = AKIAEXAMPLEEXAMPLE00\naws_secret_access_key = example\n")
	c = cloudCfg(t, cloudAccountDoc)
	c.Cloud.Accounts["main"].CredentialsFile = bad
	if err := c.Validate("config.yaml"); err == nil {
		t.Fatal("static access keys accepted")
	}
}

func TestCloudCredentialsDirMountRefused(t *testing.T) {
	stubCloudCredentials(t, nil)
	doc := strings.Replace(buildDoc, "      cpu_weight: 20\n", "      cpu_weight: 20\n      image: registry.example.com/team/build:1\n      volumes: [\"/etc/nexus-cloud:/creds:ro\"]\n", 1) +
		"cloud:\n  accounts:\n    main: {provider: aws, region: us-east-1, credentials_file: /etc/nexus-cloud/credentials}\n"
	wantCloudErr(t, cloudCfg(t, doc).Validate("config.yaml"), "covers the credentials file")

	doc = strings.Replace(doc, "/etc/nexus-cloud:/creds:ro", "/var/tmp/cache:/cache", 1)
	if err := cloudCfg(t, doc).Validate("config.yaml"); err != nil {
		t.Fatalf("unrelated volume: %v", err)
	}
}

const cloudProfileDoc = buildDoc + `    shard:
      repos: {r: "https://git.example.org/team/r.git"}
      runtime: "cloud:burst"
      image: "registry.example.com/team/tool@` + cloudTestDigest + `"
      steps:
        - {name: t, argv: [make]}
      artifacts: ["out/*"]
      memory_gib: 8
      timeout_min: 60
`

func TestCloudProfileNeedsPool(t *testing.T) {
	c := validCfg(load(t, cloudProfileDoc))
	wantCloudErr(t, c.Validate("config.yaml"), "builds.profiles.shard.runtime")

	c.CloudPools = cloudPools(t, 64)
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatalf("profile fits pool: %v", err)
	}
	if got := c.CloudPools["burst"]; got == nil || got.Account != "main" {
		t.Fatalf("pool: %+v", got)
	}
}

func TestCloudValidateSnapshotPools(t *testing.T) {
	c := validCfg(load(t, cloudProfileDoc))
	c.CloudPools = cloudPools(t, 64)
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatal(err)
	}
	tools := map[string]json.RawMessage{"some_tool": json.RawMessage(`{"argv":["python3"]}`)}
	fits := domain.DBConfigSnapshot{Tools: tools, CloudPools: json.RawMessage(cloudPoolJSON(64))}
	if err := ValidateSnapshot(c, fits); err != nil {
		t.Fatalf("fitting pools: %v", err)
	}
	small := domain.DBConfigSnapshot{Tools: tools, CloudPools: json.RawMessage(cloudPoolJSON(4))}
	wantCloudErr(t, ValidateSnapshot(c, small), "memory_gib")
	if c.CloudPools["burst"].Limits.MemoryGiB != 64 {
		t.Error("ValidateSnapshot changed the bootstrap's pools")
	}
}

func TestCloudCheckLines(t *testing.T) {
	stubCloudCredentials(t, nil)
	c := cloudCfg(t, cloudAccountDoc)
	c.CloudPools = cloudPools(t, 64)
	lines := strings.Join(c.CloudCheckLines(nil), "\n")
	for _, want := range []string{"cloud account main: provider aws, region us-east-1", "cloud pool burst: account main, brokered here", "max_concurrent 4"} {
		if !strings.Contains(lines, want) {
			t.Errorf("check lines lack %q:\n%s", want, lines)
		}
	}
	if strings.Contains(lines, "/etc/nexus-cloud") {
		t.Errorf("check lines show the credentials path:\n%s", lines)
	}
	refuse := func(string, *domain.CloudPool) (bool, string) { return false, "account main: credentials refused" }
	lines = strings.Join(c.CloudCheckLines(refuse), "\n")
	if !strings.Contains(lines, "cloud pool burst: account main, not brokered on this node (account main: credentials refused)") {
		t.Errorf("check lines lack the broker reason:\n%s", lines)
	}
	accept := func(string, *domain.CloudPool) (bool, string) { return true, "" }
	if lines = strings.Join(c.CloudCheckLines(accept), "\n"); !strings.Contains(lines, "brokered here") {
		t.Errorf("check lines lack brokered here:\n%s", lines)
	}

	c.Cloud.Accounts = nil
	lines = strings.Join(c.CloudCheckLines(nil), "\n")
	if !strings.Contains(lines, "cloud pool burst: account main, not brokered on this node") || strings.Contains(lines, "cloud account") {
		t.Errorf("pool without account:\n%s", lines)
	}
}
