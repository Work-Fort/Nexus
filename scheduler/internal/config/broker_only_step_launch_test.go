// SPDX-License-Identifier: Apache-2.0
package config

import (
	"os"
	"strings"
	"testing"
)

const brokerOnlyCloudDoc = "listen: 127.0.0.1:8377\nlocal_workloads: false\nresults_root: /var/tmp/r\nntfy: {topic: t}\nmachine: {kind: local}\n" +
	"cloud:\n  accounts:\n    main: {provider: aws, region: us-east-1, credentials_file: /etc/nexus-cloud/credentials, profile: nexus}\n"

// A broker-only node (scheduler.local_workloads: false) refuses every local step, so it
// needs neither runner.step_launch: container nor runner.default_image beside its cloud
// account; every other account check still applies.
func TestBrokerOnlyCloudAccountAnyStepLaunch(t *testing.T) {
	stubCloudCredentials(t, nil)
	for _, launch := range []string{"", "auto", "detached", "child", "systemd"} {
		doc := brokerOnlyCloudDoc
		if launch != "" {
			doc += "runner: {step_launch: " + launch + "}\n"
		}
		c := load(t, doc)
		if c.Runner.DefaultImage != "" {
			t.Fatalf("default_image = %q", c.Runner.DefaultImage)
		}
		if err := c.Validate("config.yaml"); err != nil {
			t.Errorf("broker-only node, step_launch %q: %v", launch, err)
		}
	}
	// step_launch: container still needs its default image.
	if err := load(t, brokerOnlyCloudDoc+"runner: {step_launch: container}\n").Validate("config.yaml"); err == nil ||
		!strings.Contains(err.Error(), "runner.default_image") {
		t.Errorf("container without default_image: %v", err)
	}
	// The account checks are not relaxed.
	for want, edit := range map[string]string{
		".provider":         "provider: gcp, region: us-east-1, credentials_file: /etc/nexus-cloud/credentials",
		".region":           "provider: aws, credentials_file: /etc/nexus-cloud/credentials",
		".credentials_file": "provider: aws, region: us-east-1, credentials_file: relative/credentials",
	} {
		doc := strings.Replace(brokerOnlyCloudDoc, "provider: aws, region: us-east-1, credentials_file: /etc/nexus-cloud/credentials, profile: nexus", edit, 1)
		wantCloudErr(t, load(t, doc).Validate("config.yaml"), "cloud.accounts.main"+want)
	}
	stubCloudCredentials(t, os.ErrPermission)
	wantCloudErr(t, load(t, brokerOnlyCloudDoc).Validate("config.yaml"), "cloud.accounts.main")
}

// A node that runs local workloads (local_workloads true or unset) beside a cloud account
// still requires step_launch: container (fail closed).
func TestLocalWorkloadsCloudAccountStillRequiresContainer(t *testing.T) {
	stubCloudCredentials(t, nil)
	for _, local := range []string{"local_workloads: true\n", ""} {
		for _, launch := range []string{"auto", "detached", "child", "systemd"} {
			c := cloudCfg(t, local+cloudAccountDoc)
			c.Runner.StepLaunch = launch
			wantCloudErr(t, c.Validate("config.yaml"), "runner.step_launch: container")
		}
		if err := cloudCfg(t, local+cloudAccountDoc).Validate("config.yaml"); err != nil {
			t.Errorf("%q with step_launch container: %v", local, err)
		}
	}
}

// The README's "Broker-only node" snippet validates as written (placeholders filled in).
func TestReadmeBrokerOnlySnippetValidates(t *testing.T) {
	stubCloudCredentials(t, nil)
	b, err := os.ReadFile("../../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(b), "### Broker-only node")
	if !ok {
		t.Fatal("README has no Broker-only node section")
	}
	_, rest, ok = strings.Cut(rest, "```yaml\n")
	if !ok {
		t.Fatal("Broker-only node section has no yaml snippet")
	}
	snippet, _, ok := strings.Cut(rest, "```")
	if !ok {
		t.Fatal("unterminated yaml snippet")
	}
	snippet = strings.NewReplacer("<region>", "us-east-1", "<path>", "/etc/nexus-cloud/credentials", "<topic>", "nexus").Replace(snippet)
	c, err := Load(writeFile(t, snippet))
	if err != nil {
		t.Fatal(err)
	}
	if c.AllowsLocalWorkloads() || len(c.Cloud.Accounts) != 1 {
		t.Fatalf("local=%v accounts=%v", c.AllowsLocalWorkloads(), c.CloudAccountNames())
	}
	if err := c.Validate("config.yaml"); err != nil {
		t.Fatalf("README broker-only snippet: %v", err)
	}
}
