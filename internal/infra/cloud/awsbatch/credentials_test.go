// SPDX-License-Identifier: Apache-2.0

package awsbatch

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/cloud/credentials"
	"github.com/aws/aws-sdk-go-v2/aws"
)

// writeHelper writes a fake credential_process script printing fixed keys
// and a config file whose profiles are given as body.
func writeHelper(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "helper.sh")
	out := `{"Version":1,"AccessKeyId":"AKIDFROMHELPER","SecretAccessKey":"secret-from-helper","SessionToken":"tok-from-helper"}`
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho '"+out+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "config")
	if err := os.WriteFile(file, []byte(strings.ReplaceAll(body, "HELPER", script)), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// helperConfig validates profile in file with credentials.Check, the single
// rule set, then builds the aws.Config from the result.
func helperConfig(t *testing.T, file, profile, region string) (aws.Config, error) {
	t.Helper()
	p, err := credentials.Check(file, profile, os.Getuid())
	if err != nil {
		return aws.Config{}, err
	}
	return HelperConfig(p, region)
}

func TestHelperConfigIgnoresEnvironmentKeys(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDFROMENV")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret-from-env")
	t.Setenv("AWS_SESSION_TOKEN", "tok-from-env")
	t.Setenv("AWS_PROFILE", "envprofile")
	file := writeHelper(t, "[profile envprofile]\naws_access_key_id = AKIDFROMFILE\naws_secret_access_key = x\n\n"+
		"[profile smoke]\ncredential_process = HELPER\n")

	cfg, err := helperConfig(t, file, "smoke", "us-east-1")
	if err != nil {
		t.Fatal(err)
	}
	creds, err := cfg.Credentials.Retrieve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if creds.AccessKeyID != "AKIDFROMHELPER" || creds.SecretAccessKey != "secret-from-helper" || creds.SessionToken != "tok-from-helper" {
		t.Fatalf("credentials did not come from the helper: %s", creds.AccessKeyID)
	}
	if cfg.Region != "us-east-1" {
		t.Fatalf("region = %q", cfg.Region)
	}
}

// TestHelperConfigBuildsFromCheck covers only provider building; the profile
// rules are credentials.Check's and are tested there.
func TestHelperConfigBuildsFromCheck(t *testing.T) {
	cases := map[string]struct {
		body    string
		profile string
	}{
		"helper":          {"[profile p]\ncredential_process = HELPER\n", "p"},
		"default section": {"[default]\ncredential_process = HELPER\n", "default"},
		"role chain":      {"[profile p]\nrole_arn = arn:aws:iam::000000000000:role/r\nsource_profile = base\nduration_seconds = 900\n[profile base]\ncredential_process = HELPER\n", "p"},
	}
	for name, c := range cases {
		cfg, err := helperConfig(t, writeHelper(t, c.body), c.profile, "us-east-1")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if cfg.Credentials == nil {
			t.Errorf("%s: no credentials provider", name)
		}
	}
	if _, err := helperConfig(t, writeHelper(t, "[profile p]\nsource_profile = p\nrole_arn = r\ncredential_process = HELPER\n"), "p", "us-east-1"); err == nil {
		t.Error("self-sourced role accepted; credentials.Check must refuse it")
	}
	if _, err := helperConfig(t, writeHelper(t, "[profile p]\ncredential_process = HELPER\n"), "p", ""); err == nil {
		t.Error("empty region accepted")
	}
	if _, err := HelperConfig(&credentials.Profile{Name: "p"}, "us-east-1"); err == nil {
		t.Error("profile without helper accepted")
	}
	if _, err := HelperConfig(nil, "us-east-1"); err == nil {
		t.Error("nil profile accepted")
	}
}
