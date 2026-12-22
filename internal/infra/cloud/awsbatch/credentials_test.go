// SPDX-License-Identifier: Apache-2.0

package awsbatch

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

func TestHelperConfigIgnoresEnvironmentKeys(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDFROMENV")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret-from-env")
	t.Setenv("AWS_SESSION_TOKEN", "tok-from-env")
	t.Setenv("AWS_PROFILE", "envprofile")
	file := writeHelper(t, "[profile envprofile]\naws_access_key_id = AKIDFROMFILE\naws_secret_access_key = x\n\n"+
		"[profile smoke]\ncredential_process = HELPER\n")

	cfg, err := HelperConfig(file, "smoke", "us-east-1")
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

func TestHelperProfileChecks(t *testing.T) {
	cases := map[string]struct {
		body    string
		profile string
		wantErr string
	}{
		"helper":            {"[profile p]\ncredential_process = HELPER\n", "p", ""},
		"default section":   {"[default]\ncredential_process = HELPER\n", "default", ""},
		"role chain":        {"[profile p]\nrole_arn = arn:aws:iam::000000000000:role/r\nsource_profile = base\n[profile base]\ncredential_process = HELPER\n", "p", ""},
		"role self source":  {"[profile p]\nrole_arn = arn:aws:iam::000000000000:role/r\nsource_profile = p\ncredential_process = HELPER\n", "p", ""},
		"static keys":       {"[profile p]\naws_access_key_id = A\naws_secret_access_key = B\n", "p", "aws_access_key_id"},
		"static in chain":   {"[profile p]\nrole_arn = r\nsource_profile = base\n[profile base]\naws_access_key_id = A\n", "p", "aws_access_key_id"},
		"credential_source": {"[profile p]\nrole_arn = r\ncredential_source = Ec2InstanceMetadata\n", "p", "credential_source"},
		"sso":               {"[profile p]\nsso_session = s\nsso_account_id = 0\n", "p", "sso_"},
		"web identity":      {"[profile p]\nrole_arn = r\nweb_identity_token_file = /t\n", "p", "web_identity_token_file"},
		"source no role":    {"[profile p]\nsource_profile = base\n[profile base]\ncredential_process = HELPER\n", "p", "no role_arn"},
		"role no source":    {"[profile p]\nrole_arn = r\ncredential_process = HELPER\n", "p", "no source_profile"},
		"nothing":           {"[profile p]\nregion = us-east-1\n", "p", "no credential_process"},
		"missing":           {"[profile q]\ncredential_process = HELPER\n", "p", "not found"},
		"sso-session block": {"[sso-session p]\nsso_region = x\n", "p", "not found"},
		"loop":              {"[profile p]\nrole_arn = r\nsource_profile = q\n[profile q]\nrole_arn = r\nsource_profile = p\n", "p", "too long"},
	}
	for name, c := range cases {
		file := writeHelper(t, c.body)
		err := CheckHelperProfile(file, c.profile)
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%s: err = %v, want %q", name, err, c.wantErr)
		}
	}
	if _, err := HelperConfig(writeHelper(t, "[profile p]\ncredential_process = HELPER\n"), "p", ""); err == nil {
		t.Error("empty region accepted")
	}
}
