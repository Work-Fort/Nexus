// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const secret = "wJalrXUtnFEMI-NOT-A-REAL-SECRET"

func writeFile(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "cloud.ini")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name    string
		content string
		profile string
		mode    os.FileMode
		want    *Profile
		errHas  string // substring expected in the error; empty means success
	}{
		{
			name: "direct helper on default",
			content: `# comment
; other comment
[default]
Credential_Process = /usr/local/bin/helper --account main
region = us-east-1
s3 =
  max_concurrent_requests = 10
`,
			want: &Profile{Name: "default", CredentialProcess: "/usr/local/bin/helper --account main", Chain: []string{"default"}},
		},
		{
			name: "role chain",
			content: `[profile broker]
role_arn = arn:aws:iam::000000000000:role/batch
source_profile = base

[sso-session corp]
sso_start_url = https://example.invalid/start

[services local]
batch =
  endpoint_url = http://localhost

[base]
credential_process = helper
`,
			profile: "broker",
			want: &Profile{Name: "broker", CredentialProcess: "helper", Chain: []string{"broker", "base"},
				RoleARN: "arn:aws:iam::000000000000:role/batch",
				Roles:   []Role{{Profile: "broker", ARN: "arn:aws:iam::000000000000:role/batch"}}},
		},
		{
			name: "two role hops with options",
			content: `[profile outer]
role_arn = arn:aws:iam::000000000000:role/outer
source_profile = inner
role_session_name = nexus
[profile inner]
role_arn = arn:aws:iam::000000000000:role/inner
source_profile = base
external_id = ext
duration_seconds = 900
[profile base]
credential_process = helper
`,
			profile: "outer",
			want: &Profile{Name: "outer", CredentialProcess: "helper", Chain: []string{"outer", "inner", "base"},
				RoleARN: "arn:aws:iam::000000000000:role/outer",
				Roles: []Role{
					{Profile: "inner", ARN: "arn:aws:iam::000000000000:role/inner", ExternalID: "ext", Duration: 900 * time.Second},
					{Profile: "outer", ARN: "arn:aws:iam::000000000000:role/outer", SessionName: "nexus"},
				}},
		},
		{
			// The awsbatch loader used to accept a role sourcing its own helper;
			// Check refuses it, and Check is now the only rule set.
			name: "role sourcing itself refused",
			content: `[default]
role_arn = r
source_profile = default
credential_process = helper
`,
			errHas: "ambiguous",
		},
		{
			// The awsbatch loader refused mfa_serial; Check used not to.
			name: "mfa_serial refused",
			content: `[default]
role_arn = r
source_profile = base
mfa_serial = arn:aws:iam::000000000000:mfa/u
[base]
credential_process = helper
`,
			errHas: "mfa_serial",
		},
		{
			// The awsbatch loader refused any sso_ setting; Check listed only some.
			name: "any sso_ setting refused",
			content: `[default]
credential_process = helper
sso_region = us-east-1
`,
			errHas: "sso_region",
		},
		{
			name: "bad duration_seconds refused",
			content: `[default]
role_arn = r
source_profile = base
duration_seconds = soon
[base]
credential_process = helper
`,
			errHas: "duration_seconds",
		},
		{
			name:    "static key refused",
			content: "[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key = " + secret + "\n",
			errHas:  "aws_access_key_id, aws_secret_access_key",
		},
		{
			name: "static key on source profile refused",
			content: `[profile a]
role_arn = arn:aws:iam::000000000000:role/x
source_profile = b
[profile b]
aws_session_token = ` + secret + `
credential_process = helper
`,
			profile: "a",
			errHas:  `profile "b"`,
		},
		{
			name:    "sso refused",
			content: "[default]\nsso_session = corp\nsso_account_id = 000000000000\nsso_role_name = r\n",
			errHas:  "sso_session",
		},
		{
			name:    "web identity refused",
			content: "[default]\nrole_arn = arn:aws:iam::000000000000:role/x\nweb_identity_token_file = /tmp/token\n",
			errHas:  "web_identity_token_file",
		},
		{
			name:    "credential_source refused",
			content: "[default]\nrole_arn = arn:aws:iam::000000000000:role/x\ncredential_source = Ec2InstanceMetadata\n",
			errHas:  "credential_source",
		},
		{
			name: "cycle",
			content: `[profile a]
role_arn = r
source_profile = b
[profile b]
role_arn = r
source_profile = a
`,
			profile: "a",
			errHas:  "cycle",
		},
		{
			name:    "missing named profile",
			content: "[default]\ncredential_process = helper\n",
			profile: "nope",
			errHas:  `no profile "nope"`,
		},
		{
			name:    "missing source profile",
			content: "[default]\nrole_arn = r\nsource_profile = gone\n",
			errHas:  `no profile "gone"`,
		},
		{
			name:    "world readable refused",
			content: "[default]\ncredential_process = helper\n",
			mode:    0o644,
			errHas:  "chmod 600",
		},
		{
			name:    "group readable refused",
			content: "[default]\ncredential_process = helper\n",
			mode:    0o640,
			errHas:  "chmod 600",
		},
		{
			name:    "no helper refused",
			content: "[default]\nregion = us-east-1\n",
			errHas:  "credential helper is required",
		},
		{
			name:    "role without source refused",
			content: "[default]\nrole_arn = r\n",
			errHas:  "no source_profile",
		},
		{
			name:    "helper and source ambiguous",
			content: "[default]\ncredential_process = helper\nsource_profile = other\n[other]\ncredential_process = helper\n",
			errHas:  "ambiguous",
		},
		{
			name:    "malformed line does not echo content",
			content: "[default]\n" + secret + "\n",
			errHas:  "line 2",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mode := tc.mode
			if mode == 0 {
				mode = 0o600
			}
			p := writeFile(t, tc.content, mode)
			got, err := Check(p, tc.profile, os.Getuid())
			if tc.errHas == "" {
				if err != nil {
					t.Fatalf("Check: %v", err)
				}
				if !reflect.DeepEqual(got, tc.want) {
					t.Fatalf("got %+v, want %+v", got, tc.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got %+v", tc.errHas, got)
			}
			if !errors.Is(err, ErrRefused) {
				t.Errorf("error does not wrap ErrRefused: %v", err)
			}
			if !strings.Contains(err.Error(), tc.errHas) {
				t.Errorf("error %q does not contain %q", err, tc.errHas)
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error leaks secret value: %q", err)
			}
		})
	}
}

func TestCheckFileErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := Check(filepath.Join(dir, "missing.ini"), "", os.Getuid()); !errors.Is(err, ErrRefused) ||
		!strings.Contains(err.Error(), "does not exist") {
		t.Errorf("missing file: %v", err)
	}
	if _, err := Check(dir, "", os.Getuid()); !errors.Is(err, ErrRefused) ||
		!strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("directory: %v", err)
	}
	p := writeFile(t, "[default]\ncredential_process = helper\n", 0o600)
	if _, err := Check(p, "", os.Getuid()+1); !errors.Is(err, ErrRefused) ||
		!strings.Contains(err.Error(), "chown") {
		t.Errorf("wrong owner: %v", err)
	}
}

func TestStaticKeysInEnv(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		"AWS_SECRET_ACCESS_KEY=" + secret,
		"AWS_ACCESS_KEY_ID=AKIAEXAMPLE",
		"AWS_SESSION_TOKEN=",
		"AWS_REGION=us-east-1",
		"AWS_ACCESS_KEY_ID=AKIAEXAMPLE",
	}
	got := StaticKeysInEnv(env)
	want := []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := StaticKeysInEnv([]string{"HOME=/root"}); len(got) != 0 {
		t.Fatalf("got %v, want none", got)
	}
}
