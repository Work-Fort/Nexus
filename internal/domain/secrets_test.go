// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestSecretContentNeverShows(t *testing.T) {
	const canary = "secret-canary"
	f := SecretFile{Name: "token", Content: SecretContent(canary)}
	p := CreateVMParams{Name: "vm", SecretFiles: []SecretFile{f}}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		fmt.Sprint(f), fmt.Sprintf("%v %+v %#v %s %q %x", f, f, f, f.Content, f.Content, f.Content),
		fmt.Sprintf("%+v", p), fmt.Sprintf("%#v", p), string(raw),
	} {
		if strings.Contains(s, canary) || strings.Contains(s, fmt.Sprintf("%x", canary)) {
			t.Errorf("shows the content: %s", s)
		}
	}
	if string(f.Content.Bytes()) != canary {
		t.Error("Bytes lost the content")
	}
}

func TestNormalizeSecretFiles(t *testing.T) {
	files, err := NormalizeSecretFiles([]SecretFile{{Name: "b", Mode: 0o640}, {Name: "a.key_1-x"}})
	if err != nil {
		t.Fatal(err)
	}
	if files[0].Name != "a.key_1-x" || files[0].Mode != DefaultSecretMode || files[1].Mode != 0o640 {
		t.Fatalf("files = %+v", files)
	}
	if files, err := NormalizeSecretFiles(nil); err != nil || len(files) != 0 {
		t.Fatalf("none: %+v %v", files, err)
	}
	for name, in := range map[string][]SecretFile{
		"empty name":  {{Name: ""}},
		"dot":         {{Name: "."}},
		"dot dot":     {{Name: ".."}},
		"slash":       {{Name: "a/b"}},
		"space":       {{Name: "a b"}},
		"long":        {{Name: strings.Repeat("x", 65)}},
		"duplicate":   {{Name: "a"}, {Name: "a"}},
		"sticky mode": {{Name: "a", Mode: 0o1600}},
		"file size":   {{Name: "a", Content: make(SecretContent, MaxSecretFileBytes+1)}},
	} {
		if _, err := NormalizeSecretFiles(in); !errors.Is(err, ErrValidation) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := NormalizeSecretFiles([]SecretFile{{Name: strings.Repeat("x", 64)}}); err != nil {
		t.Errorf("64 characters: %v", err)
	}
}

func TestNormalizeSecretsOnRestart(t *testing.T) {
	for in, want := range map[SecretsOnRestart]SecretsOnRestart{"": SecretsDrop, "drop": SecretsDrop, "keep": SecretsKeep} {
		if got, err := NormalizeSecretsOnRestart(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if _, err := NormalizeSecretsOnRestart("always"); !errors.Is(err, ErrValidation) {
		t.Errorf("always: %v", err)
	}
}

func TestVMLabels(t *testing.T) {
	if l := (&VM{}).AllLabels(); l != nil {
		t.Errorf("no labels: %v", l)
	}
	if l := (&VM{SecretsMissing: true}).AllLabels(); l[SecretsLabel] != SecretsLabelMissing {
		t.Errorf("missing: %v", l)
	}
}

func TestCheckNotSecretsPath(t *testing.T) {
	for _, p := range []string{"/run/nexus/secrets", "/run/nexus/secrets/", "/run/nexus/secrets/x", "/run/nexus/./secrets/a/b", "/run/nexus/secrets/../secrets", "/var/run/nexus/secrets/x"} {
		if err := CheckNotSecretsPath("mount_path", p); !errors.Is(err, ErrValidation) {
			t.Errorf("%q: err = %v, want validation error", p, err)
		}
	}
	for _, p := range []string{"", "/data", "/run", "/run/nexus", "/run/nexus/secrets2", "/run/nexus/secretsx/y"} {
		if err := CheckNotSecretsPath("mount_path", p); err != nil {
			t.Errorf("%q: err = %v, want nil", p, err)
		}
	}
	err := ValidateHostShare(HostShare{Name: "s", HostPath: "/srv/s", ContainerPath: "/run/nexus/secrets/s"})
	if !errors.Is(err, ErrValidation) {
		t.Errorf("host share under the secrets path: err = %v, want validation error", err)
	}
}
