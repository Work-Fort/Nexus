// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"strings"
	"testing"
)

const imagePolicy = `{"nexus": [
	{"principals": ["builder"], "capabilities": ["image:import"], "image_scope": {"repositories": ["ghcr.io/example/adjutant", "ghcr.io/example/tools/*", "docker.io/library/app", "localhost/adjutant-dev"]}},
	{"principals": ["importer"], "capabilities": ["image:import"]},
	{"principals": ["admin"], "capabilities": ["node:admin"]},
	{"principals": ["viewer"], "capabilities": ["vm:read"]}
]}`

func TestImageImportCapability(t *testing.T) {
	pe, err := ParsePolicy([]byte(imagePolicy))
	if err != nil {
		t.Fatal(err)
	}
	as := func(who string) Principal { return Principal{Subject: who, AuthMethod: "apikey"} }
	for _, path := range []string{"/v1/images/import", "/v1/images/pull", "/v1/images/sync"} {
		for who, want := range map[string]bool{"builder": true, "importer": true, "admin": true, "viewer": false} {
			if ok, why := pe.Evaluate(as(who), "POST", path); ok != want {
				t.Errorf("%s POST %s: %v (%s), want %v", who, path, ok, why, want)
			}
		}
	}
	// image:import grants nothing else that node:admin guards.
	if ok, _ := pe.Evaluate(as("builder"), "POST", "/v1/node/drain"); ok {
		t.Error("image:import must not grant other admin routes")
	}

	b := pe.ImageAccess(as("builder"))
	if b.All() {
		t.Fatal("builder must be limited")
	}
	for ref, want := range map[string]bool{
		"ghcr.io/example/adjutant:1":                                 true,
		"ghcr.io/example/adjutant@sha256:" + strings.Repeat("a", 64): true,
		"ghcr.io/example/tools/go:1":                                 true,
		"ghcr.io/example/tools/a/b:1":                                true,
		"app:latest":                                                 true,
		"docker.io/library/app:2":                                    true,
		"ghcr.io/example/tools:1":                                    false,
		"ghcr.io/example/nexus:1":                                    false,
		"ghcr.io/example/adjutant-evil:1":                            false,
		"latest":                                                     false, // docker.io/library/latest
		"":                                                           false,
	} {
		if got := b.AllowsRef(ref); got != want {
			t.Errorf("builder %q: %v, want %v", ref, got, want)
		}
	}
	for _, who := range []string{"importer", "admin"} {
		if !pe.ImageAccess(as(who)).All() {
			t.Errorf("%s must not be limited", who)
		}
	}
	if !pe.ImageAccess(Principal{Subject: "loopback", AuthMethod: "loopback"}).All() {
		t.Error("loopback must not be limited")
	}
}

func TestImageScopeInvalid(t *testing.T) {
	for name, doc := range map[string]string{
		"empty":       `{"nexus":[{"principals":["b"],"capabilities":["image:import"],"image_scope":{"repositories":[]}}]}`,
		"null":        `{"nexus":[{"principals":["b"],"capabilities":["image:import"],"image_scope":null}]}`,
		"misspelled":  `{"nexus":[{"principals":["b"],"capabilities":["image:import"],"image_scopes":{"repositories":["a"]}}]}`,
		"unknown key": `{"nexus":[{"principals":["b"],"capabilities":["image:import"],"image_scope":{"repos":["a"]}}]}`,
		"tag":         `{"nexus":[{"principals":["b"],"capabilities":["image:import"],"image_scope":{"repositories":["ghcr.io/a/b:1"]}}]}`,
		"no host":     `{"nexus":[{"principals":["b"],"capabilities":["image:import"],"image_scope":{"repositories":["work-fort/adjutant"]}}]}`,
		"bare name":   `{"nexus":[{"principals":["b"],"capabilities":["image:import"],"image_scope":{"repositories":["app"]}}]}`,
		"no host /*":  `{"nexus":[{"principals":["b"],"capabilities":["image:import"],"image_scope":{"repositories":["work-fort/*"]}}]}`,
		"bad name":    `{"nexus":[{"principals":["b"],"capabilities":["image:import"],"image_scope":{"repositories":["Not Valid"]}}]}`,
		"no cap":      `{"nexus":[{"principals":["b"],"capabilities":["vm:launch"],"image_scope":{"repositories":["ghcr.io/a/b"]}}]}`,
		"admin":       `{"nexus":[{"principals":["b"],"capabilities":["image:import","node:admin"],"image_scope":{"repositories":["ghcr.io/a/b"]}}]}`,
		"all peers":   `{"nexus":[{"principals":["*"],"capabilities":["image:import"],"image_scope":{"repositories":["ghcr.io/a/b"]}}]}`,
		"top level":   `{"image_scope":{"repositories":["ghcr.io/a/b"]},"nexus":[{"principals":["b"],"capabilities":["image:import"]}]}`,
	} {
		if _, err := ParsePolicy([]byte(doc)); err == nil {
			t.Errorf("%s: policy loaded, want an error", name)
		}
	}
}

// Running a possibly private image denies by default: a caller that holds
// vm:launch (or image:import) without a covering image_scope gets no private
// repositories, while a covering image_scope, "*", node:admin and exempt
// principals do. ImageAccess, which narrows image:import, is unchanged.
func TestPrivateImageAccessDefaultDeny(t *testing.T) {
	pe, err := ParsePolicy([]byte(`{"nexus": [
		{"principals": ["launcher"], "capabilities": ["vm:launch"]},
		{"principals": ["importer"], "capabilities": ["vm:launch", "image:import"]},
		{"principals": ["scoped"], "capabilities": ["vm:launch", "image:import"], "image_scope": {"repositories": ["factory.example/proj-a/*", "factory.example/one"]}},
		{"principals": ["admin"], "capabilities": ["node:admin"]},
		{"principals": ["star"], "capabilities": ["*"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	as := func(who string) Principal { return Principal{Subject: who, AuthMethod: "apikey"} }
	img := "factory.example/proj-a/app:1"
	for _, who := range []string{"launcher", "importer", "nobody"} {
		a := pe.PrivateImageAccess(as(who))
		if a.All() || a.AllowsRef(img) || a.Repositories() != "" {
			t.Errorf("%s: private access %v / %q, want none", who, a.All(), a.Repositories())
		}
	}
	s := pe.PrivateImageAccess(as("scoped"))
	for ref, want := range map[string]bool{
		img:                            true,
		"factory.example/one:2":        true,
		"factory.example/proj-b/app:1": false,
		"factory.example/one-evil:1":   false,
	} {
		if got := s.AllowsRef(ref); got != want {
			t.Errorf("scoped %q: %v, want %v", ref, got, want)
		}
	}
	for _, who := range []string{"admin", "star"} {
		if !pe.PrivateImageAccess(as(who)).All() {
			t.Errorf("%s must not be limited", who)
		}
	}
	if !pe.PrivateImageAccess(Principal{Subject: "loopback", AuthMethod: "loopback"}).All() {
		t.Error("loopback must not be limited")
	}
	// image:import without an image_scope keeps unlimited import access.
	if !pe.ImageAccess(as("importer")).All() {
		t.Error("ImageAccess must keep unscoped image:import unlimited")
	}
}
