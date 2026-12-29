// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"strings"
	"testing"
)

func TestVerifyResolvedImageDigest(t *testing.T) {
	d := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	amd, arm, idx, cfg := d("a"), d("b"), d("c"), d("e")
	man := func(x string) OCIDescriptor { return OCIDescriptor{Digest: x, MediaType: OCIMediaTypeImageManifest} }
	index := ResolvedImage{PinnedDigest: idx, PinnedMediaType: OCIMediaTypeImageIndex,
		IndexManifests: []OCIDescriptor{man(amd), man(arm)}, ConfigDigest: cfg}
	with := func(f func(*ResolvedImage)) ResolvedImage { r := index; f(&r); return r }
	for name, c := range map[string]struct {
		r    ResolvedImage
		want string
	}{
		"index pin, member manifest": {with(func(r *ResolvedImage) { r.Started = man(amd) }), amd},
		"manifest pin":               {ResolvedImage{PinnedDigest: amd, PinnedMediaType: OCIMediaTypeImageManifest, Started: man(amd)}, amd},
		"docker manifest list pin": {ResolvedImage{PinnedDigest: idx, PinnedMediaType: DockerMediaTypeManifestLst,
			IndexManifests: []OCIDescriptor{{Digest: amd, MediaType: DockerMediaTypeManifest}},
			Started:        OCIDescriptor{Digest: amd, MediaType: DockerMediaTypeManifest}}, amd},
		"unpinned manifest":        {ResolvedImage{Started: man(amd)}, amd},
		"not in pinned index":      {with(func(r *ResolvedImage) { r.Started = man(d("f")) }), ""},
		"parent index digest":      {with(func(r *ResolvedImage) { r.Started = OCIDescriptor{Digest: idx, MediaType: OCIMediaTypeImageIndex} }), ""},
		"parent index as manifest": {with(func(r *ResolvedImage) { r.Started = man(idx) }), ""},
		"config ID":                {with(func(r *ResolvedImage) { r.Started = man(cfg); r.IndexManifests = append(r.IndexManifests, man(cfg)) }), ""},
		"missing digest":           {with(func(r *ResolvedImage) { r.Started = OCIDescriptor{MediaType: OCIMediaTypeImageManifest} }), ""},
		"mutable tag":              {with(func(r *ResolvedImage) { r.Started = man("registry.example/app:latest") }), ""},
		"uppercase digest":         {with(func(r *ResolvedImage) { r.Started = man("sha256:" + strings.Repeat("A", 64)) }), ""},
		"other manifest pinned":    {ResolvedImage{PinnedDigest: arm, PinnedMediaType: OCIMediaTypeImageManifest, Started: man(amd)}, ""},
		"unknown pin media type":   {ResolvedImage{PinnedDigest: amd, PinnedMediaType: "text/plain", Started: man(amd)}, ""},
		"bad pin":                  {ResolvedImage{PinnedDigest: "latest", PinnedMediaType: OCIMediaTypeImageManifest, Started: man(amd)}, ""},
		"index member not manifest": {with(func(r *ResolvedImage) {
			r.Started = man(amd)
			r.IndexManifests = []OCIDescriptor{{Digest: amd, MediaType: OCIMediaTypeImageIndex}}
		}), ""},
	} {
		got, err := VerifyResolvedImageDigest(c.r)
		if c.want == "" {
			if err == nil || !errors.Is(err, ErrImageDigestUnverified) || got != "" {
				t.Errorf("%s: want refusal, got %q %v", name, got, err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: got %q %v, want %q", name, got, err, c.want)
		}
	}
}

func TestValidOCIDigest(t *testing.T) {
	for d, ok := range map[string]bool{
		"sha256:" + strings.Repeat("0", 64): true, "sha256:" + strings.Repeat("0", 63): false,
		"sha512:" + strings.Repeat("0", 64): false, strings.Repeat("0", 64): false, "": false,
		"sha256:" + strings.Repeat("g", 64): false,
	} {
		if ValidOCIDigest(d) != ok {
			t.Errorf("ValidOCIDigest(%q) != %v", d, ok)
		}
	}
}
