// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

func TestImportedDriveOwners(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["bob"], "capabilities": ["drive:create", "vm:launch"], "vm_scope": {"owner": "self"}},
		{"principals": ["carol"], "capabilities": ["drive:create", "vm:launch"]},
		{"principals": ["other"], "capabilities": ["drive:create"], "vm_scope": {"tags": ["sealed"]}}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	svc := &VMService{}
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))

	bob := auth.Principal{Subject: "bob", AuthMethod: "apikey"}
	carol := auth.Principal{Subject: "carol", AuthMethod: "apikey"}
	peerToken := auth.Principal{Subject: "peer:192.0.2.10", AuthMethod: "peer_token"}
	peerCert := auth.Principal{Subject: "node-b", PeerID: "node-b", AuthMethod: "mtls", Groups: []string{"cluster:peers"}}

	manifest := func(d ManifestDrive) *ExportManifest {
		d.Name = "data"
		return &ExportManifest{VM: ManifestVM{Tags: []string{"vmtag"}}, Drives: []ManifestDrive{d}}
	}
	for _, c := range []struct {
		name      string
		p         *auth.Principal
		vmOwner   string
		drive     ManifestDrive
		wantOwner string
		wantTags  []string
		wantErr   error
	}{
		{"peer token keeps owner and tags", &peerToken, "alice", ManifestDrive{Owner: "dan", Tags: []string{"a"}}, "dan", []string{"a"}, nil},
		{"peer certificate keeps owner", &peerCert, "alice", ManifestDrive{Owner: "dan"}, "dan", []string{"vmtag"}, nil},
		{"peer, drive without owner", &peerToken, "alice", ManifestDrive{}, "alice", []string{"vmtag"}, nil},
		{"local import keeps owner", nil, "", ManifestDrive{Owner: "dan"}, "dan", []string{"vmtag"}, nil},
		{"remote caller takes the drive", &bob, "bob", ManifestDrive{Owner: "dan"}, "bob", []string{"vmtag"}, nil},
		{"migrated drive without tags stays untagged", &peerCert, "alice", ManifestDrive{Owner: "dan", Tags: []string{}}, "dan", nil, nil},
		{"archive drive without tags field takes the VM's", &bob, "bob", ManifestDrive{}, "bob", []string{"vmtag"}, nil},
		{"tags deduplicated", &bob, "bob", ManifestDrive{Tags: []string{"a", "a"}}, "bob", []string{"a"}, nil},
		{"unscoped caller keeps a protected tag", &carol, "carol", ManifestDrive{Tags: []string{"sealed"}}, "carol", []string{"sealed"}, nil},
		{"protected tag outside the scope", &bob, "bob", ManifestDrive{Tags: []string{"sealed"}}, "", nil, domain.ErrForbidden},
		{"invalid tag", &bob, "bob", ManifestDrive{Tags: []string{"has space"}}, "", nil, domain.ErrValidation},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			var p auth.Principal
			remote := c.p != nil
			if remote {
				p = *c.p
				ctx = auth.WithPrincipal(ctx, p)
			}
			owners, tags, err := svc.importedDriveOwners(ctx, p, remote, c.vmOwner, manifest(c.drive))
			if c.wantErr != nil {
				if !errors.Is(err, c.wantErr) {
					t.Fatalf("err = %v, want %v", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if owners["data"] != c.wantOwner || !slices.Equal(tags["data"], c.wantTags) {
				t.Errorf("owner %q tags %v, want %q %v", owners["data"], tags["data"], c.wantOwner, c.wantTags)
			}
		})
	}
}

// TestManifestDriveTagsRoundTrip checks that an untagged drive is written with
// an empty tags array, so an import can tell it from an archive written before
// drives had tags.
func TestManifestDriveTagsRoundTrip(t *testing.T) {
	raw, err := json.Marshal(ManifestDrive{Name: "data", Tags: append([]string{}, []string(nil)...)})
	if err != nil {
		t.Fatal(err)
	}
	var back ManifestDrive
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.Tags == nil {
		t.Fatalf("untagged drive read back as an old archive: %s", raw)
	}
	var old ManifestDrive
	if err := json.Unmarshal([]byte(`{"name":"data"}`), &old); err != nil {
		t.Fatal(err)
	}
	if old.Tags != nil {
		t.Fatalf("old archive drive has tags %v", old.Tags)
	}
}
