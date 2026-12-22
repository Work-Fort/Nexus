// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

var (
	peerToken = auth.Principal{Subject: "peer:192.0.2.10", AuthMethod: "peer_token"}
	peerCert  = auth.Principal{Subject: "node-b", PeerID: "node-b", AuthMethod: "mtls", Groups: []string{"cluster:peers"}}
	agentCert = auth.Principal{Subject: "node-b", PeerID: "node-b", AuthMethod: "mtls"}
	apiUser   = auth.Principal{Subject: "bob", AuthMethod: "apikey"}
)

// An import keeps the archive's owner only from a cluster peer; any other
// remote caller becomes the owner, and a local import has none.
func TestImportOwner(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name         string
		caller       *auth.Principal
		archiveOwner string
		want         string
	}{
		{"peer token keeps owner", &peerToken, "alice", "alice"},
		{"peer certificate keeps owner", &peerCert, "alice", "alice"},
		{"peer without owner in archive", &peerToken, "", peerToken.Subject},
		{"api caller ignores owner", &apiUser, "alice", "bob"},
		{"agent certificate ignores owner", &agentCert, "alice", agentCert.Subject},
		{"api caller, archive without owner", &apiUser, "", "bob"},
		{"local import ignores owner", nil, "alice", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := runsAsNode()
			cctx := ctx
			if tc.caller != nil {
				cctx = auth.WithPrincipal(ctx, *tc.caller)
			}
			m := app.ExportManifest{Version: 1, VM: app.ManifestVM{Name: "imp", Image: "alpine", Owner: tc.archiveOwner}}
			res, err := svc.ImportAndStartVM(cctx, archive(t, m, 0), false, false)
			if err != nil {
				t.Fatalf("import: %v", err)
			}
			if res.VM.Owner != tc.want {
				t.Errorf("owner = %q, want %q", res.VM.Owner, tc.want)
			}
			got, err := svc.GetVM(ctx, "imp")
			if err != nil || got.Owner != tc.want {
				t.Errorf("stored VM: owner %q, %v; want %q", got.Owner, err, tc.want)
			}
		})
	}
}

// A migration to a peer that authenticates the source as a cluster peer keeps
// the VM's owner and runs_as.
func TestMigrationKeepsOwner(t *testing.T) {
	ctx := context.Background()
	src, dst := runsAsNode(), runsAsNode()
	h := importHandler(dst)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h(w, r.WithContext(auth.WithPrincipal(r.Context(), peerToken)))
	}))
	defer srv.Close()

	alice := auth.WithPrincipal(ctx, auth.Principal{Subject: "alice", AuthMethod: "apikey"})
	vm, err := src.CreateVM(alice, domain.CreateVMParams{Name: "agent", RunsAs: "bot"})
	if err != nil {
		t.Fatal(err)
	}
	if vm.Owner != "alice" {
		t.Fatalf("source owner = %q, want alice", vm.Owner)
	}
	if _, err := src.MigrateVM(alice, "agent", "", srv.URL, false); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	moved, err := dst.GetVM(ctx, "agent")
	if err != nil {
		t.Fatal(err)
	}
	if moved.Owner != "alice" || moved.RunsAs != "bot" {
		t.Errorf("after migration: owner %q runs_as %q, want alice and bot", moved.Owner, moved.RunsAs)
	}
}
